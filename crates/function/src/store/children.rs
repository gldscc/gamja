#![forbid(unsafe_code)]

use contracts::table::{MAX_TRANSACT_WRITE_ITEMS, TransactWriteAction};

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    rows::{Row, conflict, not_found},
    service_error,
};
use crate::{
    LambdaError, LambdaResult,
    ports::DeleteFunctionResult,
    record::{AliasRecord, FunctionRecord, FunctionVersionRecord, VersionRef},
};

impl PlatformFunctionMetadataStore {
    pub(super) fn write_alias(
        &self,
        key: &FunctionKey,
        record: &AliasRecord,
        expected: Option<&str>,
    ) -> LambdaResult<()> {
        let alias_key = key.alias(self, &record.name);
        self.retry(|| {
            let parent = self.require_function(key)?;
            let old = self
                .aliases
                .read::<AliasRecord>(&self.client, alias_key.clone())?;
            let condition = match (expected, old) {
                (Some(expected), Some(old)) => {
                    old.record.check_revision(expected)?;
                    old.cas(expected)
                }
                (Some(_), None) => return Err(not_found("Alias", &record.name)),
                (None, Some(_)) => return Err(conflict("Alias", &record.name)),
                (None, None) => self.aliases.existence(false),
            };

            let mut actions = vec![self.replace_parent(key, &parent, &parent.record)?];
            if let VersionRef::Published(version) = record.target {
                let version_key = key.version(self, version);
                self.versions
                    .read::<FunctionVersionRecord>(&self.client, version_key.clone())?
                    .ok_or_else(|| not_found("Version", &version.to_string()))?;
                actions.push(self.versions.check_exists(version_key));
            }
            actions.push(TransactWriteAction::Put {
                table_id: self.aliases.id,
                item: self
                    .aliases
                    .item(alias_key.clone(), record, &record.revision_id)?,
                condition: Some(condition),
            });
            Ok(self.transact(actions)?.then_some(()))
        })
    }

    pub(super) fn delete_version(
        &self,
        key: &FunctionKey,
        parent: &Row<FunctionRecord>,
        version: u64,
    ) -> LambdaResult<Option<DeleteFunctionResult>> {
        let version_key = key.version(self, version);
        let row = self
            .versions
            .read::<FunctionVersionRecord>(&self.client, version_key.clone())?
            .ok_or_else(|| not_found("Version", &version.to_string()))?;

        let aliases = self.aliases.page(
            &self.client,
            &key.child_partition,
            None,
            1,
            |alias: &AliasRecord| alias.target == VersionRef::Published(version),
        )?;
        if !aliases.items.is_empty() {
            return Err(LambdaError::ResourceConflict(format!(
                "Version {version} is referenced by an alias"
            )));
        }
        // A concurrent alias write changes the parent etag and invalidates the scan.
        let committed = self.transact(vec![
            self.replace_parent(key, parent, &parent.record)?,
            self.versions
                .delete(version_key, Some(row.cas(&row.record.revision_id))),
        ])?;
        Ok(committed.then_some(DeleteFunctionResult {
            deleted_blob_keys: vec![row.record.code.blob_key],
        }))
    }

    pub(super) fn delete_all(
        &self,
        key: &FunctionKey,
        parent: &Row<FunctionRecord>,
    ) -> LambdaResult<Option<DeleteFunctionResult>> {
        let capacity = MAX_TRANSACT_WRITE_ITEMS - 1;
        let versions = self.versions.page::<FunctionVersionRecord>(
            &self.client,
            &key.child_partition,
            None,
            capacity,
            |_| true,
        )?;
        let aliases = self.aliases.page::<AliasRecord>(
            &self.client,
            &key.child_partition,
            None,
            capacity - versions.items.len(),
            |_| true,
        )?;
        if versions.has_more || aliases.has_more {
            // A series of independent deletes cannot fulfill the one-commit port contract.
            return Err(service_error(
                "Lambda function and children exceed the atomic table transaction limit",
            ));
        }

        let mut actions = vec![self.functions.delete(
            key.parent(self),
            Some(parent.cas(&parent.record.revision_id)),
        )];
        let mut deleted_blob_keys = vec![parent.record.code.blob_key.clone()];
        for version in versions.items {
            actions.push(
                self.versions
                    .delete(key.version(self, version.version), None),
            );
            deleted_blob_keys.push(version.code.blob_key);
        }
        for alias in aliases.items {
            actions.push(self.aliases.delete(key.alias(self, &alias.name), None));
        }
        Ok(self
            .transact(actions)?
            .then_some(DeleteFunctionResult { deleted_blob_keys }))
    }
}
