#![forbid(unsafe_code)]

use contracts::table::{MAX_TRANSACT_WRITE_ITEMS, TransactWriteAction};

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    rows::{Row, conflict, not_found},
};
use crate::{
    FunctionError, FunctionResult,
    ports::CleanupIntent,
    record::{
        AliasRecord, EventInvokeConfigRecord, FunctionRecord, FunctionVersionRecord, VersionRef,
    },
};

impl PlatformFunctionMetadataStore {
    pub(super) fn write_alias(
        &self,
        key: &FunctionKey,
        record: &AliasRecord,
        expected: Option<&str>,
    ) -> FunctionResult<()> {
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

            let mut actions = Vec::with_capacity(3);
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
            let parent = self.replace_parent(key, &parent, &parent.record)?;
            Ok(self.transact(actions, parent)?.then_some(()))
        })
    }

    pub(super) fn delete_version(
        &self,
        key: &FunctionKey,
        parent: &Row<FunctionRecord>,
        version: u64,
    ) -> FunctionResult<Option<CleanupIntent>> {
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
            return Err(FunctionError::ResourceConflict(format!(
                "Version {version} is referenced by an alias"
            )));
        }
        // A concurrent alias write changes the parent etag and invalidates the scan.
        let intent = key.cleanup_intent(vec![row.record.code.blob_key.clone()], vec![version])?;
        let cfg_key = key.event_invoke_config(self, &version.to_string());
        let committed = self.transact(
            vec![
                self.versions
                    .delete(version_key, Some(row.cas(&row.record.revision_id))),
                self.event_invoke_configs.delete(cfg_key, None),
                self.enqueue_cleanup(&intent)?,
            ],
            self.replace_parent(key, parent, &parent.record)?,
        )?;
        Ok(committed.then_some(intent))
    }

    pub(super) fn delete_all(
        &self,
        key: &FunctionKey,
        parent: &Row<FunctionRecord>,
    ) -> FunctionResult<Option<CleanupIntent>> {
        let capacity = MAX_TRANSACT_WRITE_ITEMS - 2;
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
        let configs = self.event_invoke_configs.page::<EventInvokeConfigRecord>(
            &self.client,
            &key.child_partition,
            None,
            capacity - versions.items.len() - aliases.items.len(),
            |_| true,
        )?;
        if versions.has_more || aliases.has_more || configs.has_more {
            // A series of independent deletes cannot fulfill the one-commit port contract.
            return Err(FunctionError::ResourceConflict(format!(
                "Delete published versions or aliases (or event invoke configs) before deleting a function with more than {capacity} children"
            )));
        }

        let mut actions = Vec::with_capacity(
            versions.items.len() + aliases.items.len() + configs.items.len() + 1,
        );
        let mut deleted_blob_keys = vec![parent.record.code.blob_key.clone()];
        let mut deleted_versions = Vec::with_capacity(versions.items.len());
        for version in versions.items {
            deleted_versions.push(version.version);
            actions.push(
                self.versions
                    .delete(key.version(self, version.version), None),
            );
            deleted_blob_keys.push(version.code.blob_key);
        }
        for alias in aliases.items {
            actions.push(self.aliases.delete(key.alias(self, &alias.name), None));
        }
        for config in configs.items {
            actions.push(
                self.event_invoke_configs
                    .delete(key.event_invoke_config(self, &config.qualifier), None),
            );
        }
        let intent = key.cleanup_intent(deleted_blob_keys, deleted_versions)?;
        actions.push(self.enqueue_cleanup(&intent)?);
        let delete_parent = self.functions.delete(
            key.parent(self),
            Some(parent.cas(&parent.record.revision_id)),
        );
        Ok(self.transact(actions, delete_parent)?.then_some(intent))
    }
}
