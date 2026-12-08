#![forbid(unsafe_code)]

use contracts::table::TransactWriteAction;

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    rows::not_found,
};
use crate::{
    FunctionResult,
    aws::validation::Qualifier,
    record::{AliasRecord, EventInvokeConfigRecord, FunctionVersionRecord, VersionRef},
};

impl PlatformFunctionMetadataStore {
    fn check_qualifier_target(
        &self,
        key: &FunctionKey,
        qualifier: &str,
    ) -> FunctionResult<Option<TransactWriteAction>> {
        match Qualifier::parse(qualifier)? {
            Qualifier::Version(VersionRef::Latest) => Ok(None),
            Qualifier::Version(VersionRef::Published(version)) => {
                let version_key = key.version(self, version);
                self.versions
                    .read::<FunctionVersionRecord>(&self.client, version_key.clone())?
                    .ok_or_else(|| not_found("Version", &version.to_string()))?;
                Ok(Some(self.versions.check_exists(version_key)))
            }
            Qualifier::Alias(alias) => {
                let alias_key = key.alias(self, &alias);
                self.aliases
                    .read::<AliasRecord>(&self.client, alias_key.clone())?
                    .ok_or_else(|| not_found("Alias", &alias))?;
                Ok(Some(self.aliases.check_exists(alias_key)))
            }
        }
    }

    pub(super) fn put_event_invoke_config_sync(
        &self,
        key: &FunctionKey,
        record: &EventInvokeConfigRecord,
    ) -> FunctionResult<EventInvokeConfigRecord> {
        let cfg_key = key.event_invoke_config(self, &record.qualifier);
        self.retry(|| {
            let parent = self.require_function(key)?;
            let old = self
                .event_invoke_configs
                .read::<EventInvokeConfigRecord>(&self.client, cfg_key.clone())?;
            let condition = match old {
                Some(old) => old.cas(&old.record.revision_id),
                None => self.event_invoke_configs.existence(false),
            };
            let mut actions = Vec::with_capacity(2);
            if let Some(check) = self.check_qualifier_target(key, &record.qualifier)? {
                actions.push(check);
            }
            actions.push(TransactWriteAction::Put {
                table_id: self.event_invoke_configs.id,
                item: self.event_invoke_configs.item(
                    cfg_key.clone(),
                    record,
                    &record.revision_id,
                )?,
                condition: Some(condition),
            });
            let parent = self.replace_parent(key, &parent, &parent.record)?;
            Ok(self.transact(actions, parent)?.then(|| record.clone()))
        })
    }

    pub(super) fn update_event_invoke_config_sync(
        &self,
        key: &FunctionKey,
        record: &EventInvokeConfigRecord,
        expected_revision_id: &str,
    ) -> FunctionResult<EventInvokeConfigRecord> {
        let cfg_key = key.event_invoke_config(self, &record.qualifier);
        self.retry(|| {
            let parent = self.require_function(key)?;
            let old = self
                .event_invoke_configs
                .read::<EventInvokeConfigRecord>(&self.client, cfg_key.clone())?
                .ok_or_else(|| not_found("EventInvokeConfig", &record.qualifier))?;
            old.record.check_revision(expected_revision_id)?;
            let actions = vec![TransactWriteAction::Put {
                table_id: self.event_invoke_configs.id,
                item: self.event_invoke_configs.item(
                    cfg_key.clone(),
                    record,
                    &record.revision_id,
                )?,
                condition: Some(old.cas(expected_revision_id)),
            }];
            let parent = self.replace_parent(key, &parent, &parent.record)?;
            Ok(self.transact(actions, parent)?.then(|| record.clone()))
        })
    }

    pub(super) fn delete_event_invoke_config_sync(
        &self,
        key: &FunctionKey,
        qualifier: &str,
    ) -> FunctionResult<()> {
        let cfg_key = key.event_invoke_config(self, qualifier);
        self.retry(|| {
            let parent = self.require_function(key)?;
            let old = self
                .event_invoke_configs
                .read::<EventInvokeConfigRecord>(&self.client, cfg_key.clone())?
                .ok_or_else(|| not_found("EventInvokeConfig", qualifier))?;
            let actions = vec![
                self.event_invoke_configs
                    .delete(cfg_key.clone(), Some(old.cas(&old.record.revision_id))),
            ];
            let parent = self.replace_parent(key, &parent, &parent.record)?;
            Ok(self.transact(actions, parent)?.then_some(()))
        })
    }
}
