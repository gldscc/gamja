#![forbid(unsafe_code)]

use async_trait::async_trait;
use contracts::table::TransactWriteAction;

use super::{
    metadata::{FunctionKey, PlatformFunctionMetadataStore},
    rows::not_found,
};
use crate::{
    FunctionError, FunctionResult,
    aws::validation::Qualifier,
    ports::FunctionPolicyStore,
    record::{AliasRecord, FunctionPolicyRecord, FunctionVersionRecord, VersionRef},
};

impl PlatformFunctionMetadataStore {
    fn check_policy_qualifier_target(
        &self,
        key: &FunctionKey,
        qualifier: &str,
    ) -> FunctionResult<Option<TransactWriteAction>> {
        if qualifier.is_empty() {
            return Ok(None);
        }
        match Qualifier::parse(qualifier)? {
            Qualifier::Version(VersionRef::Latest) => Err(FunctionError::invalid(
                "We currently do not support adding policies for $LATEST.",
            )),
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

    pub(super) fn put_function_policy_sync(
        &self,
        key: &FunctionKey,
        record: &FunctionPolicyRecord,
        expected_revision_id: Option<&str>,
    ) -> FunctionResult<FunctionPolicyRecord> {
        let policy_key = key.policy(self, &record.qualifier);
        self.retry(|| {
            let parent = self.require_function(key)?;
            let old = self
                .policies
                .read::<FunctionPolicyRecord>(&self.client, policy_key.clone())?;
            let condition = match (expected_revision_id, old) {
                (Some(expected), Some(old)) => {
                    old.record.check_revision(expected)?;
                    old.cas(expected)
                }
                (Some(expected), None) => {
                    return Err(FunctionError::PreconditionFailed(format!(
                        "The RevisionId provided ({expected}) does not match the latest RevisionId."
                    )));
                }
                (None, Some(old)) => {
                    return Err(FunctionError::PreconditionFailed(format!(
                        "A policy already exists with RevisionId ({}); expected no existing policy.",
                        old.record.revision_id
                    )));
                }
                (None, None) => self.policies.existence(false),
            };
            let mut actions = Vec::with_capacity(2);
            if let Some(check) = self.check_policy_qualifier_target(key, &record.qualifier)? {
                actions.push(check);
            }
            actions.push(TransactWriteAction::Put {
                table_id: self.policies.id,
                item: self
                    .policies
                    .item(policy_key.clone(), record, &record.revision_id)?,
                condition: Some(condition),
            });
            let parent = self.replace_parent(key, &parent, &parent.record)?;
            Ok(self.transact(actions, parent)?.then(|| record.clone()))
        })
    }

    pub(super) fn delete_function_policy_sync(
        &self,
        key: &FunctionKey,
        qualifier: &str,
        expected_revision_id: &str,
    ) -> FunctionResult<()> {
        let policy_key = key.policy(self, qualifier);
        self.retry(|| {
            let parent = self.require_function(key)?;
            let old = self
                .policies
                .read::<FunctionPolicyRecord>(&self.client, policy_key.clone())?
                .ok_or_else(|| not_found("Policy", qualifier))?;
            old.record.check_revision(expected_revision_id)?;
            let actions = vec![
                self.policies
                    .delete(policy_key.clone(), Some(old.cas(expected_revision_id))),
            ];
            let parent = self.replace_parent(key, &parent, &parent.record)?;
            Ok(self.transact(actions, parent)?.then_some(()))
        })
    }
}

#[async_trait]
impl FunctionPolicyStore for PlatformFunctionMetadataStore {
    async fn get_function_policy(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
    ) -> FunctionResult<Option<FunctionPolicyRecord>> {
        let key = FunctionKey::new(namespace, function_name);
        let policy_key = key.policy(self, qualifier);
        self.blocking(move |store| {
            Ok(store
                .policies
                .read::<FunctionPolicyRecord>(&store.client, policy_key)?
                .map(|row| row.record))
        })
        .await
    }

    async fn put_function_policy(
        &self,
        record: FunctionPolicyRecord,
        expected_revision_id: Option<&str>,
    ) -> FunctionResult<FunctionPolicyRecord> {
        let key = FunctionKey::new(&record.namespace, &record.function_name);
        let expected = expected_revision_id.map(str::to_owned);
        self.blocking(move |store| {
            store.put_function_policy_sync(&key, &record, expected.as_deref())
        })
        .await
    }

    async fn delete_function_policy(
        &self,
        namespace: &str,
        function_name: &str,
        qualifier: &str,
        expected_revision_id: &str,
    ) -> FunctionResult<()> {
        let key = FunctionKey::new(namespace, function_name);
        let qualifier = qualifier.to_owned();
        let expected = expected_revision_id.to_owned();
        self.blocking(move |store| store.delete_function_policy_sync(&key, &qualifier, &expected))
            .await
    }
}
