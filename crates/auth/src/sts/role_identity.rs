//! Canonical STS role keys and the independent, presentation-only caller identity spelling.

use super::{
    Issued, STS_ACCESS_KEY_PREFIX, assume::canonical_session_role_arn, is_sts_access_key,
    token::CREDENTIAL_PREFIX,
};
use crate::{
    cas::{CasStep, DEFAULT_CAS_RETRIES, cas_mutate},
    records,
    table_store::{AuthRecordMutation, AuthTable, RecordCondition},
};
use contracts::authz::{
    Partition, canonical_role_key, format_assumed_role_user_arn, normalize_account_to_namespace,
    parse_arn,
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};

/// The requested partition/account spelling is not a lookup key or an authorization
/// input. Retain it so GetCallerIdentity can reproduce the original wire identity
/// after normalizing the actual role key.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WireRoleStyle {
    partition: String,
    pub(super) account: String,
}

impl Issued {
    pub(super) fn canonicalize_role(&mut self) -> Result<bool> {
        let canonical = canonical_session_role_arn(&self.role_arn)?;
        let parsed = parse_arn(&self.role_arn)?;
        let changed = canonical != self.role_arn || self.wire_role.is_none();
        let style = self.wire_role.get_or_insert_with(|| WireRoleStyle {
            partition: parsed.partition.as_str().to_owned(),
            account: parsed.account,
        });
        if Partition::parse(&style.partition).is_none()
            || normalize_account_to_namespace(&style.account) != parsed.namespace
        {
            return Err(Error::Corruption(
                "invalid STS caller identity style".into(),
            ));
        }
        self.role_arn = canonical;
        Ok(changed)
    }

    pub(super) fn wire_caller_arn(&self) -> Result<String> {
        let style = self
            .wire_role
            .as_ref()
            .ok_or_else(|| Error::Corruption("missing STS caller identity style".into()))?;
        let (_, role_name) = canonical_role_key(&self.role_arn)?;
        let wire_role = format!(
            "arn:{}:iam::{}:role/{role_name}",
            style.partition, style.account
        );
        format_assumed_role_user_arn(&wire_role, &self.session_name)
    }

    pub(super) fn principal(&self) -> Result<&str> {
        self.principal_id
            .as_deref()
            .ok_or_else(|| Error::Corruption("missing STS principal identity".into()))
    }

    pub(crate) fn normalize_loaded_role(&mut self) -> Result<bool> {
        let missing_principal = self.principal_id.is_none();
        if missing_principal {
            // Historical sessions were issued with the original role spelling
            // in their identity digest. Never change that digest on upgrade.
            self.principal_id = Some(self.identity.principal(&self.role_arn));
        }
        let changed = self
            .canonicalize_role()
            .map_err(|_| Error::Corruption("invalid stored STS role identity".into()))?;
        Ok(changed || missing_principal)
    }
}

/// Credential-authority startup upgrades records in bounded pages, using revision
/// CAS so a concurrent revoke/delete cannot be overwritten or resurrected. A
/// restart safely resumes the same idempotent transition. Read-only verifiers
/// normalize through the same function, without mutating credential state.
pub(crate) async fn migrate_persisted_sts_roles(store: AuthTable) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let mut cursor = None;
        let prefix = format!("{CREDENTIAL_PREFIX}{STS_ACCESS_KEY_PREFIX}");
        loop {
            let page = store.list(&prefix, cursor.as_deref(), 128)?;
            for key in page.keys {
                if !key
                    .strip_prefix(CREDENTIAL_PREFIX)
                    .is_some_and(is_sts_access_key)
                {
                    continue;
                }
                cas_mutate(
                    &store,
                    DEFAULT_CAS_RETRIES,
                    "STS role migration CAS contention",
                    || {
                        let Some(raw) = store.load(&key)? else {
                            return Ok(CasStep::Done(()));
                        };
                        let mut issued: Issued = records::decode(&raw)?;
                        if !issued.normalize_loaded_role()? {
                            return Ok(CasStep::Done(()));
                        }
                        Ok(CasStep::Apply {
                            changes: vec![AuthRecordMutation::put(
                                key.clone(),
                                RecordCondition::Revision(ChunkId::from_bytes(&raw)),
                                records::encode(&issued)?,
                            )],
                            output: (),
                        })
                    },
                )?;
            }
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => return Ok(()),
            }
        }
    })
    .await
    .map_err(|_| Error::ResourceExhausted("STS role migration worker failed".into()))?
}
