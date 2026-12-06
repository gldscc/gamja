//! Managed Workload Service Accounts (`GJSA...`) with per-record salted secret derivation.

mod routes;
mod scim_link;
mod store;
mod verify;

use crate::identity::{Identity, IdentityProvider};
use contracts::authz::{CompiledPolicy, PolicyKind, compile_policy};
use model::{Error, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::fmt;
use zeroize::Zeroize;

pub(crate) const SA_PREFIX: &str = "auth/v1/sa/";
pub(crate) const SA_COUNTER_KEY: &str = "auth/v1/sa_counter";
pub const SA_ACCESS_KEY_PREFIX: &str = "GJSA";
pub const MAX_SA_NAME_BYTES: usize = 64;
const MAX_SA_RAW_NAME_BYTES: usize = 128;
pub const MAX_SA_DESCRIPTION_BYTES: usize = 512;

/// Stored managed service account record (`auth/v1/sa/<access_key>`).
///
/// The plaintext secret access key is never persisted; it is derived on demand from
/// `Authority::signature("sa-secret", ...)` and this per-record `secret_salt`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceAccountRecord {
    pub access_key: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub owner_subject: String,
    pub owner_identity: Identity,
    #[serde(default)]
    pub role_arn: Option<String>,
    #[serde(default)]
    pub policy_json: Option<String>,
    pub secret_salt: [u8; 16],
    pub created_at: u64,
    #[serde(default)]
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub revoked: bool,
}

impl fmt::Debug for ServiceAccountRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServiceAccountRecord")
            .field("access_key", &self.access_key)
            .field("name", &self.name)
            .field("description", &self.description)
            .field("owner_subject", &self.owner_subject)
            .field("owner_identity", &self.owner_identity)
            .field("role_arn", &self.role_arn)
            .field("policy_json", &self.policy_json)
            .field("secret_salt", &"[REDACTED]")
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("disabled", &self.disabled)
            .field("revoked", &self.revoked)
            .finish()
    }
}

impl Drop for ServiceAccountRecord {
    fn drop(&mut self) {
        self.secret_salt.zeroize();
    }
}

impl ServiceAccountRecord {
    pub(crate) fn to_summary(&self) -> ServiceAccountSummary {
        let Self {
            access_key,
            name,
            description,
            owner_subject,
            owner_identity,
            role_arn,
            policy_json,
            secret_salt: _,
            created_at,
            expires_at,
            disabled,
            revoked,
        } = self;
        ServiceAccountSummary {
            access_key: access_key.clone(),
            name: name.clone(),
            description: description.clone(),
            owner_subject: owner_subject.clone(),
            owner_provider: owner_identity.provider,
            owner_issuer: owner_identity.issuer.clone(),
            role_arn: role_arn.clone(),
            policy_json: policy_json.clone(),
            created_at: *created_at,
            expires_at: *expires_at,
            disabled: *disabled,
            revoked: *revoked,
        }
    }

    pub(crate) fn is_owned_by(&self, caller: &Identity) -> bool {
        self.owner_identity.provider == caller.provider
            && self.owner_identity.issuer == caller.issuer
            && self.owner_identity.subject == caller.subject
            && self.owner_subject == caller.subject
    }
}

/// Non-secret managed service account view returned by list, get, and update APIs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceAccountSummary {
    pub access_key: String,
    pub name: String,
    pub description: String,
    pub owner_subject: String,
    pub owner_provider: IdentityProvider,
    pub owner_issuer: String,
    pub role_arn: Option<String>,
    pub policy_json: Option<String>,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub disabled: bool,
    pub revoked: bool,
}

/// One-time response returned only when creating a managed service account.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ServiceAccountCreated {
    pub access_key: String,
    #[serde(serialize_with = "contracts::secret::serialize_exposed")]
    pub secret_access_key: contracts::SecretString,
    pub name: String,
    pub description: String,
    pub owner_subject: String,
    pub owner_provider: IdentityProvider,
    pub owner_issuer: String,
    pub role_arn: Option<String>,
    pub policy_json: Option<String>,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    pub disabled: bool,
    pub revoked: bool,
}

/// Request payload for `POST /auth/service-accounts`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateServiceAccountRequest {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub role_arn: Option<String>,
    #[serde(default)]
    pub policy_json: Option<String>,
    #[serde(default)]
    pub expires_at: Option<u64>,
}

/// Request payload for `PATCH /auth/service-accounts/{access_key}`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateServiceAccountRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub policy_json: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_nullable")]
    pub expires_at: Option<Option<u64>>,
    #[serde(default)]
    pub disabled: Option<bool>,
}

fn deserialize_nullable<'de, T, D>(
    deserializer: D,
) -> std::result::Result<Option<Option<T>>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// Returns `true` iff `access` is a valid `GJSA` + 32 uppercase hex character access key.
pub fn is_service_account_key(access: &str) -> bool {
    access.len() == 36
        && access.starts_with(SA_ACCESS_KEY_PREFIX)
        && access[4..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_lowercase())
}

pub(crate) fn sa_storage_key(access_key: &str) -> Result<String> {
    if !is_service_account_key(access_key) {
        return Err(Error::InvalidArgument(
            "invalid service account access key".into(),
        ));
    }
    Ok(format!("{SA_PREFIX}{access_key}"))
}

pub(crate) fn generate_access_key() -> Result<String> {
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(Error::backend)?;
    let hex = model::hex::encode(&random).to_ascii_uppercase();
    Ok(format!("{SA_ACCESS_KEY_PREFIX}{hex}"))
}

pub(crate) fn generate_secret_salt() -> Result<[u8; 16]> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(Error::backend)?;
    Ok(salt)
}

pub(crate) fn validate_name(name: &str) -> Result<String> {
    if name.len() > MAX_SA_RAW_NAME_BYTES || name.chars().any(char::is_control) {
        return Err(Error::InvalidArgument(
            "invalid service account name".into(),
        ));
    }
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SA_NAME_BYTES {
        return Err(Error::InvalidArgument(
            "invalid service account name".into(),
        ));
    }
    Ok(trimmed.to_owned())
}

pub(crate) fn validate_description(description: &str) -> Result<String> {
    if description.len() > MAX_SA_DESCRIPTION_BYTES || description.chars().any(char::is_control) {
        return Err(Error::InvalidArgument(
            "invalid service account description".into(),
        ));
    }
    Ok(description.trim().to_owned())
}

pub(crate) fn compile_policy_json(json: &str) -> Result<CompiledPolicy> {
    compile_policy(json, PolicyKind::Inline)
}

#[cfg(test)]
mod tests;
