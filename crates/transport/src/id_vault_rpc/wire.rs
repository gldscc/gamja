//! Typed JSON wire DTOs for the id-vault peer RPC routes.

use contracts::{SecretString, secret::serialize_exposed};
use serde::{Deserialize, Serialize};

/// `AssumeRoleAsService` request. The service principal is never part of the request: id-vault
/// derives it from the caller's verified peer role.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AssumeRoleAsServiceRequest {
    pub role_arn: String,
    /// Calling workload identity (for `gw-function`, `function-<name>`).
    pub role_session_name: String,
    pub duration_seconds: u64,
    /// Optional inline session policy JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Optional session tags as `(key, value)` pairs.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<(String, String)>,
}

/// STS session minted by id-vault: the same `ASIA...` credential, TTL, and revocation epoch the
/// `_gamja.auth.sessions` record carries.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceStsCredentials {
    pub access_key_id: String,
    #[serde(serialize_with = "serialize_exposed")]
    pub secret_access_key: SecretString,
    #[serde(serialize_with = "serialize_exposed")]
    pub session_token: SecretString,
    /// Expiry in Unix seconds.
    pub expiration: u64,
    pub principal: String,
    pub assumed_role_id: String,
    pub assumed_role_arn: String,
}

/// `RevokeStsCredential` request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevokeStsCredentialRequest {
    pub access_key_id: String,
}
