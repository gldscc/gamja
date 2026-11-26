use model::{Error, Result};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Clone, Default)]
pub struct ScimConfig {
    pub enabled: bool,
    pub static_bearer_token: Option<Zeroizing<String>>,
    pub max_users: u64,
    pub max_groups: u64,
    pub max_tokens: u64,
}

impl ScimConfig {
    pub fn new() -> Self {
        Self {
            enabled: false,
            static_bearer_token: None,
            max_users: 512,
            max_groups: 128,
            max_tokens: 16,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.max_users == 0
            || self.max_users > 4096
            || self.max_groups == 0
            || self.max_groups > 512
            || self.max_tokens == 0
            || self.max_tokens > 64
            || self
                .static_bearer_token
                .as_ref()
                .is_some_and(|t| t.len() < 16 || t.len() > 256)
        {
            return Err(Error::InvalidArgument("invalid SCIM configuration bounds"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimUserRecord {
    pub id: String,
    #[serde(default)]
    pub external_id: Option<String>,
    pub user_name: String,
    #[serde(default)]
    pub display_name: Option<String>,
    #[serde(default)]
    pub email: Option<String>,
    pub active: bool,
    #[serde(default)]
    pub groups: Vec<String>,
    #[serde(default)]
    pub roles: Vec<String>,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimGroupMember {
    pub value: String,
    #[serde(default)]
    pub display: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScimGroupRecord {
    pub id: String,
    #[serde(default)]
    pub external_id: Option<String>,
    pub display_name: String,
    #[serde(default)]
    pub members: Vec<ScimGroupMember>,
    pub updated_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ScimTokenRecord {
    pub(super) id: String,
    pub(super) name: String,
    pub(super) prefix: String,
    pub(super) hash: String,
    pub(super) created_at: u64,
    pub(super) revoked: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScimTokenSummary {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub created_at: u64,
    pub revoked: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScimTokenIssued {
    pub id: String,
    pub name: String,
    pub prefix: String,
    pub token: String,
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize)]
pub struct DirectorySnapshot {
    pub scim_enabled: bool,
    pub users: Vec<ScimUserSummary>,
    pub groups: Vec<ScimGroupRecord>,
    pub tokens: Vec<ScimTokenSummary>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ScimUserSummary {
    pub id: String,
    pub external_id: Option<String>,
    pub user_name: String,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub active: bool,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
    pub updated_at: u64,
}

#[derive(Clone, Debug)]
pub struct ScimEnrichment {
    pub user_id: String,
    pub active: bool,
    pub display_name: Option<String>,
    pub email: Option<String>,
    pub groups: Vec<String>,
    pub roles: Vec<String>,
}

#[derive(Deserialize)]
pub(super) struct ScimEmailInput {
    pub(super) value: String,
    #[serde(default)]
    pub(super) primary: bool,
}

#[derive(Deserialize)]
pub(super) struct ScimRoleInput {
    pub(super) value: String,
}

#[derive(Deserialize)]
pub(super) struct ScimUserInput {
    #[serde(rename = "userName")]
    pub(super) user_name: String,
    #[serde(rename = "externalId", default)]
    pub(super) external_id: Option<String>,
    #[serde(rename = "displayName", default)]
    pub(super) display_name: Option<String>,
    #[serde(default = "default_active")]
    pub(super) active: bool,
    #[serde(default)]
    pub(super) emails: Vec<ScimEmailInput>,
    #[serde(default)]
    pub(super) roles: Vec<ScimRoleInput>,
    #[serde(default)]
    pub(super) groups: Vec<ScimGroupMember>,
}

#[derive(Deserialize)]
pub(super) struct ScimGroupInput {
    #[serde(rename = "displayName")]
    pub(super) display_name: String,
    #[serde(rename = "externalId", default)]
    pub(super) external_id: Option<String>,
    #[serde(default)]
    pub(super) members: Vec<ScimGroupMember>,
}

#[derive(Deserialize)]
pub(super) struct ScimPatchRequest {
    #[serde(default)]
    pub(super) schemas: Vec<String>,
    #[serde(rename = "Operations", default)]
    pub(super) operations: Vec<ScimPatchOp>,
}

#[derive(Deserialize)]
pub(super) struct ScimPatchOp {
    pub(super) op: String,
    #[serde(default)]
    pub(super) path: Option<String>,
    #[serde(default)]
    pub(super) value: serde_json::Value,
}

fn default_active() -> bool {
    true
}
