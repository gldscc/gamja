//! Wire-compatible `_gamja.idp.directory` row projections and key/condition helpers.

use super::{PK_SCIM_LOOKUP_EMAIL, PK_SCIM_LOOKUP_EXT, PK_SCIM_LOOKUP_UNAME, SCIM_TENANT};
use crate::scim::types::{ScimEnrichment, ScimUserRecord};
#[cfg(any(feature = "scim-admin", test))]
use crate::scim::types::{ScimGroupMember, ScimGroupRecord};
use contracts::table::{AttributeValue, ConditionExpr, Item};
use model::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

fn default_tenant() -> String {
    SCIM_TENANT.to_owned()
}

fn default_status() -> String {
    "active".to_owned()
}

/// Wire-compatible projection of `id_vault::idp::types::UserRecord` that preserves IdP-only
/// fields (password hash, TOTP, passkeys, principal tags) across SCIM mutations.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct IdpUserRow {
    #[serde(default = "default_tenant")]
    pub(super) tenant: String,
    pub(super) user_id: String,
    #[serde(default)]
    pub(super) email: String,
    #[serde(default)]
    pub(super) email_verified: bool,
    #[serde(default)]
    pub(super) email_verified_at_ms: Option<u64>,
    #[serde(default = "default_status")]
    pub(super) status: String,
    #[serde(default)]
    pub(super) created_at_ms: u64,
    #[serde(default)]
    pub(super) updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) scim_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) scim_roles: Vec<String>,
    #[serde(flatten)]
    pub(super) extra: BTreeMap<String, serde_json::Value>,
}

impl IdpUserRow {
    pub(super) fn from_scim(user: &ScimUserRecord, existing: Option<Self>) -> Self {
        let updated_at_ms = user.updated_at.saturating_mul(1_000);
        let status = if user.active { "active" } else { "suspended" }.to_owned();
        let email = user.email.clone().unwrap_or_default();
        match existing {
            Some(mut prev) => {
                prev.user_id = user.id.clone();
                prev.email = email;
                prev.status = status;
                prev.updated_at_ms = updated_at_ms;
                prev.external_id = user.external_id.clone();
                prev.user_name = Some(user.user_name.clone());
                prev.display_name = user.display_name.clone();
                prev.scim_groups = user.groups.clone();
                prev.scim_roles = user.roles.clone();
                prev
            }
            None => Self {
                tenant: SCIM_TENANT.to_owned(),
                user_id: user.id.clone(),
                email,
                email_verified: false,
                email_verified_at_ms: None,
                status,
                created_at_ms: updated_at_ms,
                updated_at_ms,
                external_id: user.external_id.clone(),
                user_name: Some(user.user_name.clone()),
                display_name: user.display_name.clone(),
                scim_groups: user.groups.clone(),
                scim_roles: user.roles.clone(),
                extra: BTreeMap::new(),
            },
        }
    }

    pub(super) fn into_scim(self) -> ScimUserRecord {
        let email = (!self.email.is_empty()).then_some(self.email);
        let user_name = self
            .user_name
            .filter(|s| !s.is_empty())
            .or_else(|| email.clone())
            .unwrap_or_else(|| self.user_id.clone());
        ScimUserRecord {
            id: self.user_id,
            external_id: self.external_id,
            user_name,
            display_name: self.display_name,
            email,
            active: self.status == "active",
            groups: self.scim_groups,
            roles: self.scim_roles,
            updated_at: self.updated_at_ms / 1_000,
        }
    }
}

/// Wire-compatible projection of `id_vault::idp::types::GroupRecord` preserving IdP `principal_tags`.
#[cfg(any(feature = "scim-admin", test))]
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct IdpGroupRow {
    #[serde(default = "default_tenant")]
    pub(super) tenant: String,
    pub(super) group_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub(super) scim_members: Vec<ScimGroupMember>,
    #[serde(default)]
    pub(super) created_at_ms: u64,
    #[serde(default)]
    pub(super) updated_at_ms: u64,
    #[serde(flatten)]
    pub(super) extra: BTreeMap<String, serde_json::Value>,
}

#[cfg(any(feature = "scim-admin", test))]
impl IdpGroupRow {
    pub(super) fn from_scim(group: &ScimGroupRecord, existing: Option<Self>) -> Self {
        let updated_at_ms = group.updated_at.saturating_mul(1_000);
        match existing {
            Some(mut prev) => {
                prev.group_name = group.display_name.clone();
                prev.group_id = Some(group.id.clone());
                prev.external_id = group.external_id.clone();
                prev.scim_members = group.members.clone();
                prev.updated_at_ms = updated_at_ms;
                prev
            }
            None => Self {
                tenant: SCIM_TENANT.to_owned(),
                group_name: group.display_name.clone(),
                group_id: Some(group.id.clone()),
                external_id: group.external_id.clone(),
                scim_members: group.members.clone(),
                created_at_ms: updated_at_ms,
                updated_at_ms,
                extra: BTreeMap::new(),
            },
        }
    }

    pub(super) fn into_scim(self) -> ScimGroupRecord {
        let id = self.group_id.unwrap_or_else(|| self.group_name.clone());
        ScimGroupRecord {
            id,
            external_id: self.external_id,
            display_name: self.group_name,
            members: self.scim_members,
            updated_at: self.updated_at_ms.max(self.created_at_ms) / 1_000,
        }
    }
}

pub(super) fn scim_enrichment_from_user(user: &ScimUserRecord) -> ScimEnrichment {
    ScimEnrichment {
        user_id: user.id.clone(),
        active: user.active,
        display_name: user.display_name.clone(),
        email: user.email.clone(),
        groups: Vec::new(),
        roles: Vec::new(),
    }
}

pub(super) fn scim_lookup_pks(row: &IdpUserRow) -> BTreeSet<String> {
    let mut keys = BTreeSet::new();
    if row.tenant != SCIM_TENANT {
        return keys;
    }
    if let Some(ext) = row.external_id.as_deref().filter(|s| !s.is_empty()) {
        keys.insert(format!("{PK_SCIM_LOOKUP_EXT}{ext}"));
    }
    let user_name = row
        .user_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| (!row.email.is_empty()).then_some(row.email.as_str()))
        .unwrap_or(row.user_id.as_str());
    if !user_name.is_empty() {
        keys.insert(format!("{PK_SCIM_LOOKUP_UNAME}{user_name}"));
    }
    if !row.email.is_empty() {
        keys.insert(format!("{PK_SCIM_LOOKUP_EMAIL}{}", row.email));
    }
    keys
}

pub(super) fn decode_payload<T: serde::de::DeserializeOwned>(item: &Item) -> Result<T> {
    let Some(AttributeValue::S(raw)) = item.get("payload") else {
        return Err(Error::Corruption(
            "missing string payload in _gamja.idp.directory".into(),
        ));
    };
    serde_json::from_str(raw)
        .map_err(|_| Error::Corruption("corrupt JSON payload in _gamja.idp.directory".into()))
}

pub(super) fn extract_rev(item: &Item) -> Option<Vec<u8>> {
    match item.get("rev") {
        Some(AttributeValue::B(b)) => Some(b.clone()),
        _ => None,
    }
}

pub(super) fn absent_condition() -> ConditionExpr {
    ConditionExpr {
        expression: "attribute_not_exists(pk)".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

pub(super) fn rev_condition(rev: &[u8]) -> ConditionExpr {
    ConditionExpr {
        expression: "rev = :expected_rev".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(
            ":expected_rev".to_owned(),
            AttributeValue::B(rev.to_vec()),
        )]),
    }
}
