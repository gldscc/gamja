//! Unified `_gamja.idp.directory` platform-table backend for SCIM 2.0 Users, Groups, and Tokens.
//!
//! Shares the exact `_gamja.idp.directory` table and row format with `gamja-id`'s
//! `DirectoryService`:
//! - Users: `pk = "USER#root#{id}"`, `sk = "META"`, `entity_kind = "USER"`, `entity_sk = "root#{id}"`,
//!   optional `gsi_email_pk = "root#{email_lower}"`, JSON `payload` compatible with `UserRecord`.
//! - Groups: `pk = "GROUP#root#{id}"`, `sk = "META"`, `entity_kind = "GROUP"`, `entity_sk = "root#{id}"`,
//!   `gsi_tenant_group_pk = "root#{display_name}"`, JSON `payload` compatible with `GroupRecord`.
//! - SCIM Tokens: `pk = "SCIM_TOKEN"`, `sk = "{id}"`, JSON `payload` (`ScimTokenRecord`).
//!
//! Zero `ScanReq` operations and zero `"__*"` magic keys: all list operations run indexed
//! `QueryReq`s (`gsi_kind` for users/groups and base PK `SCIM_TOKEN` for tokens).

use super::directory::matches_scim_user;
use super::types::{ScimEnrichment, ScimTokenRecord, ScimUserRecord};
#[cfg(any(feature = "scim-admin", test))]
use super::types::{ScimGroupMember, ScimGroupRecord};
use crate::identity::Identity;
#[cfg(any(feature = "scim-admin", test))]
use contracts::table::DeleteItemReq;
use contracts::table::{
    AttributeValue, ConditionExpr, GetItemReq, Item, KeyCondition, KeyScalar,
    MAX_PLATFORM_ITEM_BYTES, PlatformTableClient, PutItemReq, QueryReq, ReturnValues, TableId,
    TableKey, TransactWriteAction, TransactWriteReq, platform_specs::idp_directory_spec,
};
use model::{ChunkId, Error, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::OnceLock,
};

#[cfg(any(feature = "scim-admin", test))]
mod creation;

const SCIM_TENANT: &str = "root";
const SK_META: &str = "META";
const PK_SCIM_TOKEN: &str = "SCIM_TOKEN";
const PK_SCIM_LOOKUP_EXT: &str = "SCIM_LOOKUP#EXT#";
const PK_SCIM_LOOKUP_UNAME: &str = "SCIM_LOOKUP#UNAME#";
const PK_SCIM_LOOKUP_EMAIL: &str = "SCIM_LOOKUP#EMAIL#";
const GSI_KIND: &str = "gsi_kind";
const KIND_USER: &str = "USER";
#[cfg(any(feature = "scim-admin", test))]
const KIND_GROUP: &str = "GROUP";

fn default_tenant() -> String {
    SCIM_TENANT.to_owned()
}

fn default_status() -> String {
    "active".to_owned()
}

/// Wire-compatible projection of `id_vault::idp::types::UserRecord` that preserves IdP-only
/// fields (password hash, TOTP, passkeys, principal tags) across SCIM mutations.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct IdpUserRow {
    #[serde(default = "default_tenant")]
    tenant: String,
    user_id: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    email_verified: bool,
    #[serde(default)]
    email_verified_at_ms: Option<u64>,
    #[serde(default = "default_status")]
    status: String,
    #[serde(default)]
    created_at_ms: u64,
    #[serde(default)]
    updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    scim_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    scim_roles: Vec<String>,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

impl IdpUserRow {
    fn from_scim(user: &ScimUserRecord, existing: Option<Self>) -> Self {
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

    fn into_scim(self) -> ScimUserRecord {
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
struct IdpGroupRow {
    #[serde(default = "default_tenant")]
    tenant: String,
    group_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    group_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    external_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    scim_members: Vec<ScimGroupMember>,
    #[serde(default)]
    created_at_ms: u64,
    #[serde(default)]
    updated_at_ms: u64,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

#[cfg(any(feature = "scim-admin", test))]
impl IdpGroupRow {
    fn from_scim(group: &ScimGroupRecord, existing: Option<Self>) -> Self {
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

    fn into_scim(self) -> ScimGroupRecord {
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

pub(crate) struct IdpDirectoryStore {
    tables: PlatformTableClient,
    table_id: OnceLock<TableId>,
}

impl IdpDirectoryStore {
    pub(crate) fn new(tables: PlatformTableClient) -> Self {
        Self {
            tables,
            table_id: OnceLock::new(),
        }
    }

    fn table_id(&self) -> Result<TableId> {
        if let Some(&tid) = self.table_id.get() {
            return Ok(tid);
        }
        let tid = self.tables.ensure_table(&idp_directory_spec())?;
        let _ = self.table_id.set(tid);
        Ok(tid)
    }

    fn resolve_table_id_for_read(&self) -> Result<Option<TableId>> {
        if let Some(&tid) = self.table_id.get() {
            return Ok(Some(tid));
        }
        let Some(tid) = self.tables.ensure_or_resolve(&idp_directory_spec())? else {
            return Ok(None);
        };
        let _ = self.table_id.set(tid);
        Ok(Some(tid))
    }

    pub(crate) fn get_user(&self, id: &str) -> Result<Option<(ScimUserRecord, Option<Vec<u8>>)>> {
        let Some((row, rev)) = self.get_row::<IdpUserRow>(KIND_USER, id)? else {
            return Ok(None);
        };
        Ok(Some((row.into_scim(), rev)))
    }

    pub(crate) fn list_users(&self, max_items: usize) -> Result<Vec<ScimUserRecord>> {
        let rows: Vec<IdpUserRow> = self.list_kind(KIND_USER, max_items, |r| r)?;
        Ok(rows
            .into_iter()
            .filter(|r| r.tenant == SCIM_TENANT)
            .map(IdpUserRow::into_scim)
            .collect())
    }

    /// Strongly consistent (`consistent_read: true`) authoritative user status lookup.
    pub(crate) fn lookup_user_live(&self, identity: &Identity) -> Result<Option<ScimEnrichment>> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return if identity.tenant.is_some() {
                Ok(Some(ScimEnrichment {
                    user_id: identity.subject.clone(),
                    active: false,
                    display_name: None,
                    email: None,
                    groups: Vec::new(),
                    roles: Vec::new(),
                }))
            } else {
                Ok(None)
            };
        };

        if let Some(tenant) = identity.tenant.as_deref() {
            let pk = format!("USER#{tenant}#{}", identity.subject);
            let Some(item) = self.get_item(tid, &pk, SK_META)? else {
                return Ok(Some(ScimEnrichment {
                    user_id: identity.subject.clone(),
                    active: false,
                    display_name: None,
                    email: None,
                    groups: Vec::new(),
                    roles: Vec::new(),
                }));
            };
            let row: IdpUserRow = decode_payload(&item)?;
            return Ok(Some(scim_enrichment_from_user(&row.into_scim())));
        }

        let mut candidate_ids = BTreeSet::new();
        let mut lookup_pks = vec![
            format!("{PK_SCIM_LOOKUP_EXT}{}", identity.subject),
            format!("{PK_SCIM_LOOKUP_UNAME}{}", identity.subject),
        ];
        if let Some(email) = identity.email.as_deref().filter(|e| !e.is_empty()) {
            lookup_pks.push(format!("{PK_SCIM_LOOKUP_EMAIL}{email}"));
        }
        for pk in &lookup_pks {
            self.collect_lookup_user_ids(tid, pk, &mut candidate_ids)?;
        }
        // Also check direct primary key `USER#root#{subject}` for users whose id == subject.
        candidate_ids.insert(identity.subject.clone());

        let mut active_match: Option<ScimEnrichment> = None;
        for user_id in candidate_ids {
            let pk = format!("USER#{SCIM_TENANT}#{user_id}");
            let Some(item) = self.get_item(tid, &pk, SK_META)? else {
                continue;
            };
            let row: IdpUserRow = decode_payload(&item)?;
            if row.tenant != SCIM_TENANT {
                continue;
            }
            let rec = row.into_scim();
            if !matches_scim_user(&rec, identity) && rec.id != identity.subject {
                continue;
            }
            let enrichment = scim_enrichment_from_user(&rec);
            if !enrichment.active {
                return Ok(Some(enrichment));
            }
            if active_match.is_none() {
                active_match = Some(enrichment);
            }
        }
        Ok(active_match)
    }

    fn collect_lookup_user_ids(
        &self,
        table_id: TableId,
        lookup_pk: &str,
        out: &mut BTreeSet<String>,
    ) -> Result<()> {
        let mut cursor = None;
        loop {
            let resp = self.tables.tables().query(&QueryReq {
                table_id,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "pk = :pk".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":pk".to_owned(),
                        AttributeValue::S(lookup_pk.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: 64,
                exclusive_start_key: cursor,
            })?;
            for item in resp.items {
                if let Some(AttributeValue::S(uid)) = item.get("sk")
                    && !uid.is_empty()
                {
                    out.insert(uid.clone());
                }
            }
            if resp.last_evaluated_key.is_none() {
                break;
            }
            cursor = resp.last_evaluated_key;
        }
        Ok(())
    }

    pub(crate) fn update_user(
        &self,
        user: &ScimUserRecord,
        expected_rev: Option<&[u8]>,
    ) -> Result<()> {
        let existing = self.get_row(KIND_USER, &user.id)?.map(|(r, _)| r);
        let row = IdpUserRow::from_scim(user, existing.clone());
        self.put_user_row(&row, existing.as_ref(), expected_rev.map(rev_condition))
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) fn delete_user(&self, id: &str, expected_rev: Option<&[u8]>) -> Result<()> {
        let tid = self.table_id()?;
        let existing = self.get_row::<IdpUserRow>(KIND_USER, id)?.map(|(r, _)| r);
        let pk = format!("USER#{SCIM_TENANT}#{id}");
        let mut actions = vec![TransactWriteAction::Delete {
            table_id: tid,
            key: TableKey {
                pk: KeyScalar::String(pk),
                sk: Some(KeyScalar::String(SK_META.to_owned())),
            },
            condition: expected_rev.map(rev_condition),
        }];
        if let Some(prev) = existing.as_ref() {
            for lookup_pk in scim_lookup_pks(prev) {
                actions.push(TransactWriteAction::Delete {
                    table_id: tid,
                    key: TableKey {
                        pk: KeyScalar::String(lookup_pk),
                        sk: Some(KeyScalar::String(prev.user_id.clone())),
                    },
                    condition: None,
                });
            }
        }
        self.tables.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })?;
        Ok(())
    }

    fn put_user_row(
        &self,
        row: &IdpUserRow,
        prev: Option<&IdpUserRow>,
        condition: Option<ConditionExpr>,
    ) -> Result<()> {
        let tid = self.table_id()?;
        let payload = serde_json::to_string(row).map_err(Error::backend)?;
        let rev = ChunkId::from_bytes(payload.as_bytes()).0.to_vec();
        let pk = format!("USER#{}#{}", row.tenant, row.user_id);
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            ("sk".to_owned(), AttributeValue::S(SK_META.to_owned())),
            (
                "entity_kind".to_owned(),
                AttributeValue::S(KIND_USER.to_owned()),
            ),
            (
                "entity_sk".to_owned(),
                AttributeValue::S(format!("{}#{}", row.tenant, row.user_id)),
            ),
            ("payload".to_owned(), AttributeValue::S(payload)),
            ("rev".to_owned(), AttributeValue::B(rev)),
        ]);
        if !row.email.is_empty() {
            let email_key = match row.email.split_once('@') {
                Some((local, domain)) => format!("{local}@{}", domain.to_ascii_lowercase()),
                None => row.email.clone(),
            };
            item.insert(
                "gsi_email_pk".to_owned(),
                AttributeValue::S(format!("{}#{email_key}", row.tenant)),
            );
        }
        let check_req = PutItemReq {
            table_id: tid,
            item: item.clone(),
            condition: condition.clone(),
            return_values: ReturnValues::None,
        };
        check_req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;

        let old_pks = prev.map(scim_lookup_pks).unwrap_or_default();
        let new_pks = scim_lookup_pks(row);
        let mut actions = Vec::with_capacity(1 + new_pks.len() + old_pks.len());
        actions.push(TransactWriteAction::Put {
            table_id: tid,
            item,
            condition,
        });
        for lookup_pk in new_pks.difference(&old_pks) {
            actions.push(TransactWriteAction::Put {
                table_id: tid,
                item: BTreeMap::from([
                    ("pk".to_owned(), AttributeValue::S(lookup_pk.clone())),
                    ("sk".to_owned(), AttributeValue::S(row.user_id.clone())),
                ]),
                condition: None,
            });
        }
        for stale_pk in old_pks.difference(&new_pks) {
            actions.push(TransactWriteAction::Delete {
                table_id: tid,
                key: TableKey {
                    pk: KeyScalar::String(stale_pk.clone()),
                    sk: Some(KeyScalar::String(row.user_id.clone())),
                },
                condition: None,
            });
        }
        self.tables.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })?;
        Ok(())
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) fn get_group(&self, id: &str) -> Result<Option<(ScimGroupRecord, Option<Vec<u8>>)>> {
        let Some((row, rev)) = self.get_row::<IdpGroupRow>(KIND_GROUP, id)? else {
            return Ok(None);
        };
        Ok(Some((row.into_scim(), rev)))
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) fn list_groups(&self, max_items: usize) -> Result<Vec<ScimGroupRecord>> {
        self.list_kind(KIND_GROUP, max_items, IdpGroupRow::into_scim)
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) fn update_group(
        &self,
        group: &ScimGroupRecord,
        expected_rev: Option<&[u8]>,
    ) -> Result<()> {
        let existing = self.get_row(KIND_GROUP, &group.id)?.map(|(r, _)| r);
        let row = IdpGroupRow::from_scim(group, existing);
        self.put_group_row(&group.id, &row, expected_rev.map(rev_condition))
    }

    #[cfg(any(feature = "scim-admin", test))]
    pub(crate) fn delete_group(&self, id: &str, expected_rev: Option<&[u8]>) -> Result<()> {
        let tid = self.table_id()?;
        let pk = format!("GROUP#{SCIM_TENANT}#{id}");
        self.delete_item(tid, &pk, SK_META, expected_rev.map(rev_condition))
    }

    #[cfg(any(feature = "scim-admin", test))]
    fn put_group_row(
        &self,
        key_id: &str,
        row: &IdpGroupRow,
        condition: Option<ConditionExpr>,
    ) -> Result<()> {
        let tid = self.table_id()?;
        let payload = serde_json::to_string(row).map_err(Error::backend)?;
        let rev = ChunkId::from_bytes(payload.as_bytes()).0.to_vec();
        let pk = format!("GROUP#{}#{key_id}", row.tenant);
        let item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            ("sk".to_owned(), AttributeValue::S(SK_META.to_owned())),
            (
                "entity_kind".to_owned(),
                AttributeValue::S(KIND_GROUP.to_owned()),
            ),
            (
                "entity_sk".to_owned(),
                AttributeValue::S(format!("{}#{key_id}", row.tenant)),
            ),
            (
                "gsi_tenant_group_pk".to_owned(),
                AttributeValue::S(format!("{}#{}", row.tenant, row.group_name)),
            ),
            ("payload".to_owned(), AttributeValue::S(payload)),
            ("rev".to_owned(), AttributeValue::B(rev)),
        ]);
        self.put_item(tid, item, condition)
    }

    pub(super) fn list_tokens(&self, max_items: usize) -> Result<Vec<ScimTokenRecord>> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let resp = self.tables.tables().query(&QueryReq {
                table_id: tid,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "pk = :pk".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":pk".to_owned(),
                        AttributeValue::S(PK_SCIM_TOKEN.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: max_items.saturating_sub(out.len()).clamp(1, 128),
                exclusive_start_key: cursor,
            })?;
            for item in resp.items {
                out.push(decode_payload(&item)?);
            }
            if resp.last_evaluated_key.is_none() || out.len() >= max_items {
                break;
            }
            cursor = resp.last_evaluated_key;
        }
        Ok(out)
    }

    pub(super) fn get_token(&self, id: &str) -> Result<Option<(ScimTokenRecord, Option<Vec<u8>>)>> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return Ok(None);
        };
        let Some(item) = self.get_item(tid, PK_SCIM_TOKEN, id)? else {
            return Ok(None);
        };
        let rec: ScimTokenRecord = decode_payload(&item)?;
        Ok(Some((rec, extract_rev(&item))))
    }

    pub(super) fn create_token(&self, rec: &ScimTokenRecord, max_tokens: u64) -> Result<()> {
        let current = self.list_tokens(max_tokens.saturating_add(1) as usize)?;
        if current.len() as u64 >= max_tokens {
            return Err(Error::ResourceExhausted(
                "authority record quota reached".into(),
            ));
        }
        self.put_token(rec, Some(absent_condition()))
    }

    pub(super) fn update_token(
        &self,
        rec: &ScimTokenRecord,
        expected_rev: Option<&[u8]>,
    ) -> Result<()> {
        self.put_token(rec, expected_rev.map(rev_condition))
    }

    fn put_token(&self, rec: &ScimTokenRecord, condition: Option<ConditionExpr>) -> Result<()> {
        let tid = self.table_id()?;
        let payload = serde_json::to_string(rec).map_err(Error::backend)?;
        let rev = ChunkId::from_bytes(payload.as_bytes()).0.to_vec();
        let item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(PK_SCIM_TOKEN.to_owned())),
            ("sk".to_owned(), AttributeValue::S(rec.id.clone())),
            ("payload".to_owned(), AttributeValue::S(payload)),
            ("rev".to_owned(), AttributeValue::B(rev)),
        ]);
        self.put_item(tid, item, condition)
    }

    fn get_row<R: serde::de::DeserializeOwned>(
        &self,
        kind: &str,
        id: &str,
    ) -> Result<Option<(R, Option<Vec<u8>>)>> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return Ok(None);
        };
        let pk = format!("{kind}#{SCIM_TENANT}#{id}");
        let Some(item) = self.get_item(tid, &pk, SK_META)? else {
            return Ok(None);
        };
        Ok(Some((decode_payload(&item)?, extract_rev(&item))))
    }

    fn get_item(&self, table_id: TableId, pk: &str, sk: &str) -> Result<Option<Item>> {
        Ok(self
            .tables
            .tables()
            .get_item(&GetItemReq {
                table_id,
                key: TableKey {
                    pk: KeyScalar::String(pk.to_owned()),
                    sk: Some(KeyScalar::String(sk.to_owned())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })?
            .item)
    }

    fn put_item(
        &self,
        table_id: TableId,
        item: Item,
        condition: Option<ConditionExpr>,
    ) -> Result<()> {
        let req = PutItemReq {
            table_id,
            item,
            condition,
            return_values: ReturnValues::None,
        };
        req.validate_with_limit(MAX_PLATFORM_ITEM_BYTES)?;
        self.tables.tables().put_item(&req)?;
        Ok(())
    }

    #[cfg(any(feature = "scim-admin", test))]
    fn delete_item(
        &self,
        table_id: TableId,
        pk: &str,
        sk: &str,
        condition: Option<ConditionExpr>,
    ) -> Result<()> {
        self.tables.tables().delete_item(&DeleteItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String(pk.to_owned()),
                sk: Some(KeyScalar::String(sk.to_owned())),
            },
            condition,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    fn list_kind<R: serde::de::DeserializeOwned, T>(
        &self,
        kind: &str,
        max_items: usize,
        into_record: impl Fn(R) -> T,
    ) -> Result<Vec<T>> {
        let Some(tid) = self.resolve_table_id_for_read()? else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        let mut cursor = None;
        loop {
            let resp = self.tables.tables().query(&QueryReq {
                table_id: tid,
                index_name: Some(GSI_KIND.to_owned()),
                key_condition: KeyCondition {
                    expression: "#gpk = :v".to_owned(),
                    expr_attr_names: BTreeMap::from([(
                        "#gpk".to_owned(),
                        "entity_kind".to_owned(),
                    )]),
                    expr_attr_values: BTreeMap::from([(
                        ":v".to_owned(),
                        AttributeValue::S(kind.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: false,
                scan_index_forward: true,
                limit: max_items.saturating_sub(out.len()).clamp(1, 256),
                exclusive_start_key: cursor,
            })?;
            for item in resp.items {
                out.push(into_record(decode_payload(&item)?));
            }
            if resp.last_evaluated_key.is_none() || out.len() >= max_items {
                break;
            }
            cursor = resp.last_evaluated_key;
        }
        Ok(out)
    }
}

fn scim_enrichment_from_user(user: &ScimUserRecord) -> ScimEnrichment {
    ScimEnrichment {
        user_id: user.id.clone(),
        active: user.active,
        display_name: user.display_name.clone(),
        email: user.email.clone(),
        groups: Vec::new(),
        roles: Vec::new(),
    }
}

fn scim_lookup_pks(row: &IdpUserRow) -> BTreeSet<String> {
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

fn decode_payload<T: serde::de::DeserializeOwned>(item: &Item) -> Result<T> {
    let Some(AttributeValue::S(raw)) = item.get("payload") else {
        return Err(Error::Corruption(
            "missing string payload in _gamja.idp.directory".into(),
        ));
    };
    serde_json::from_str(raw)
        .map_err(|_| Error::Corruption("corrupt JSON payload in _gamja.idp.directory".into()))
}

fn extract_rev(item: &Item) -> Option<Vec<u8>> {
    match item.get("rev") {
        Some(AttributeValue::B(b)) => Some(b.clone()),
        _ => None,
    }
}

fn absent_condition() -> ConditionExpr {
    ConditionExpr {
        expression: "attribute_not_exists(pk)".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::new(),
    }
}

fn rev_condition(rev: &[u8]) -> ConditionExpr {
    ConditionExpr {
        expression: "rev = :expected_rev".to_owned(),
        expr_attr_names: BTreeMap::new(),
        expr_attr_values: BTreeMap::from([(
            ":expected_rev".to_owned(),
            AttributeValue::B(rev.to_vec()),
        )]),
    }
}
#[cfg(test)]
mod tests;
