//! Platform-table persistence adapter for `_gamja.auth.{policies, resource_policies, sessions}`.

use contracts::table::{
    AttributeValue, ConditionExpr, EnsurePlatformTableSpec, FilterExpr, GetItemReq, Item,
    KeyCondition, KeyScalar, MAX_QUERY_LIMIT, PlatformTableClient, PutItemReq, QueryReq,
    ReturnValues, ScanReq, TableId, TableKey, TransactWriteAction, TransactWriteReq,
    platform_specs::{auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec},
};
use model::{ChunkId, Error, Result};
use std::collections::BTreeMap;

pub(crate) type RecordLoader<'a> = &'a dyn Fn(&str) -> Result<Option<Vec<u8>>>;
pub(crate) type RecordVisitor<'a> = dyn FnMut(RecordLoader<'_>) -> Result<()> + 'a;

/// Optimistic concurrency precondition for an [`AuthRecordMutation`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum RecordCondition {
    Missing,
    Revision(ChunkId),
}

/// Conditional write/delete mutation against an [`AuthTable`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuthRecordMutation {
    pub key: String,
    pub condition: RecordCondition,
    pub value: Option<Vec<u8>>,
    pub ttl_secs: Option<u64>,
    pub epoch: Option<u64>,
}

impl AuthRecordMutation {
    pub(crate) fn put(key: impl Into<String>, condition: RecordCondition, value: Vec<u8>) -> Self {
        Self {
            key: key.into(),
            condition,
            value: Some(value),
            ttl_secs: None,
            epoch: None,
        }
    }

    pub(crate) fn delete(key: impl Into<String>, condition: RecordCondition) -> Self {
        Self {
            key: key.into(),
            condition,
            value: None,
            ttl_secs: None,
            epoch: None,
        }
    }

    pub(crate) fn with_epoch(mut self, epoch: u64) -> Self {
        self.epoch = Some(epoch);
        self
    }
}

/// Cursor-paginated key page returned by [`AuthTable::list`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AuthKeyPage {
    pub keys: Vec<String>,
    pub next_cursor: Option<String>,
}

/// Epoch-indexed record returned by GSI `by_epoch` incremental sync queries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EpochRecord {
    pub key: String,
    pub epoch: u64,
    pub value: Vec<u8>,
}

#[derive(Clone, Copy)]
pub(crate) enum AuthTableKind {
    Policies,
    ResourcePolicies,
    Sessions,
}

impl AuthTableKind {
    pub(crate) fn spec(self) -> EnsurePlatformTableSpec {
        match self {
            Self::Policies => auth_policies_spec(),
            Self::ResourcePolicies => auth_resource_policies_spec(),
            Self::Sessions => auth_sessions_spec(),
        }
    }

    fn split_key(self, key: &str) -> (String, String) {
        match self {
            Self::Policies => {
                if let Some(tail) = key.strip_prefix("authz/v1/ns/") {
                    if let Some((ns, rest)) = tail.split_once('/') {
                        return (format!("ns:{ns}"), rest.to_owned());
                    }
                    return ("namespaces".to_owned(), tail.to_owned());
                }
                if key == "authz/v1/epoch" {
                    return ("meta".to_owned(), "epoch".to_owned());
                }
                if key == "authz/v1/meta/ns_count" {
                    return ("meta".to_owned(), "ns_count".to_owned());
                }
                ("other".to_owned(), key.to_owned())
            }
            Self::ResourcePolicies => {
                if let Some(bucket) = key.strip_prefix("authz-resource/v1/s3/") {
                    return ("s3".to_owned(), bucket.to_owned());
                }
                if key == "authz-resource/v1/epoch" {
                    return ("meta".to_owned(), "epoch".to_owned());
                }
                ("other".to_owned(), key.to_owned())
            }
            Self::Sessions => {
                if let Some(rest) = key.strip_prefix("auth/v1/scim/")
                    && let Some((sub, id)) = rest.split_once('/')
                {
                    return (format!("scim/{sub}"), id.to_owned());
                }
                if let Some(rest) = key.strip_prefix("auth/v1/") {
                    if let Some((seg, tail)) = rest.split_once('/') {
                        return (seg.to_owned(), tail.to_owned());
                    }
                    return ("meta".to_owned(), format!("v1/{rest}"));
                }
                if let Some(leaf) = key.strip_prefix("auth/")
                    && !leaf.contains('/')
                {
                    return ("meta".to_owned(), leaf.to_owned());
                }
                ("other".to_owned(), key.to_owned())
            }
        }
    }

    fn split_prefix(self, prefix: &str) -> (Option<String>, String) {
        match self {
            Self::Policies => {
                if prefix == "authz/v1/ns/" {
                    return (Some("namespaces".to_owned()), String::new());
                }
                if let Some(tail) = prefix.strip_prefix("authz/v1/ns/")
                    && let Some((ns, sub_prefix)) = tail.split_once('/')
                {
                    return (Some(format!("ns:{ns}")), sub_prefix.to_owned());
                }
                if prefix.starts_with("auth/") {
                    return (Some("other".to_owned()), prefix.to_owned());
                }
                (None, prefix.to_owned())
            }
            Self::ResourcePolicies => {
                if let Some(rest) = prefix.strip_prefix("authz-resource/v1/s3/") {
                    return (Some("s3".to_owned()), rest.to_owned());
                }
                (None, prefix.to_owned())
            }
            Self::Sessions => {
                if let Some(rest) = prefix.strip_prefix("auth/v1/scim/")
                    && let Some((sub, id_prefix)) = rest.split_once('/')
                {
                    return (Some(format!("scim/{sub}")), id_prefix.to_owned());
                }
                if let Some(rest) = prefix.strip_prefix("auth/v1/")
                    && let Some((seg, tail_prefix)) = rest.split_once('/')
                {
                    return (Some(seg.to_owned()), tail_prefix.to_owned());
                }
                if prefix.starts_with("auth/v1/mapping/") || prefix.starts_with("auth/v1/") {
                    return (None, prefix.to_owned());
                }
                (None, prefix.to_owned())
            }
        }
    }
}

/// Platform-table KV + CAS + TTL + `by_epoch` GSI wrapper for `crates/auth`.
#[derive(Clone)]
pub(crate) struct AuthTable {
    client: PlatformTableClient,
    kind: AuthTableKind,
    spec: EnsurePlatformTableSpec,
    #[cfg(test)]
    inline_calls: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl AuthTable {
    pub(crate) fn new(client: PlatformTableClient, kind: AuthTableKind) -> Self {
        Self {
            client,
            kind,
            spec: kind.spec(),
            #[cfg(test)]
            inline_calls: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        }
    }

    #[cfg(test)]
    pub(crate) fn inline_calls(&self) -> usize {
        self.inline_calls.load(std::sync::atomic::Ordering::Acquire)
    }

    fn resolve_ro(&self) -> Result<Option<TableId>> {
        self.client.ensure_or_resolve(&self.spec)
    }

    fn ensure_rw(&self) -> Result<TableId> {
        self.client.ensure_table(&self.spec)
    }

    fn table_key(&self, key: &str) -> TableKey {
        let (pk, sk) = self.kind.split_key(key);
        TableKey {
            pk: KeyScalar::String(pk),
            sk: Some(KeyScalar::String(sk)),
        }
    }

    fn build_item(
        &self,
        key: &str,
        bytes: &[u8],
        ttl_secs: Option<u64>,
        epoch: Option<u64>,
    ) -> Item {
        let (pk, sk) = self.kind.split_key(key);
        let rev = ChunkId::from_bytes(bytes).0.to_vec();
        let mut item = BTreeMap::from([
            ("pk".to_owned(), AttributeValue::S(pk)),
            ("sk".to_owned(), AttributeValue::S(sk)),
            ("full_key".to_owned(), AttributeValue::S(key.to_owned())),
            ("val".to_owned(), AttributeValue::B(bytes.to_vec())),
            ("rev".to_owned(), AttributeValue::B(rev)),
        ]);
        if let Some(ttl) = ttl_secs.or_else(|| infer_ttl_secs(self.kind, key, bytes)) {
            item.insert("ttl_secs".to_owned(), AttributeValue::N(ttl.to_string()));
        }
        if let Some(ep) = epoch {
            item.insert(
                "epoch_bucket".to_owned(),
                AttributeValue::S("all".to_owned()),
            );
            item.insert("epoch".to_owned(), AttributeValue::N(ep.to_string()));
        }
        item
    }

    fn build_condition(&self, cond: &RecordCondition) -> Option<ConditionExpr> {
        match cond {
            RecordCondition::Missing => Some(ConditionExpr {
                expression: "attribute_not_exists(pk)".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::new(),
            }),
            RecordCondition::Revision(rev) => Some(ConditionExpr {
                expression: "rev = :rev".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([(
                    ":rev".to_owned(),
                    AttributeValue::B(rev.0.to_vec()),
                )]),
            }),
        }
    }

    pub(crate) fn load(&self, key: &str) -> Result<Option<Vec<u8>>> {
        let Some(table_id) = self.resolve_ro()? else {
            return Ok(None);
        };
        let resp = self.client.tables().get_item(&GetItemReq {
            table_id,
            key: self.table_key(key),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        let Some(item) = resp.item else {
            return Ok(None);
        };
        match item.get("val") {
            Some(AttributeValue::B(bytes)) => Ok(Some(bytes.clone())),
            _ => Err(Error::Corruption(
                "auth table item missing binary 'val'".into(),
            )),
        }
    }

    pub(crate) fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        let table_id = self.ensure_rw()?;
        let item = self.build_item(key, bytes, None, None);
        self.client.tables().put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    pub(crate) fn read_inline(&self, visit: &mut RecordVisitor<'_>) -> Result<()> {
        #[cfg(test)]
        self.inline_calls
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        visit(&|key| self.load(key))
    }

    pub(crate) fn apply(&self, changes: &[AuthRecordMutation]) -> Result<()> {
        if changes.is_empty() {
            return Ok(());
        }
        let table_id = self.ensure_rw()?;
        let mut actions = Vec::with_capacity(changes.len());
        for change in changes {
            let condition = self.build_condition(&change.condition);
            let action = match &change.value {
                Some(bytes) => TransactWriteAction::Put {
                    table_id,
                    item: self.build_item(&change.key, bytes, change.ttl_secs, change.epoch),
                    condition,
                },
                None => TransactWriteAction::Delete {
                    table_id,
                    key: self.table_key(&change.key),
                    condition,
                },
            };
            actions.push(action);
        }
        self.client.tables().transact_write(&TransactWriteReq {
            client_request_token: None,
            items: actions,
        })?;
        Ok(())
    }

    pub(crate) fn list(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<AuthKeyPage> {
        if limit == 0 {
            return Ok(AuthKeyPage::default());
        }
        let Some(table_id) = self.resolve_ro()? else {
            return Ok(AuthKeyPage::default());
        };
        let capped = limit.min(MAX_QUERY_LIMIT);
        let (pk_opt, sk_prefix) = self.kind.split_prefix(prefix);
        let exclusive_start_key = after.map(|k| self.table_key(k));
        let (items, last_key) = if let Some(pk) = pk_opt {
            let (kc_expr, vals) = if sk_prefix.is_empty() {
                (
                    "pk = :pk".to_owned(),
                    BTreeMap::from([(":pk".to_owned(), AttributeValue::S(pk))]),
                )
            } else {
                (
                    "pk = :pk AND begins_with(sk, :sk)".to_owned(),
                    BTreeMap::from([
                        (":pk".to_owned(), AttributeValue::S(pk)),
                        (":sk".to_owned(), AttributeValue::S(sk_prefix)),
                    ]),
                )
            };
            let resp = self.client.tables().query(&QueryReq {
                table_id,
                index_name: None,
                key_condition: KeyCondition {
                    expression: kc_expr,
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: vals,
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                scan_index_forward: true,
                limit: capped,
                exclusive_start_key,
            })?;
            (resp.items, resp.last_evaluated_key)
        } else {
            let filter = if prefix.is_empty() {
                None
            } else {
                Some(FilterExpr {
                    expression: "begins_with(full_key, :fk)".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":fk".to_owned(),
                        AttributeValue::S(prefix.to_owned()),
                    )]),
                })
            };
            let resp = self.client.tables().scan(&ScanReq {
                table_id,
                index_name: None,
                filter,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                consistent_read: true,
                limit: capped,
                segment: 0,
                total_segments: 1,
                exclusive_start_key,
            })?;
            (resp.items, resp.last_evaluated_key)
        };
        let mut keys = Vec::with_capacity(items.len());
        for item in &items {
            if let Some(AttributeValue::S(full_key)) = item.get("full_key") {
                keys.push(full_key.clone());
            }
        }
        let next_cursor = if last_key.is_some() {
            keys.last().cloned()
        } else {
            None
        };
        Ok(AuthKeyPage { keys, next_cursor })
    }

    /// Incremental sync via GSI `by_epoch` (`epoch_bucket = "all" AND epoch > after_epoch`).
    pub(crate) fn list_since_epoch(
        &self,
        after_epoch: u64,
        limit: usize,
    ) -> Result<Vec<EpochRecord>> {
        let Some(table_id) = self.resolve_ro()? else {
            return Ok(Vec::new());
        };
        let resp = self.client.tables().query(&QueryReq {
            table_id,
            index_name: Some("by_epoch".to_owned()),
            key_condition: KeyCondition {
                expression: "epoch_bucket = :b AND epoch > :ep".to_owned(),
                expr_attr_names: BTreeMap::new(),
                expr_attr_values: BTreeMap::from([
                    (":b".to_owned(), AttributeValue::S("all".to_owned())),
                    (":ep".to_owned(), AttributeValue::N(after_epoch.to_string())),
                ]),
            },
            filter: None,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
            consistent_read: false,
            scan_index_forward: true,
            limit: limit.clamp(1, MAX_QUERY_LIMIT),
            exclusive_start_key: None,
        })?;
        let mut out = Vec::with_capacity(resp.items.len());
        for item in resp.items {
            if let (
                Some(AttributeValue::S(key)),
                Some(AttributeValue::N(ep)),
                Some(AttributeValue::B(val)),
            ) = (item.get("full_key"), item.get("epoch"), item.get("val"))
                && let Ok(epoch) = ep.parse::<u64>()
            {
                out.push(EpochRecord {
                    key: key.clone(),
                    epoch,
                    value: val.clone(),
                });
            }
        }
        Ok(out)
    }
}

fn infer_ttl_secs(kind: AuthTableKind, key: &str, bytes: &[u8]) -> Option<u64> {
    if !matches!(kind, AuthTableKind::Sessions) {
        return None;
    }
    if !(key.starts_with("auth/v1/session/")
        || key.starts_with("auth/v1/flow/")
        || key.starts_with("auth/v1/credential/"))
    {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    val.get("expires")
        .or_else(|| val.get("expires_at"))
        .and_then(|v| v.as_u64())
}
