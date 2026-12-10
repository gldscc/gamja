//! Platform-table persistence adapter for `_gamja.auth.{policies, resource_policies, sessions}`.

use contracts::table::{
    AttributeValue, ConditionExpr, EnsurePlatformTableSpec, GetItemReq, Item, KeyCondition,
    KeyScalar, MAX_QUERY_LIMIT, PlatformTableClient, QueryReq, TableId, TableKey,
    TransactWriteAction, TransactWriteReq,
    platform_specs::{auth_policies_spec, auth_resource_policies_spec, auth_sessions_spec},
};
#[cfg(test)]
use contracts::table::{PutItemReq, ReturnValues};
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
                if let Some(rest) = prefix.strip_prefix("auth/v1/")
                    && let Some((seg, tail_prefix)) = rest.split_once('/')
                {
                    return (Some(seg.to_owned()), tail_prefix.to_owned());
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
            ("key_bucket".to_owned(), AttributeValue::S("all".to_owned())),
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
        resp.item.map(Self::take_value).transpose()
    }

    fn take_value(mut item: Item) -> Result<Vec<u8>> {
        match item.remove("val") {
            Some(AttributeValue::B(bytes)) => Ok(bytes),
            _ => Err(Error::Corruption(
                "auth table item missing binary 'val'".into(),
            )),
        }
    }

    #[cfg(test)]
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
        let (keys, next_cursor) =
            self.query_page(prefix, after, limit, "full_key", |key, _, _| Ok(Some(key)))?;
        Ok(AuthKeyPage { keys, next_cursor })
    }

    pub(crate) fn list_records<T>(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
        decode: impl Fn(&[u8]) -> Result<T>,
    ) -> Result<(Vec<T>, Option<String>)> {
        self.query_page(
            prefix,
            after,
            limit,
            "full_key, val",
            |key, item, primary| {
                if primary {
                    decode(&Self::take_value(item)?).map(Some)
                } else {
                    self.load(&key)?.as_deref().map(&decode).transpose()
                }
            },
        )
    }

    fn query_page<T>(
        &self,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
        primary_projection: &str,
        map: impl Fn(String, Item, bool) -> Result<Option<T>>,
    ) -> Result<(Vec<T>, Option<String>)> {
        if limit == 0 {
            return Ok((Vec::new(), None));
        }
        let Some(table_id) = self.resolve_ro()? else {
            return Ok((Vec::new(), None));
        };
        let (pk_opt, sk_prefix) = self.kind.split_prefix(prefix);
        let primary = pk_opt.is_some();
        let (index_name, partition_attr, partition_value, sort_attr, exclusive_start_key) =
            if let Some(pk) = pk_opt {
                (None, "pk", pk, "sk", after.map(|key| self.table_key(key)))
            } else {
                let start = after.map(|key| TableKey {
                    pk: KeyScalar::String("all".to_owned()),
                    sk: Some(KeyScalar::String(key.to_owned())),
                });
                (
                    Some("by_key".to_owned()),
                    "key_bucket",
                    "all".to_owned(),
                    "full_key",
                    start,
                )
            };
        let mut expression = format!("{partition_attr} = :pk");
        let mut expr_attr_values =
            BTreeMap::from([(":pk".to_owned(), AttributeValue::S(partition_value))]);
        if !sk_prefix.is_empty() {
            expression.push_str(&format!(" AND begins_with({sort_attr}, :sk)"));
            expr_attr_values.insert(":sk".to_owned(), AttributeValue::S(sk_prefix));
        }
        let projection = if primary {
            primary_projection
        } else {
            "full_key"
        };
        let resp = self.client.tables().query(&QueryReq {
            table_id,
            index_name,
            key_condition: KeyCondition {
                expression,
                expr_attr_names: BTreeMap::new(),
                expr_attr_values,
            },
            filter: None,
            projection_expr: Some(projection.to_owned()),
            expr_attr_names: BTreeMap::new(),
            consistent_read: primary,
            scan_index_forward: true,
            limit: limit.min(MAX_QUERY_LIMIT),
            exclusive_start_key,
        })?;
        let mut records = Vec::with_capacity(resp.items.len());
        let mut next_cursor = None;
        let mut rows = resp
            .items
            .into_iter()
            .filter_map(|mut item| match item.remove("full_key") {
                Some(AttributeValue::S(key)) => Some((key, item)),
                _ => None,
            })
            .peekable();
        while let Some((key, item)) = rows.next() {
            if resp.last_evaluated_key.is_some() && rows.peek().is_none() {
                next_cursor = Some(key.clone());
            }
            if let Some(value) = map(key, item, primary)? {
                records.push(value);
            }
        }
        Ok((records, next_cursor))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::CountingMemTable;
    use std::sync::{Arc, atomic::Ordering};

    #[test]
    fn indexed_prefix_listing_uses_primary_and_by_key_gsi_with_zero_scans() -> Result<()> {
        let counting = Arc::new(CountingMemTable::default());
        let client = counting.into_client();
        let sessions = AuthTable::new(client, AuthTableKind::Sessions);

        for (k, v) in [
            ("auth/v1/master", b"m".as_slice()),
            ("auth/v1/session/s1", b"1".as_slice()),
            ("auth/v1/session/s2", b"2".as_slice()),
            ("auth/v1/credential/c1", b"3".as_slice()),
            ("auth/v1/static/ak1", b"4".as_slice()),
        ] {
            sessions.save(k, v)?;
        }

        // Single-partition prefix routes to primary `(pk, sk)` QueryReq.
        let sess_page = sessions.list("auth/v1/session/", None, 10)?;
        assert_eq!(
            sess_page.keys,
            vec![
                "auth/v1/session/s1".to_owned(),
                "auth/v1/session/s2".to_owned()
            ]
        );
        assert_eq!(sess_page.next_cursor, None);

        // Cross-partition `"auth/v1/"` prefix routes to GSI `by_key` with cursor pagination.
        let p1 = sessions.list("auth/v1/", None, 2)?;
        assert_eq!(
            p1.keys,
            vec![
                "auth/v1/credential/c1".to_owned(),
                "auth/v1/master".to_owned(),
            ]
        );
        assert_eq!(p1.next_cursor.as_deref(), Some("auth/v1/master"));

        let p2 = sessions.list("auth/v1/", p1.next_cursor.as_deref(), 10)?;
        assert_eq!(
            p2.keys,
            vec![
                "auth/v1/session/s1".to_owned(),
                "auth/v1/session/s2".to_owned(),
                "auth/v1/static/ak1".to_owned(),
            ]
        );
        assert_eq!(p2.next_cursor, None);

        // Empty prefix also queries GSI `by_key` without any ScanReq.
        let all = sessions.list("", None, 10)?;
        assert_eq!(all.keys.len(), 5);
        assert!(counting.query_calls.load(Ordering::Acquire) >= 4);
        assert_eq!(counting.scan_calls.load(Ordering::Acquire), 0);
        Ok(())
    }
}
