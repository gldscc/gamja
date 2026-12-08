//! Backend port trait and TablePort / Unavailable strategies for `UserOpsService`.

#[cfg(test)]
use crate::shared::controller_unavailable;
use crate::user_volumes_hooks::VolumeOwnerMeta;
use contracts::table::{
    AttributeValue, DeleteItemReq, GetItemReq, Item, KeyCondition, KeyScalar, MAX_QUERY_LIMIT,
    PlatformTableClient, PutItemReq, QueryReq, ReturnValues, TableKey,
    platform_specs::console_owners_spec,
};
use model::{Error, Result};
use std::{collections::BTreeMap, mem};

const KIND_TABLE_OWNER: &str = "table";
const KIND_BRANCH_OWNER: &str = "branch";
const KIND_AUTORAG_OWNER: &str = "autorag";
const KIND_VOLUME_OWNER: &str = "volume";
const MAX_OWNER_SCAN_PAGES: usize = 32;

/// Persistence port for User Space table/branch/autorag/volume ownership metadata.
///
/// Never stores standalone block volumes or snapshots; real volumes and COW snapshots
/// live exclusively in `gamja-agent`'s `pool::block` and `BranchStore`.
pub(crate) trait UserStateBackend: Send + Sync {
    #[cfg(test)]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>>;
    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()>;
    fn remove_table_owner(&self, table: &str) -> Result<()>;
    fn load_branch_owners(&self) -> Result<BTreeMap<String, String>>;
    fn save_branch_owner(&self, branch_id: &str, owner: &str) -> Result<()>;
    fn remove_branch_owner(&self, branch_id: &str) -> Result<()>;
    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>>;
    fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> Result<()>;
    fn remove_autorag_owner(&self, policy_id: &str) -> Result<()>;
    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>>;
    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>>;
    #[cfg(test)]
    fn save_volume_meta(&self, volume_id: &str, meta: &VolumeOwnerMeta) -> Result<()>;
}

/// Durable `_gamja.console.owners`-backed User Space metadata backend.
pub(crate) struct TableUserStateBackend {
    tables: PlatformTableClient,
}

impl TableUserStateBackend {
    pub(crate) fn new(tables: PlatformTableClient) -> Self {
        Self { tables }
    }

    fn key(kind: &str, resource_id: &str) -> TableKey {
        TableKey {
            pk: KeyScalar::String(kind.to_owned()),
            sk: Some(KeyScalar::String(resource_id.to_owned())),
        }
    }

    fn put_record(&self, kind: &str, resource_id: &str, bytes: &[u8]) -> Result<()> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        let mut item = Item::new();
        item.insert(
            "resource_kind".to_owned(),
            AttributeValue::S(kind.to_owned()),
        );
        item.insert(
            "resource_id".to_owned(),
            AttributeValue::S(resource_id.to_owned()),
        );
        item.insert("val".to_owned(), AttributeValue::B(bytes.to_vec()));
        self.tables.tables().put_item(&PutItemReq {
            table_id,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    fn delete_record(&self, kind: &str, resource_id: &str) -> Result<()> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        self.tables.tables().delete_item(&DeleteItemReq {
            table_id,
            key: Self::key(kind, resource_id),
            condition: None,
            return_values: ReturnValues::None,
        })?;
        Ok(())
    }

    fn get_record(&self, kind: &str, resource_id: &str) -> Result<Option<Vec<u8>>> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        let resp = self.tables.tables().get_item(&GetItemReq {
            table_id,
            key: Self::key(kind, resource_id),
            consistent_read: true,
            projection_expr: None,
            expr_attr_names: BTreeMap::new(),
        })?;
        Ok(resp.item.and_then(|it| match it.get("val") {
            Some(AttributeValue::B(b)) => Some(b.clone()),
            _ => None,
        }))
    }

    fn list_records(&self, kind: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let table_id = self.tables.ensure_table(&console_owners_spec())?;
        let mut out = Vec::new();
        let mut cursor = None;
        for _ in 0..MAX_OWNER_SCAN_PAGES {
            let mut resp = self.tables.tables().query(&QueryReq {
                table_id,
                index_name: None,
                key_condition: KeyCondition {
                    expression: "resource_kind = :k".to_owned(),
                    expr_attr_names: BTreeMap::new(),
                    expr_attr_values: BTreeMap::from([(
                        ":k".to_owned(),
                        AttributeValue::S(kind.to_owned()),
                    )]),
                },
                filter: None,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
                scan_index_forward: true,
                consistent_read: true,
                limit: MAX_QUERY_LIMIT,
                exclusive_start_key: mem::take(&mut cursor),
            })?;
            for item in resp.items.drain(..) {
                if let (Some(AttributeValue::S(sk)), Some(AttributeValue::B(val))) =
                    (item.get("resource_id"), item.get("val"))
                {
                    out.push((sk.clone(), val.clone()));
                }
            }
            if resp.last_evaluated_key.is_none() {
                return Ok(out);
            }
            cursor = resp.last_evaluated_key;
        }
        Err(Error::ResourceExhausted(
            format!(
                "owner metadata scan for kind '{kind}' exceeded page cap ({MAX_OWNER_SCAN_PAGES})"
            )
            .into(),
        ))
    }

    fn load_str_owners(&self, kind: &str) -> Result<BTreeMap<String, String>> {
        let mut map = BTreeMap::new();
        for (sk, raw) in self.list_records(kind)? {
            if let Ok(owner) = String::from_utf8(raw) {
                map.insert(sk, owner);
            }
        }
        Ok(map)
    }
}

impl UserStateBackend for TableUserStateBackend {
    #[cfg(test)]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        self.load_str_owners(KIND_TABLE_OWNER)
    }

    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.put_record(KIND_TABLE_OWNER, table, owner.as_bytes())
    }

    fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.delete_record(KIND_TABLE_OWNER, table)
    }

    fn load_branch_owners(&self) -> Result<BTreeMap<String, String>> {
        self.load_str_owners(KIND_BRANCH_OWNER)
    }

    fn save_branch_owner(&self, branch_id: &str, owner: &str) -> Result<()> {
        self.put_record(KIND_BRANCH_OWNER, branch_id, owner.as_bytes())
    }

    fn remove_branch_owner(&self, branch_id: &str) -> Result<()> {
        self.delete_record(KIND_BRANCH_OWNER, branch_id)
    }

    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>> {
        self.load_str_owners(KIND_AUTORAG_OWNER)
    }

    fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> Result<()> {
        self.put_record(KIND_AUTORAG_OWNER, policy_id, owner.as_bytes())
    }

    fn remove_autorag_owner(&self, policy_id: &str) -> Result<()> {
        self.delete_record(KIND_AUTORAG_OWNER, policy_id)
    }

    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>> {
        let mut map = BTreeMap::new();
        for (vol_id, raw) in self.list_records(KIND_VOLUME_OWNER)? {
            if let Ok(meta) = serde_json::from_slice::<VolumeOwnerMeta>(&raw) {
                map.insert(vol_id, meta);
            }
        }
        Ok(map)
    }

    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        let Some(raw) = self.get_record(KIND_VOLUME_OWNER, volume_id)? else {
            return Ok(None);
        };
        Ok(serde_json::from_slice::<VolumeOwnerMeta>(&raw).ok())
    }

    #[cfg(test)]
    fn save_volume_meta(&self, volume_id: &str, meta: &VolumeOwnerMeta) -> Result<()> {
        let bytes = serde_json::to_vec(meta).map_err(model::Error::backend)?;
        self.put_record(KIND_VOLUME_OWNER, volume_id, &bytes)
    }
}

/// Fail-closed User Space metadata backend used when no durable table client is configured.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct UnavailableUserStateBackend;

#[cfg(test)]
impl UserStateBackend for UnavailableUserStateBackend {
    #[cfg(test)]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        Err(controller_unavailable())
    }

    fn save_table_owner(&self, _table: &str, _owner: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_table_owner(&self, _table: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn load_branch_owners(&self) -> Result<BTreeMap<String, String>> {
        Err(controller_unavailable())
    }

    fn save_branch_owner(&self, _branch_id: &str, _owner: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_branch_owner(&self, _branch_id: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>> {
        Err(controller_unavailable())
    }

    fn save_autorag_owner(&self, _policy_id: &str, _owner: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn remove_autorag_owner(&self, _policy_id: &str) -> Result<()> {
        Err(controller_unavailable())
    }

    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>> {
        Err(controller_unavailable())
    }

    fn find_volume_meta(&self, _volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        Err(controller_unavailable())
    }

    #[cfg(test)]
    fn save_volume_meta(&self, _volume_id: &str, _meta: &VolumeOwnerMeta) -> Result<()> {
        Err(controller_unavailable())
    }
}

#[cfg(test)]
#[derive(Default)]
struct InMemoryUserState {
    table_owners: BTreeMap<String, String>,
    branch_owners: BTreeMap<String, String>,
    autorag_owners: BTreeMap<String, String>,
    volume_meta: BTreeMap<String, VolumeOwnerMeta>,
}

/// Test-only in-memory User Space metadata backend.
#[cfg(test)]
#[derive(Default)]
pub(crate) struct InMemoryUserStateBackend {
    state: parking_lot::Mutex<InMemoryUserState>,
}

#[cfg(test)]
impl UserStateBackend for InMemoryUserStateBackend {
    #[cfg(test)]
    fn load_table_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.state.lock().table_owners.clone())
    }

    fn save_table_owner(&self, table: &str, owner: &str) -> Result<()> {
        self.state
            .lock()
            .table_owners
            .insert(table.to_owned(), owner.to_owned());
        Ok(())
    }

    fn remove_table_owner(&self, table: &str) -> Result<()> {
        self.state.lock().table_owners.remove(table);
        Ok(())
    }

    fn load_branch_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.state.lock().branch_owners.clone())
    }

    fn save_branch_owner(&self, branch_id: &str, owner: &str) -> Result<()> {
        self.state
            .lock()
            .branch_owners
            .insert(branch_id.to_owned(), owner.to_owned());
        Ok(())
    }

    fn remove_branch_owner(&self, branch_id: &str) -> Result<()> {
        self.state.lock().branch_owners.remove(branch_id);
        Ok(())
    }

    fn load_autorag_owners(&self) -> Result<BTreeMap<String, String>> {
        Ok(self.state.lock().autorag_owners.clone())
    }

    fn save_autorag_owner(&self, policy_id: &str, owner: &str) -> Result<()> {
        self.state
            .lock()
            .autorag_owners
            .insert(policy_id.to_owned(), owner.to_owned());
        Ok(())
    }

    fn remove_autorag_owner(&self, policy_id: &str) -> Result<()> {
        self.state.lock().autorag_owners.remove(policy_id);
        Ok(())
    }

    fn load_volume_meta(&self) -> Result<BTreeMap<String, VolumeOwnerMeta>> {
        Ok(self.state.lock().volume_meta.clone())
    }

    fn find_volume_meta(&self, volume_id: &str) -> Result<Option<VolumeOwnerMeta>> {
        Ok(self.state.lock().volume_meta.get(volume_id).cloned())
    }

    fn save_volume_meta(&self, volume_id: &str, meta: &VolumeOwnerMeta) -> Result<()> {
        self.state
            .lock()
            .volume_meta
            .insert(volume_id.to_owned(), meta.clone());
        Ok(())
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use contracts::{
        table::{
            AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
            CommitTransactReq, DeleteItemResp, EnsurePlatformTablesReply,
            EnsurePlatformTablesRequest, GetItemResp, PlatformTableEnsurePort, PrepareTransactReq,
            PrepareTransactResp, PutItemResp, QueryResp, TableId, TableMetricsSnapshot, TablePort,
            TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
        },
        test_support::MemTable,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    struct PaginatedOwnerTable {
        inner: MemTable,
        pages: usize,
        trailing_cursor: bool,
        queries: Arc<AtomicUsize>,
    }

    impl PlatformTableEnsurePort for PaginatedOwnerTable {
        fn ensure_platform_tables(
            &self,
            req: &EnsurePlatformTablesRequest,
        ) -> Result<EnsurePlatformTablesReply> {
            self.inner.ensure_platform_tables(req)
        }
    }

    impl TablePort for PaginatedOwnerTable {
        fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
            self.inner.put_item(req)
        }
        fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
            self.inner.get_item(req)
        }
        fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
            self.inner.update_item(req)
        }
        fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
            self.inner.delete_item(req)
        }
        fn query(&self, req: &QueryReq) -> Result<QueryResp> {
            let page_idx = self.queries.fetch_add(1, Ordering::SeqCst);
            let kind = match req.key_condition.expr_attr_values.get(":k") {
                Some(AttributeValue::S(k)) => k.as_str(),
                _ => "unknown",
            };
            let resource_id = format!("res-{page_idx:03}");
            let mut item = Item::new();
            item.insert("resource_kind".into(), AttributeValue::S(kind.into()));
            item.insert("resource_id".into(), AttributeValue::S(resource_id.clone()));
            item.insert("val".into(), AttributeValue::B(b"owner-a".to_vec()));
            let has_more = page_idx + 1 < self.pages || self.trailing_cursor;
            let last_evaluated_key =
                has_more.then(|| TableUserStateBackend::key(kind, &resource_id));
            Ok(QueryResp {
                items: vec![item],
                last_evaluated_key,
                scanned_count: 1,
            })
        }
        fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
            self.inner.batch_get(req)
        }
        fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
            self.inner.batch_write(req)
        }
        fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
            self.inner.transact_write(req)
        }
        fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
            self.inner.prepare_transact_item(req)
        }
        fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
            self.inner.commit_transact(req)
        }
        fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
            self.inner.abort_transact(req)
        }
        fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
            self.inner.table_metrics(table_id)
        }
    }

    pub(crate) fn test_paginated_owner_tables(
        pages: usize,
        trailing_cursor: bool,
    ) -> (PlatformTableClient, Arc<AtomicUsize>) {
        let queries = Arc::new(AtomicUsize::new(0));
        let table = Arc::new(PaginatedOwnerTable {
            inner: MemTable::new(),
            pages,
            trailing_cursor,
            queries: queries.clone(),
        });
        (PlatformTableClient::new(table.clone(), table), queries)
    }

    #[test]
    fn list_records_succeeds_at_exact_page_cap_without_continuation() {
        let (tables, queries) = test_paginated_owner_tables(MAX_OWNER_SCAN_PAGES, false);
        let backend = TableUserStateBackend::new(tables);
        let owners = backend
            .load_branch_owners()
            .expect("exact page cap succeeds");
        assert_eq!(owners.len(), MAX_OWNER_SCAN_PAGES);
        assert_eq!(queries.load(Ordering::SeqCst), MAX_OWNER_SCAN_PAGES);
        assert_eq!(owners.get("res-000").map(String::as_str), Some("owner-a"));
        assert_eq!(
            owners
                .get(&format!("res-{:03}", MAX_OWNER_SCAN_PAGES - 1))
                .map(String::as_str),
            Some("owner-a")
        );
    }

    #[test]
    fn list_records_fails_closed_when_page_cap_leaves_continuation_key() {
        for (label, call) in [
            (
                "branch",
                (|b: &TableUserStateBackend| b.load_branch_owners().map(|_| ()))
                    as fn(&TableUserStateBackend) -> Result<()>,
            ),
            ("autorag", |b| b.load_autorag_owners().map(|_| ())),
            ("table", |b| b.load_table_owners().map(|_| ())),
            ("volume", |b| b.load_volume_meta().map(|_| ())),
        ] {
            let (tables, queries) = test_paginated_owner_tables(MAX_OWNER_SCAN_PAGES, true);
            let backend = TableUserStateBackend::new(tables);
            let err = call(&backend).expect_err("truncated owner scan must fail closed");
            assert!(
                matches!(err, Error::ResourceExhausted(ref msg) if msg.contains("page cap")),
                "{label}: expected ResourceExhausted page-cap error, got {err:?}"
            );
            assert_eq!(
                queries.load(Ordering::SeqCst),
                MAX_OWNER_SCAN_PAGES,
                "{label}: scan must stop at MAX_OWNER_SCAN_PAGES"
            );
        }
    }
}
