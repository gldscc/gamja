//! Distributed SQL catalog persisted in `_gamja.rdb.{clusters,databases,schemas,tables,indexes,roles,snapshots}`
//! via [`PlatformTableClient`] with optimistic schema-epoch caching.

pub mod codec;
mod ops;
pub mod scram;
pub mod types;

pub use types::{
    ClusterMeta, ColumnDef, DatabaseMeta, ExtensionMeta, IndexMeta, IndexMethod, RoleMeta,
    SchemaMeta, SnapshotMeta, TableConstraint, TableMeta, VectorOpClass,
};

use codec::{CatalogRecord, decode_catalog_record, encode_catalog_record};
use contracts::{
    rdb::{RdbError, RdbErrorCode, RdbResult},
    table::{
        AttributeValue, DeleteItemReq, GetItemReq, KeyCondition, KeyScalar, PlatformTableClient,
        PutItemReq, QueryReq, ReturnValues, TableId, TableKey,
        platform_specs::rdb_platform_table_specs,
    },
};
use model::{cache::ShardedCache, time::now_ms};
use parking_lot::{Mutex, RwLock};
use std::{
    collections::BTreeMap,
    sync::atomic::{AtomicU64, Ordering},
};

const CATALOG_CACHE_CAP: usize = 4096;
const FIRST_USER_OID: u32 = 16384;

#[derive(Clone, Copy, Debug)]
pub(super) struct EnsuredRdbTables {
    pub(super) clusters: TableId,
    pub(super) databases: TableId,
    pub(super) schemas: TableId,
    pub(super) tables: TableId,
    pub(super) indexes: TableId,
    pub(super) roles: TableId,
    pub(super) snapshots: TableId,
}

/// Distributed `_gamja.rdb.*` catalog with schema-epoch caching.
pub struct RdbCatalog {
    pub(super) client: PlatformTableClient,
    tables: Mutex<Option<EnsuredRdbTables>>,
    bootstrapped: Mutex<BTreeMap<String, bool>>,
    schema_epoch: AtomicU64,
    pub(super) db_cache: ShardedCache<(String, String), DatabaseMeta>,
    pub(super) table_cache: ShardedCache<(u32, String, String), TableMeta>,
    pub(super) index_cache: RwLock<BTreeMap<u32, Vec<IndexMeta>>>,
}

impl RdbCatalog {
    pub fn new(client: PlatformTableClient) -> Self {
        Self {
            client,
            tables: Mutex::new(None),
            bootstrapped: Mutex::new(BTreeMap::new()),
            schema_epoch: AtomicU64::new(1),
            db_cache: ShardedCache::new(CATALOG_CACHE_CAP),
            table_cache: ShardedCache::new(CATALOG_CACHE_CAP),
            index_cache: RwLock::new(BTreeMap::new()),
        }
    }

    pub fn schema_epoch(&self) -> u64 {
        self.schema_epoch.load(Ordering::Acquire)
    }

    pub(super) fn bump_epoch(&self, cluster_id: &str) -> RdbResult<u64> {
        let mut cluster = self.get_or_init_cluster(cluster_id)?;
        cluster.schema_epoch = cluster.schema_epoch.saturating_add(1);
        self.save_cluster(&cluster)?;
        self.schema_epoch
            .store(cluster.schema_epoch, Ordering::Release);
        Ok(cluster.schema_epoch)
    }

    pub(super) fn ensure_tables(&self) -> RdbResult<EnsuredRdbTables> {
        let mut guard = self.tables.lock();
        if let Some(t) = *guard {
            return Ok(t);
        }
        let specs = rdb_platform_table_specs();
        let ids = self
            .client
            .ensure_tables(&specs)
            .map_err(RdbError::from_model_error)?;
        if ids.len() != 7 {
            return Err(RdbError::internal("missing ensured _gamja.rdb.* tables"));
        }
        let ensured = EnsuredRdbTables {
            clusters: ids[0],
            databases: ids[1],
            schemas: ids[2],
            tables: ids[3],
            indexes: ids[4],
            roles: ids[5],
            snapshots: ids[6],
        };
        *guard = Some(ensured);
        Ok(ensured)
    }

    /// Ensure default cluster, `postgres` database, `public` schema, `postgres` superuser, and `rds_iam` role exist.
    pub fn ensure_bootstrap(&self, cluster_id: &str) -> RdbResult<()> {
        let cid = normalize_ident(cluster_id, "default");
        if self.bootstrapped.lock().get(&cid).copied().unwrap_or(false) {
            return Ok(());
        }
        let _ = self.get_or_init_cluster(&cid)?;
        if self.get_role(&cid, "postgres")?.is_none() {
            let oid = self.alloc_oid(&cid)?;
            self.put_role(&RoleMeta {
                role_oid: oid,
                cluster_id: cid.clone(),
                name: "postgres".into(),
                can_login: true,
                is_superuser: true,
                scram_verifier: None,
                member_of: Vec::new(),
                created_at_ms: now_ms(),
            })?;
        }
        if self.get_role(&cid, "rds_iam")?.is_none() {
            let oid = self.alloc_oid(&cid)?;
            self.put_role(&RoleMeta {
                role_oid: oid,
                cluster_id: cid.clone(),
                name: "rds_iam".into(),
                can_login: false,
                is_superuser: false,
                scram_verifier: None,
                member_of: Vec::new(),
                created_at_ms: now_ms(),
            })?;
        }
        if self.get_database(&cid, "postgres")?.is_none() {
            let db_id = self.alloc_oid(&cid)?;
            self.put_database(&DatabaseMeta {
                db_id,
                cluster_id: cid.clone(),
                name: "postgres".into(),
                owner: "postgres".into(),
                parent_db_id: None,
                branch_id: None,
                base_snapshot_seq: 0,
                extensions: Vec::new(),
                created_at_ms: now_ms(),
            })?;
            let schema_oid = self.alloc_oid(&cid)?;
            self.put_schema(&SchemaMeta {
                schema_oid,
                db_id,
                name: "public".into(),
                owner: "postgres".into(),
            })?;
        }
        self.bootstrapped.lock().insert(cid, true);
        Ok(())
    }

    pub fn alloc_oid(&self, cluster_id: &str) -> RdbResult<u32> {
        let mut cluster = self.get_or_init_cluster(cluster_id)?;
        let oid = cluster.next_oid.max(FIRST_USER_OID);
        cluster.next_oid = oid.saturating_add(1);
        self.save_cluster(&cluster)?;
        Ok(oid)
    }

    pub fn require_database(&self, cluster_id: &str, db_name: &str) -> RdbResult<DatabaseMeta> {
        self.ensure_bootstrap(cluster_id)?;
        self.get_database(cluster_id, db_name)?.ok_or_else(|| {
            RdbError::new(
                RdbErrorCode::InvalidCatalogName,
                format!("database \"{db_name}\" does not exist"),
            )
        })
    }

    pub fn clone_database_metadata(
        &self,
        cluster_id: &str,
        src: &DatabaseMeta,
        dst: &DatabaseMeta,
    ) -> RdbResult<()> {
        for mut schema in self.list_schemas(src.db_id)? {
            schema.db_id = dst.db_id;
            self.put_schema(&schema)?;
        }
        for mut tbl in self.list_tables(src.db_id)? {
            tbl.db_id = dst.db_id;
            self.put_table(cluster_id, &tbl)?;
        }
        for mut ix in self.list_indexes(src.db_id)? {
            ix.db_id = dst.db_id;
            self.put_index(cluster_id, &ix)?;
        }
        Ok(())
    }

    fn get_or_init_cluster(&self, cluster_id: &str) -> RdbResult<ClusterMeta> {
        let tables = self.ensure_tables()?;
        let cid = normalize_ident(cluster_id, "default");
        let resp = self
            .client
            .tables()
            .get_item(&GetItemReq {
                table_id: tables.clusters,
                key: TableKey {
                    pk: KeyScalar::String(cid.clone()),
                    sk: None,
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(RdbError::from_model_error)?;
        if let Some(item) = resp.item
            && let CatalogRecord::Cluster(c) = decode_item_record(&item)?
        {
            self.schema_epoch.store(c.schema_epoch, Ordering::Release);
            return Ok(c);
        }
        let created = ClusterMeta {
            cluster_id: cid,
            schema_epoch: 1,
            next_oid: FIRST_USER_OID,
            created_at_ms: now_ms(),
        };
        self.save_cluster(&created)?;
        Ok(created)
    }

    fn save_cluster(&self, c: &ClusterMeta) -> RdbResult<()> {
        let tables = self.ensure_tables()?;
        let payload = encode_catalog_record(&CatalogRecord::Cluster(c.clone()))
            .map_err(RdbError::from_model_error)?;
        let mut item = BTreeMap::new();
        item.insert("cluster_id".into(), AttributeValue::S(c.cluster_id.clone()));
        item.insert("payload".into(), AttributeValue::B(payload));
        self.put_raw(tables.clusters, item)
    }

    pub(super) fn get_raw(
        &self,
        table_id: TableId,
        pk: &str,
        sk: Option<&str>,
    ) -> RdbResult<Option<BTreeMap<String, AttributeValue>>> {
        let resp = self
            .client
            .tables()
            .get_item(&GetItemReq {
                table_id,
                key: TableKey {
                    pk: KeyScalar::String(pk.to_owned()),
                    sk: sk.map(|v| KeyScalar::String(v.to_owned())),
                },
                consistent_read: true,
                projection_expr: None,
                expr_attr_names: BTreeMap::new(),
            })
            .map_err(RdbError::from_model_error)?;
        Ok(resp.item)
    }

    pub(super) fn put_raw(
        &self,
        table_id: TableId,
        item: BTreeMap<String, AttributeValue>,
    ) -> RdbResult<()> {
        self.client
            .tables()
            .put_item(&PutItemReq {
                table_id,
                item,
                condition: None,
                return_values: ReturnValues::None,
            })
            .map_err(RdbError::from_model_error)?;
        Ok(())
    }

    pub(super) fn delete_raw(
        &self,
        table_id: TableId,
        pk: &str,
        sk: Option<&str>,
    ) -> RdbResult<()> {
        self.client
            .tables()
            .delete_item(&DeleteItemReq {
                table_id,
                key: TableKey {
                    pk: KeyScalar::String(pk.to_owned()),
                    sk: sk.map(|v| KeyScalar::String(v.to_owned())),
                },
                condition: None,
                return_values: ReturnValues::None,
            })
            .map_err(RdbError::from_model_error)?;
        Ok(())
    }

    pub(super) fn query_pk(
        &self,
        table_id: TableId,
        pk_attr: &str,
        pk_val: &str,
    ) -> RdbResult<Vec<BTreeMap<String, AttributeValue>>> {
        let mut items = Vec::new();
        let mut cursor = None;
        loop {
            let page = self
                .client
                .tables()
                .query(&QueryReq {
                    table_id,
                    index_name: None,
                    key_condition: KeyCondition {
                        expression: format!("{pk_attr} = :pk"),
                        expr_attr_names: BTreeMap::new(),
                        expr_attr_values: BTreeMap::from([(
                            ":pk".into(),
                            AttributeValue::S(pk_val.to_owned()),
                        )]),
                    },
                    filter: None,
                    projection_expr: None,
                    expr_attr_names: BTreeMap::new(),
                    consistent_read: true,
                    scan_index_forward: true,
                    limit: 512,
                    exclusive_start_key: cursor.take(),
                })
                .map_err(RdbError::from_model_error)?;
            items.extend(page.items);
            match page.last_evaluated_key {
                Some(k) => cursor = Some(k),
                None => break,
            }
        }
        Ok(items)
    }
}

pub(super) fn decode_item_record(
    item: &BTreeMap<String, AttributeValue>,
) -> RdbResult<CatalogRecord> {
    let Some(AttributeValue::B(bytes)) = item.get("payload") else {
        return Err(RdbError::internal("catalog item missing binary payload"));
    };
    decode_catalog_record(bytes).map_err(RdbError::from_model_error)
}

pub(super) fn normalize_ident(raw: &str, fallback: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        fallback.to_owned()
    } else {
        trimmed.to_ascii_lowercase()
    }
}
