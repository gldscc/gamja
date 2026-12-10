#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;
use crate::{Config, test_support::loopback_cfg};
use contracts::{
    table::{
        AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, EnsurePlatformTablesReply,
        EnsurePlatformTablesRequest, GetItemReq, GetItemResp, KeyScalar, PartitionDirectoryPort,
        PartitionDirectorySnapshot, PartitionRange, PlatformTableClient, PlatformTableEnsurePort,
        PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        TableId, TableMetricsSnapshot, TableName, TablePort, TableSchema, TransactWriteAction,
        TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
    },
    test_support::MemTable,
};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

const SHARD_COUNT: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum InjectedTransactFault {
    None,
    OutcomeUnknownBeforeCommit,
    OutcomeUnknownAfterCommit,
    BackendErrorBeforeCommit,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct TestRecord {
    id: String,
    expires: u64,
}

fn rec(id: &str, expires: u64) -> TestRecord {
    TestRecord {
        id: id.to_owned(),
        expires,
    }
}

fn test_cfg(max_sessions: u64, max_credentials: u64, max_flows: u64) -> Config {
    let mut cfg = loopback_cfg();
    cfg.limits.max_sessions = max_sessions;
    cfg.limits.max_credentials = max_credentials;
    cfg.limits.max_flows = max_flows;
    cfg
}

/// Multi-shard (`SHARD_COUNT = 4`) test table with synchronous follower replication,
/// per-shard/per-row counter instrumentation, and deterministic `OutcomeUnknown` injection.
struct ShardedMemTable {
    primary: MemTable,
    follower: Mutex<Option<MemTable>>,
    shard_counter_writes: [AtomicUsize; SHARD_COUNT],
    counter_row_writes: Mutex<BTreeMap<String, usize>>,
    legacy_counter_touches: AtomicUsize,
    transact_conflicts: AtomicUsize,
    next_fault: Mutex<InjectedTransactFault>,
}

impl Default for ShardedMemTable {
    fn default() -> Self {
        Self {
            primary: MemTable::new(),
            follower: Mutex::new(Some(MemTable::new())),
            shard_counter_writes: std::array::from_fn(|_| AtomicUsize::new(0)),
            counter_row_writes: Mutex::new(BTreeMap::new()),
            legacy_counter_touches: AtomicUsize::new(0),
            transact_conflicts: AtomicUsize::new(0),
            next_fault: Mutex::new(InjectedTransactFault::None),
        }
    }
}

impl ShardedMemTable {
    fn into_client(self: &Arc<Self>) -> PlatformTableClient {
        PlatformTableClient::from_unified(Arc::clone(self))
    }

    fn shard_for_pk(pk: &str) -> usize {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in pk.bytes() {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
        }
        ((hash ^ (hash >> 32)) as usize) % SHARD_COUNT
    }

    fn set_next_fault(&self, fault: InjectedTransactFault) {
        *self.next_fault.lock() = fault;
    }

    fn record_legacy_if_touched(&self, pk: &KeyScalar, sk: Option<&KeyScalar>) {
        if matches!(pk, KeyScalar::String(p) if p == "meta")
            && matches!(sk, Some(KeyScalar::String(s)) if s == "v1/counters")
        {
            self.legacy_counter_touches.fetch_add(1, Ordering::AcqRel);
        }
    }

    fn record_counter_update(&self, pk: &str) {
        if pk.starts_with("cnt:") {
            let shard = Self::shard_for_pk(pk);
            self.shard_counter_writes[shard].fetch_add(1, Ordering::AcqRel);
            *self
                .counter_row_writes
                .lock()
                .entry(pk.to_owned())
                .or_insert(0) += 1;
        }
    }

    fn promote_follower(&self) -> Arc<Self> {
        let promoted = self
            .follower
            .lock()
            .take()
            .expect("follower replica already promoted");
        Arc::new(Self {
            primary: promoted,
            follower: Mutex::new(Some(MemTable::new())),
            ..Self::default()
        })
    }
}

impl TablePort for ShardedMemTable {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let resp = self.primary.put_item(req)?;
        if let Some(follower) = self.follower.lock().as_ref() {
            let _ = follower.put_item(req);
        }
        Ok(resp)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.record_legacy_if_touched(&req.key.pk, req.key.sk.as_ref());
        self.primary.get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        let resp = self.primary.update_item(req)?;
        if let Some(follower) = self.follower.lock().as_ref() {
            let _ = follower.update_item(req);
        }
        Ok(resp)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let resp = self.primary.delete_item(req)?;
        if let Some(follower) = self.follower.lock().as_ref() {
            let _ = follower.delete_item(req);
        }
        Ok(resp)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.primary.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        for table in &req.tables {
            for key in &table.keys {
                self.record_legacy_if_touched(&key.pk, key.sk.as_ref());
            }
        }
        self.primary.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        let resp = self.primary.batch_write(req)?;
        if let Some(follower) = self.follower.lock().as_ref() {
            let _ = follower.batch_write(req);
        }
        Ok(resp)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        for item in &req.items {
            match item {
                TransactWriteAction::Put { item, .. } => {
                    if matches!(item.get("pk"), Some(AttributeValue::S(p)) if p == "meta")
                        && matches!(item.get("sk"), Some(AttributeValue::S(s)) if s == "v1/counters")
                    {
                        self.legacy_counter_touches.fetch_add(1, Ordering::AcqRel);
                    }
                }
                TransactWriteAction::Update { key, .. } => {
                    self.record_legacy_if_touched(&key.pk, key.sk.as_ref());
                    if let KeyScalar::String(pk) = &key.pk {
                        self.record_counter_update(pk);
                    }
                }
                TransactWriteAction::Delete { key, .. }
                | TransactWriteAction::ConditionCheck { key, .. } => {
                    self.record_legacy_if_touched(&key.pk, key.sk.as_ref());
                }
            }
        }

        let fault = std::mem::replace(&mut *self.next_fault.lock(), InjectedTransactFault::None);
        match fault {
            InjectedTransactFault::OutcomeUnknownBeforeCommit => {
                return Err(Error::OutcomeUnknown(
                    "injected unknown before commit".into(),
                ));
            }
            InjectedTransactFault::BackendErrorBeforeCommit => {
                return Err(Error::backend_message("injected backend error"));
            }
            InjectedTransactFault::None | InjectedTransactFault::OutcomeUnknownAfterCommit => {}
        }

        let res = self.primary.transact_write(req);
        match &res {
            Ok(_) => {
                if let Some(follower) = self.follower.lock().as_ref() {
                    let _ = follower.transact_write(req);
                }
            }
            Err(Error::Conflict(_)) => {
                self.transact_conflicts.fetch_add(1, Ordering::AcqRel);
            }
            Err(_) => {}
        }
        if res.is_ok() && fault == InjectedTransactFault::OutcomeUnknownAfterCommit {
            return Err(Error::OutcomeUnknown(
                "injected unknown after commit".into(),
            ));
        }
        res
    }
    fn prepare_transact_item(&self, req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        self.primary.prepare_transact_item(req)
    }
    fn commit_transact(&self, req: &CommitTransactReq) -> Result<()> {
        self.primary.commit_transact(req)
    }
    fn abort_transact(&self, req: &AbortTransactReq) -> Result<()> {
        self.primary.abort_transact(req)
    }
    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        self.primary.table_metrics(table_id)
    }
}

impl PlatformTableEnsurePort for ShardedMemTable {
    fn ensure_platform_tables(
        &self,
        req: &EnsurePlatformTablesRequest,
    ) -> Result<EnsurePlatformTablesReply> {
        let resp = self.primary.ensure_platform_tables(req)?;
        if let Some(follower) = self.follower.lock().as_ref() {
            let _ = follower.ensure_platform_tables(req);
        }
        Ok(resp)
    }
}

impl PartitionDirectoryPort for ShardedMemTable {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.primary.get_table_schema(table_id)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.primary.get_table_schema_by_name(name)
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        let mut dir = self.primary.get_directory(table_id)?;
        let template = dir.partitions[0].clone();
        dir.partitions = (0..SHARD_COUNT)
            .map(|idx| {
                let mut part = template.clone();
                part.id = contracts::table::PartitionId(idx as u64 + 1);
                part.start_key = if idx == 0 {
                    Vec::new()
                } else {
                    vec![(idx * 64) as u8]
                };
                part.end_key = (idx + 1 < SHARD_COUNT).then(|| vec![((idx + 1) * 64) as u8]);
                part
            })
            .collect();
        Ok(dir)
    }
    fn route_key(&self, table_id: TableId, pk_bytes: &[u8]) -> Result<PartitionRange> {
        let dir = self.get_directory(table_id)?;
        let idx = Self::shard_for_pk(&String::from_utf8_lossy(pk_bytes));
        Ok(dir.partitions[idx].clone())
    }
    fn is_platform_managed_table(&self, table_id: TableId) -> Option<bool> {
        self.primary.is_platform_managed_table(table_id)
    }
}

async fn total_stripe_count(auth: &Authority, kind: Kind) -> Result<u64> {
    sum_stripes(&auth.load_stripes(kind).await?)
}

async fn live_record_count(auth: &Authority, kind: Kind) -> Result<u64> {
    let prefix = format!("auth/v1/{}/", kind.stripe_tag());
    let mut cursor = None;
    let mut total = 0u64;
    loop {
        let page = auth.list(&prefix, cursor, 128).await?;
        total += page.keys.len() as u64;
        if page.next_cursor.is_none() {
            break;
        }
        cursor = page.next_cursor;
    }
    Ok(total)
}

#[tokio::test]
async fn multi_shard_concurrent_mixed_lifecycle_eliminates_singleton_contention() -> Result<()> {
    let table = Arc::new(ShardedMemTable::default());
    let auth = Authority::new(table.into_client(), test_cfg(64, 64, 64)).await?;
    let future = crate::now()? + 3600;

    let mut handles = Vec::new();
    for worker in 0..8usize {
        let auth = Arc::clone(&auth);
        let kind = Kind::ALL[worker % Kind::ALL.len()];
        handles.push(tokio::spawn(async move {
            for seq in 0..16usize {
                let id = format!("w{worker:02}_s{seq:02}");
                let key = format!("auth/v1/{}/{id}", kind.stripe_tag());
                let rec = TestRecord {
                    id,
                    expires: future,
                };
                auth.create_counted(kind, key.clone(), &rec, 64).await?;
                let (_, raw) = auth
                    .json::<TestRecord>(key.clone())
                    .await?
                    .expect("created record must exist");
                auth.delete_counted(kind, &key, &raw).await?;
            }
            Ok::<(), Error>(())
        }));
    }
    for handle in handles {
        handle.await.expect("worker task panicked")?;
    }

    assert_eq!(table.legacy_counter_touches.load(Ordering::Acquire), 0);
    let shard_counts: Vec<usize> = table
        .shard_counter_writes
        .iter()
        .map(|c| c.load(Ordering::Acquire))
        .collect();
    assert!(
        shard_counts.iter().all(|&count| count > 0),
        "expected counter writes on all {SHARD_COUNT} shards, got {shard_counts:?}"
    );
    let row_writes = table.counter_row_writes.lock().clone();
    let total_counter_writes: usize = row_writes.values().sum();
    let max_single_row = row_writes.values().copied().max().unwrap_or(0);
    assert!(
        row_writes.len() >= 16,
        "expected >= 16 distinct counter rows, got {}",
        row_writes.len()
    );
    assert!(
        max_single_row * 4 < total_counter_writes,
        "expected no singleton hot row (max={max_single_row}, total={total_counter_writes})"
    );
    assert_eq!(table.transact_conflicts.load(Ordering::Acquire), 0);

    for kind in Kind::ALL {
        assert_eq!(total_stripe_count(&auth, kind).await?, 0);
        assert_eq!(live_record_count(&auth, kind).await?, 0);
    }
    Ok(())
}

#[tokio::test]
async fn exact_capacity_limits_expiry_restart_and_failover() -> Result<()> {
    let primary = Arc::new(ShardedMemTable::default());
    let auth = Authority::new(primary.into_client(), test_cfg(17, 5, 1)).await?;
    let future = crate::now()? + 3600;
    let past = crate::now()?.saturating_sub(60);

    // Zero limit fails closed immediately.
    assert!(matches!(
        auth.create_counted(
            Kind::Session,
            "auth/v1/session/zero".into(),
            &rec("zero", future),
            0
        )
        .await,
        Err(Error::ResourceExhausted(_))
    ));

    // Fill Session to exact non-multiple-of-16 limit (17); 18th fails closed.
    let mut session_keys = Vec::new();
    for i in 0..17usize {
        let id = format!("s_{i:02}");
        let key = format!("auth/v1/session/{id}");
        auth.create_counted(Kind::Session, key.clone(), &rec(&id, future), 17)
            .await?;
        session_keys.push(key);
    }
    assert!(matches!(
        auth.create_counted(
            Kind::Session,
            "auth/v1/session/overflow".into(),
            &rec("overflow", future),
            17
        )
        .await,
        Err(Error::ResourceExhausted(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Session).await?, 17);
    assert_eq!(live_record_count(&auth, Kind::Session).await?, 17);

    // Expired Flow (limit=1) is pruned deterministically at capacity.
    auth.create_counted(
        Kind::Flow,
        "auth/v1/flow/expired".into(),
        &rec("expired", past),
        1,
    )
    .await?;
    auth.create_counted(
        Kind::Flow,
        "auth/v1/flow/fresh".into(),
        &rec("fresh", future),
        1,
    )
    .await?;
    assert_eq!(total_stripe_count(&auth, Kind::Flow).await?, 1);
    assert_eq!(live_record_count(&auth, Kind::Flow).await?, 1);

    // Restart with LOWERED max_sessions (17 -> 10): reconcile_limits keeps fast path fail-closed.
    drop(auth);
    let restarted = Authority::new(primary.into_client(), test_cfg(10, 5, 1)).await?;
    assert_eq!(total_stripe_count(&restarted, Kind::Session).await?, 17);
    assert!(matches!(
        restarted
            .create_counted(
                Kind::Session,
                "auth/v1/session/blocked_after_lower".into(),
                &rec("blocked", future),
                10
            )
            .await,
        Err(Error::ResourceExhausted(_))
    ));

    // Delete 8 sessions (17 -> 9), verify exactly 1 more fits and the next fails closed.
    for key in session_keys.drain(..8) {
        let (_, raw) = restarted.json::<TestRecord>(key.clone()).await?.unwrap();
        restarted.delete_counted(Kind::Session, &key, &raw).await?;
    }
    assert_eq!(total_stripe_count(&restarted, Kind::Session).await?, 9);
    let replacement = "auth/v1/session/replacement".to_owned();
    restarted
        .create_counted(
            Kind::Session,
            replacement.clone(),
            &rec("replacement", future),
            10,
        )
        .await?;
    session_keys.push(replacement);
    assert!(matches!(
        restarted
            .create_counted(
                Kind::Session,
                "auth/v1/session/blocked_at_10".into(),
                &rec("blocked10", future),
                10
            )
            .await,
        Err(Error::ResourceExhausted(_))
    ));

    // Primary -> Follower failover: promote replica and verify exact accounting & clean drain.
    drop(restarted);
    let follower = primary.promote_follower();
    let promoted = Authority::new(follower.into_client(), test_cfg(10, 5, 1)).await?;
    assert_eq!(total_stripe_count(&promoted, Kind::Session).await?, 10);
    assert_eq!(live_record_count(&promoted, Kind::Session).await?, 10);
    for key in session_keys {
        let (_, raw) = promoted.json::<TestRecord>(key.clone()).await?.unwrap();
        promoted.delete_counted(Kind::Session, &key, &raw).await?;
    }
    assert_eq!(total_stripe_count(&promoted, Kind::Session).await?, 0);
    assert_eq!(live_record_count(&promoted, Kind::Session).await?, 0);
    Ok(())
}

#[tokio::test]
async fn outcome_unknown_and_errors_leave_zero_orphaned_or_unaccounted_records() -> Result<()> {
    let table = Arc::new(ShardedMemTable::default());
    let auth = Authority::new(table.into_client(), test_cfg(4, 4, 4)).await?;
    let future = crate::now()? + 3600;

    let k1 = "auth/v1/credential/c1".to_owned();
    let r1 = TestRecord {
        id: "c1".into(),
        expires: future,
    };
    table.set_next_fault(InjectedTransactFault::OutcomeUnknownAfterCommit);
    auth.create_counted(Kind::Credential, k1.clone(), &r1, 4)
        .await?;
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 1);
    assert_eq!(live_record_count(&auth, Kind::Credential).await?, 1);

    let k2 = "auth/v1/credential/c2".to_owned();
    let r2 = TestRecord {
        id: "c2".into(),
        expires: future,
    };
    table.set_next_fault(InjectedTransactFault::OutcomeUnknownBeforeCommit);
    assert!(matches!(
        auth.create_counted(Kind::Credential, k2.clone(), &r2, 4)
            .await,
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(auth.json::<TestRecord>(k2.clone()).await?.is_none());
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 1);
    assert_eq!(live_record_count(&auth, Kind::Credential).await?, 1);

    table.set_next_fault(InjectedTransactFault::BackendErrorBeforeCommit);
    assert!(
        auth.create_counted(Kind::Credential, k2.clone(), &r2, 4)
            .await
            .is_err()
    );
    assert!(matches!(
        auth.create_counted(Kind::Credential, k1.clone(), &r1, 4)
            .await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 1);

    let (_, raw1) = auth.json::<TestRecord>(k1.clone()).await?.unwrap();
    table.set_next_fault(InjectedTransactFault::OutcomeUnknownBeforeCommit);
    assert!(matches!(
        auth.delete_counted(Kind::Credential, &k1, &raw1).await,
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 1);
    assert_eq!(live_record_count(&auth, Kind::Credential).await?, 1);

    table.set_next_fault(InjectedTransactFault::OutcomeUnknownAfterCommit);
    assert!(matches!(
        auth.delete_counted(Kind::Credential, &k1, &raw1).await,
        Err(Error::OutcomeUnknown(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 0);
    assert_eq!(live_record_count(&auth, Kind::Credential).await?, 0);

    assert!(matches!(
        auth.delete_counted(Kind::Credential, &k1, &raw1).await,
        Err(Error::Conflict(_))
    ));
    assert_eq!(total_stripe_count(&auth, Kind::Credential).await?, 0);
    Ok(())
}

#[test]
fn stripe_caps_and_rebalance_preserve_exact_totals() -> Result<()> {
    for limit in [0u64, 1, 2, 5, 16, 17, 64, 100] {
        let active = active_stripes(limit);
        let cap_sum: u64 = (0..COUNTER_STRIPES)
            .map(|s| stripe_cap(limit, active, s))
            .sum();
        assert_eq!(cap_sum, limit);
    }

    for (initial, limit) in [
        ([10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 10u64),
        ([10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5], 12u64),
        ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4], 4u64),
    ] {
        let updates = plan_rebalance(Kind::Session, &initial, limit)?;
        assert_eq!(updates.iter().map(|u| u.delta).sum::<i64>(), 0);
        let pks: BTreeSet<String> = updates.iter().map(|u| u.pk.clone()).collect();
        assert_eq!(pks.len(), updates.len());
        let mut after = initial;
        for update in &updates {
            let idx = (0..COUNTER_STRIPES)
                .find(|&s| stripe_pk(Kind::Session, s) == update.pk)
                .unwrap();
            after[idx] = (after[idx] as i64 + update.delta) as u64;
        }
        let total = sum_stripes(&after)?;
        assert_eq!(sum_stripes(&initial)?, total);
        let active = active_stripes(limit);
        if total <= limit {
            assert!((0..active).all(|s| after[s] <= stripe_cap(limit, active, s)));
            assert!((active..COUNTER_STRIPES).all(|s| after[s] == 0));
        } else {
            assert!((0..active).all(|s| after[s] >= stripe_cap(limit, active, s)));
        }
    }
    Ok(())
}
