//! Audited service-session issuance across id-vault replicas sharing one store: replica-safe audit
//! chain appends, and an audit failure that leaves no live session and no quota charge.

use crate::{
    IdVaultConfig, IdVaultService,
    audit::{AuditEvent, AuditInput, AuditLog, compute_entry_hash},
    crypto::StaticAutoUnseal,
    tables::VaultStore,
    tests::{TestVaultHandle, open_test_vault_with_auth},
    tests_peer_rpc::{assume_request, seed_lambda_exec_role},
};
use contracts::{
    audit::HashChain,
    table::{
        AbortTransactReq, AttributeValue, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp,
        PrepareTransactReq, PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp,
        TableId, TableMetricsSnapshot, TablePort, TransactWriteReq, TransactWriteResp,
        UpdateItemReq, UpdateItemResp,
    },
};
use model::{Error, Result, hex::encode as hex_encode, time::now_ms};
use parking_lot::Mutex;
use pki::{PeerPrincipal, PeerRole};
use serde::{Deserialize, Serialize};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use transport::id_vault_rpc::{IdVaultRpcHandler, LAMBDA_SERVICE_PRINCIPAL, ServiceStsCredentials};

/// Shared-store `TablePort` that can fail every write to one table (the audit log).
struct FailingTable {
    inner: Arc<dyn TablePort>,
    table: TableId,
    fail: AtomicBool,
}

impl FailingTable {
    fn check(&self, table: TableId) -> Result<()> {
        if table == self.table && self.fail.load(Ordering::Acquire) {
            return Err(Error::backend_message("injected audit store write failure"));
        }
        Ok(())
    }
}

impl TablePort for FailingTable {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        self.check(req.table_id)?;
        self.inner.put_item(req)
    }
    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        self.inner.get_item(req)
    }
    fn update_item(&self, req: &UpdateItemReq) -> Result<UpdateItemResp> {
        self.check(req.table_id)?;
        self.inner.update_item(req)
    }
    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        self.check(req.table_id)?;
        self.inner.delete_item(req)
    }
    fn query(&self, req: &QueryReq) -> Result<QueryResp> {
        self.inner.query(req)
    }
    fn batch_get(&self, req: &BatchGetReq) -> Result<BatchGetResp> {
        self.inner.batch_get(req)
    }
    fn batch_write(&self, req: &BatchWriteReq) -> Result<BatchWriteResp> {
        self.inner.batch_write(req)
    }
    fn transact_write(&self, req: &TransactWriteReq) -> Result<TransactWriteResp> {
        for action in &req.items {
            self.check(action.table_id())?;
        }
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

struct Replicas {
    a: TestVaultHandle,
    b: Arc<IdVaultService>,
    b_table: Arc<FailingTable>,
}

/// Replica `a` and an independently constructed replica `b` (its own audit chain head) over the
/// same vault tables and credential authority.
async fn replicas(max_credentials: u64) -> Replicas {
    let unseal = Arc::new(StaticAutoUnseal::from_bytes([0x5au8; 32]));
    let a = open_test_vault_with_auth(unseal.clone(), |cfg| {
        cfg.limits.max_credentials = max_credentials;
    })
    .await
    .unwrap();
    seed_lambda_exec_role(&a.svc.authority);
    let b_table = Arc::new(FailingTable {
        inner: Arc::clone(&a.svc.store.table),
        table: a.svc.store.ids.vault_kms_audit,
        fail: AtomicBool::new(false),
    });
    let b = IdVaultService::new(
        VaultStore::new(b_table.clone(), a.svc.store.ids),
        Arc::clone(&a.svc.authority),
        unseal,
        IdVaultConfig {
            issuer: "https://id.gamja.test".to_owned(),
            region: "us-east-1".to_owned(),
            ..IdVaultConfig::default()
        },
        None,
    );
    Replicas { a, b, b_table }
}

fn gw_function() -> PeerPrincipal {
    PeerPrincipal {
        fingerprint: [3; 16],
        role: PeerRole::GatewayFunction,
        node_id: "gw-function-0".into(),
    }
}

async fn mint(svc: &IdVaultService) -> Result<ServiceStsCredentials> {
    svc.sts
        .assume_role_as_service(&gw_function(), LAMBDA_SERVICE_PRINCIPAL, assume_request())
        .await
}

async fn is_live(svc: &IdVaultService, access_key_id: &str) -> bool {
    svc.authority
        .signing_session(access_key_id)
        .await
        .unwrap()
        .is_some()
}

#[tokio::test]
async fn interleaved_replicas_extend_one_audit_chain() {
    let r = replicas(64).await;
    let before = r.a.svc.audit.verify_chain().unwrap();
    // Each replica caches the head it last wrote, so every call after the first races a stale
    // cached head against the other replica's append and must recover from the durable tail.
    let mut minted = Vec::new();
    for svc in [&r.a.svc, &r.b, &r.a.svc, &r.b, &r.b, &r.a.svc] {
        minted.push(mint(svc).await.unwrap().access_key_id);
    }
    for access_key_id in &minted {
        assert!(is_live(&r.a.svc, access_key_id).await);
    }
    assert_eq!(r.a.svc.audit.verify_chain().unwrap(), before + 6);
    assert_eq!(r.b.audit.verify_chain().unwrap(), before + 6);
}

#[tokio::test]
async fn audit_failure_mints_nothing_and_charges_no_quota() {
    let r = replicas(1).await;
    r.b_table.fail.store(true, Ordering::Release);
    for _ in 0..3 {
        let err = mint(&r.b).await.unwrap_err();
        assert!(matches!(err, Error::Backend(_)), "{err:?}");
    }
    r.b_table.fail.store(false, Ordering::Release);

    // The single credential slot is still free: no failed attempt left a live session behind.
    let minted = mint(&r.a.svc).await.unwrap();
    assert!(is_live(&r.a.svc, &minted.access_key_id).await);
    let err = mint(&r.b).await.unwrap_err();
    assert!(matches!(err, Error::ResourceExhausted(_)), "{err:?}");
    // Replica b recovered its chain head after the failed appends and a's append.
    assert!(r.b.audit.verify_chain().unwrap() >= 2);
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct LegacyAuditHead {
    seq: u64,
    head_hash: [u8; 32],
}

/// Exact pre-upgrade `AuditLog` writer behavior: reads only `AUDIT_HEAD` once on startup, inserts
/// `AUDIT_LOG` with `put_json_if_absent` (no conflict retry), and writes `AUDIT_HEAD` without a
/// top-level `seq` attribute.
struct LegacyAuditWriter {
    store: VaultStore,
    state: Mutex<(bool, HashChain)>,
}

impl LegacyAuditWriter {
    fn open(store: VaultStore) -> Self {
        Self {
            store,
            state: Mutex::new((false, HashChain::new())),
        }
    }

    fn record(&self, input: AuditInput<'_>) -> Result<AuditEvent> {
        let mut guard = self.state.lock();
        if !guard.0 {
            if let Some(head) = self.store.get_json::<LegacyAuditHead>(
                self.store.ids.vault_kms_audit,
                "AUDIT_HEAD",
                "HEAD",
            )? {
                guard.1 = HashChain::from_head(head.seq, head.head_hash);
            }
            guard.0 = true;
        }
        let (next_seq, prev_hash) = guard.1.checked_next()?;
        let ts_ms = now_ms();
        let entry_hash = compute_entry_hash(&prev_hash, next_seq, ts_ms, &input);
        let event = AuditEvent {
            seq: next_seq,
            timestamp_ms: ts_ms,
            tenant: input.tenant.to_owned(),
            actor: input.actor.to_owned(),
            action: input.action.to_owned(),
            target: input.target.to_owned(),
            outcome: input.outcome.to_owned(),
            prev_hash_hex: hex_encode(&prev_hash),
            entry_hash_hex: hex_encode(&entry_hash),
        };
        let sk = format!("{next_seq:020}");
        let tbl = self.store.ids.vault_kms_audit;
        self.store
            .put_json_if_absent(tbl, "AUDIT_LOG", &sk, &event, |item| {
                item.insert("seq".to_owned(), AttributeValue::N(next_seq.to_string()));
            })?;
        self.store.put_json(
            tbl,
            "AUDIT_HEAD",
            "HEAD",
            &LegacyAuditHead {
                seq: next_seq,
                head_hash: entry_hash,
            },
            |_| {},
        )?;
        guard.1.commit(next_seq, entry_hash);
        Ok(event)
    }
}

fn kms_encrypt_input(actor: &str) -> AuditInput<'_> {
    AuditInput {
        tenant: "acme",
        actor,
        action: "kms.encrypt",
        target: "key/k1",
        outcome: "ok",
    }
}

#[tokio::test]
async fn fresh_store_new_writer_then_rolled_back_legacy_writer_appends_cleanly() {
    let r = replicas(64).await;
    let store = r.a.svc.store.clone();
    let baseline = r.a.svc.audit.verify_chain().unwrap();

    // Brand-new store where only the new writer has ever written (no pre-existing `AUDIT_HEAD`).
    let first = r.a.svc.audit.record(kms_encrypt_input("new-v2")).unwrap();
    assert_eq!(first.seq, baseline + 1);
    let second = r.b.audit.record(kms_encrypt_input("new-v2-b")).unwrap();
    assert_eq!(second.seq, baseline + 2);

    // Rolled-back old binary opens the shared store after new writers have stopped and must read
    // the advanced `AUDIT_HEAD` instead of colliding on sequence 1.
    let rolled_back = LegacyAuditWriter::open(store);
    let third = rolled_back
        .record(kms_encrypt_input("rolled-back-v1"))
        .unwrap();
    assert_eq!(third.seq, baseline + 3);
    let fourth = rolled_back
        .record(kms_encrypt_input("rolled-back-v1"))
        .unwrap();
    assert_eq!(fourth.seq, baseline + 4);
    assert_eq!(r.a.svc.audit.verify_chain().unwrap(), baseline + 4);
}

#[tokio::test]
async fn audit_head_preserves_appends_across_rollout_rollback_and_reupgrade() {
    let r = replicas(64).await;
    let store = r.a.svc.store.clone();
    let baseline = r.a.svc.audit.verify_chain().unwrap();

    // 1. Pre-upgrade legacy writer starts the chain and writes `AUDIT_HEAD` without a top-level
    //    `seq` attribute.
    let pre_upgrade = LegacyAuditWriter::open(store.clone());
    let first = pre_upgrade.record(kms_encrypt_input("legacy-v1")).unwrap();
    assert_eq!(first.seq, baseline + 1);
    let second = pre_upgrade.record(kms_encrypt_input("legacy-v1")).unwrap();
    assert_eq!(second.seq, baseline + 2);

    // 2. Rolling upgrade: two new replicas interleave audited operations across the 9 -> 10 digit
    //    boundary (proving numeric `#seq < :seq` comparison and replica conflict recovery).
    for svc in [
        &r.a.svc, &r.b, &r.a.svc, &r.b, &r.a.svc, &r.b, &r.a.svc, &r.b, &r.a.svc,
    ] {
        mint(svc).await.unwrap();
    }
    let after_new = baseline + 11;
    assert_eq!(r.a.svc.audit.verify_chain().unwrap(), after_new);

    // 3. Rollback: a freshly opened old writer reads only `AUDIT_HEAD` on startup and must append
    //    audited KMS Encrypt events without colliding on rows written by the new replicas.
    let rolled_back = LegacyAuditWriter::open(store.clone());
    let rb1 = rolled_back
        .record(kms_encrypt_input("rolled-back-v1"))
        .unwrap();
    let rb2 = rolled_back
        .record(kms_encrypt_input("rolled-back-v1"))
        .unwrap();
    assert_eq!(rb1.seq, after_new + 1);
    assert_eq!(rb2.seq, after_new + 2);
    assert_eq!(r.a.svc.audit.verify_chain().unwrap(), after_new + 2);

    // 4. Re-upgrade / mixed rollout: replica `a` still holds its stale pre-rollback cached head,
    //    must recover from `AUDIT_LOG` conflict, and adopt the legacy `AUDIT_HEAD` (no `seq` attr).
    mint(&r.a.svc).await.unwrap();
    assert_eq!(r.a.svc.audit.verify_chain().unwrap(), after_new + 3);

    // 5. Second rollback after re-upgrade continues cleanly from the new replica's atomic head.
    let rolled_back_again = LegacyAuditWriter::open(store);
    let rb3 = rolled_back_again
        .record(kms_encrypt_input("rolled-back-v2"))
        .unwrap();
    assert_eq!(rb3.seq, after_new + 4);
    assert_eq!(r.a.svc.audit.verify_chain().unwrap(), after_new + 4);
}

#[tokio::test]
async fn audit_head_heals_lagging_legacy_head_and_stays_atomic_on_failure() {
    let r = replicas(64).await;
    let store = r.a.svc.store.clone();
    let baseline = r.a.svc.audit.verify_chain().unwrap();

    // Simulate a legacy writer that committed `AUDIT_LOG[baseline + 1]` and `AUDIT_HEAD`, then
    // crashed after inserting `AUDIT_LOG[baseline + 2]` before updating `AUDIT_HEAD`.
    let legacy = LegacyAuditWriter::open(store.clone());
    let ev1 = legacy.record(kms_encrypt_input("legacy")).unwrap();
    let prev_hash: [u8; 32] = model::hex::decode_array_lower(&ev1.entry_hash_hex, "hash").unwrap();
    let orphan_seq = ev1.seq + 1;
    let ts_ms = now_ms();
    let orphan_input = kms_encrypt_input("legacy-crashed");
    let orphan_hash = compute_entry_hash(&prev_hash, orphan_seq, ts_ms, &orphan_input);
    let orphan_event = AuditEvent {
        seq: orphan_seq,
        timestamp_ms: ts_ms,
        tenant: orphan_input.tenant.to_owned(),
        actor: orphan_input.actor.to_owned(),
        action: orphan_input.action.to_owned(),
        target: orphan_input.target.to_owned(),
        outcome: orphan_input.outcome.to_owned(),
        prev_hash_hex: hex_encode(&prev_hash),
        entry_hash_hex: hex_encode(&orphan_hash),
    };
    store
        .put_json_if_absent(
            store.ids.vault_kms_audit,
            "AUDIT_LOG",
            &format!("{orphan_seq:020}"),
            &orphan_event,
            |item| {
                item.insert("seq".to_owned(), AttributeValue::N(orphan_seq.to_string()));
            },
        )
        .unwrap();

    // New writer reads the durable `AUDIT_LOG` tail and atomically heals `AUDIT_HEAD`.
    let new_writer = AuditLog::new(store.clone());
    let healed = new_writer.record(kms_encrypt_input("new-writer")).unwrap();
    assert_eq!(healed.seq, baseline + 3);

    // Inject a transaction failure on replica b: neither `AUDIT_LOG` nor `AUDIT_HEAD` moves.
    r.b_table.fail.store(true, Ordering::Release);
    let err = r.b.audit.record(kms_encrypt_input("failing")).unwrap_err();
    assert!(matches!(err, Error::Backend(_)), "{err:?}");
    r.b_table.fail.store(false, Ordering::Release);

    // A fresh legacy writer now sees the healed `AUDIT_HEAD` at `baseline + 3` and appends cleanly.
    let rolled_back = LegacyAuditWriter::open(store.clone());
    let next = rolled_back
        .record(kms_encrypt_input("rolled-back"))
        .unwrap();
    assert_eq!(next.seq, baseline + 4);
    assert_eq!(new_writer.verify_chain().unwrap(), baseline + 4);

    // If `AUDIT_HEAD` already records a higher numeric `seq`, a stale/lagging write fails closed
    // instead of regressing `AUDIT_HEAD` backwards.
    let ahead_seq = baseline + 100;
    store
        .put_json(
            store.ids.vault_kms_audit,
            "AUDIT_HEAD",
            "HEAD",
            &LegacyAuditHead {
                seq: ahead_seq,
                head_hash: [0xeeu8; 32],
            },
            |item| {
                item.insert("seq".to_owned(), AttributeValue::N(ahead_seq.to_string()));
            },
        )
        .unwrap();
    let err = new_writer
        .record(kms_encrypt_input("must-not-regress-head"))
        .unwrap_err();
    assert!(matches!(err, Error::ResourceExhausted(_)), "{err:?}");
    let head: LegacyAuditHead = store
        .get_json(store.ids.vault_kms_audit, "AUDIT_HEAD", "HEAD")
        .unwrap()
        .unwrap();
    assert_eq!(head.seq, ahead_seq);
    assert_eq!(new_writer.verify_chain().unwrap(), baseline + 4);
}
