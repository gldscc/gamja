//! Audited service-session issuance across id-vault replicas sharing one store: replica-safe audit
//! chain appends, and an audit failure that leaves no live session and no quota charge.

use crate::{
    IdVaultConfig, IdVaultService,
    crypto::StaticAutoUnseal,
    tables::VaultStore,
    tests::{TestVaultHandle, open_test_vault_with_auth},
    tests_peer_rpc::{assume_request, seed_lambda_exec_role},
};
use contracts::table::{
    AbortTransactReq, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp, CommitTransactReq,
    DeleteItemReq, DeleteItemResp, GetItemReq, GetItemResp, PrepareTransactReq,
    PrepareTransactResp, PutItemReq, PutItemResp, QueryReq, QueryResp, TableId,
    TableMetricsSnapshot, TablePort, TransactWriteReq, TransactWriteResp, UpdateItemReq,
    UpdateItemResp,
};
use model::{Error, Result};
use pki::{PeerPrincipal, PeerRole};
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
