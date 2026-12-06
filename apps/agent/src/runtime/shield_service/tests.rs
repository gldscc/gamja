use super::{super::shield::AgentShieldRuntime, ShieldStateHandler};
use crate::catalog::{Catalog, StateUploadActivity};
use contracts::{
    BranchId, BranchScope, CreateBranchReq, DeleteBranchReq, StateStore,
    containers::{Create, Directory, Kind as ContainerKind},
    security_shield::{
        SHIELD_STATE_NS, WORM_DELETE_PREFIX, WORM_RESTORE_KEY, WORM_SEAL_KEY, WormLockTarget,
    },
};
use model::{DatasetId, Error, ObjectCondition, Result};
use pool::{
    backup::{is_branch_worm_locked, max_worm_pin_generation, visit_worm_live_receipts},
    branch::BranchStore,
};
use std::{io::Cursor, sync::Arc};
use transport::{
    ClientConfig, MultiplexServices, RestoreWormRequest, SealWormRequest, ServerConfig,
    StateClient, StateServices, start_multiplex,
};

#[test]
fn shield_state_worm_e2e_pins_gc_and_branch_blocks_early_delete_and_restores_bytes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let image = dir.path().join("worm-e2e.img");
    drop(pool::Pool::create_image(
        &image,
        32 << 20,
        volume::Limits::default(),
    )?);
    let owner = Arc::new(pool::approval::Owner::open_for_serving(
        &[image],
        None,
        volume::Limits::default(),
    )?);
    let _approval = crate::lifecycle::ApprovalWorkers::start(&[(owner.as_ref(), 2)])?;
    let uploads = StateUploadActivity::open(owner.as_ref())?;
    let mut cfg: crate::AgentConfig = toml::from_str("devices = []").unwrap();
    cfg.datasets.buckets_enabled = true;
    let catalog = Catalog::open(owner.clone(), &cfg, None, uploads)?;
    let bucket = catalog.create(Create {
        kind: ContainerKind::Bucket,
        name: "finance".into(),
        read_only: false,
        uid: None,
        gid: None,
        mode: None,
    })?;
    let ds = DatasetId(bucket.dataset);

    let user_objects = owner.user_objects();
    let shield = Arc::new(AgentShieldRuntime::new(
        "agent-worm-test",
        owner.pool().blob(),
        catalog,
    ));
    let wrapped = shield.wrap_objects(user_objects.clone());

    let clean_ledger = b"acct,balance\nA001,100000\n".repeat(128);
    let clean_report = b"{\"quarter\":\"Q4\",\"status\":\"clean\"}\n".repeat(128);
    wrapped.put_object(
        ds,
        "ledger.csv",
        &mut Cursor::new(&clean_ledger),
        ObjectCondition::Missing,
        b"text/csv",
    )?;
    wrapped.put_object(
        ds,
        "report.json",
        &mut Cursor::new(&clean_report),
        ObjectCondition::Missing,
        b"application/json",
    )?;
    owner.runtime().checkpoint(64)?;

    let branches = BranchStore::new(owner.raw_store());
    let branch_id = BranchId::parse("exp/protected")?;
    branches.create_branch(&CreateBranchReq {
        branch_id: branch_id.clone(),
        parent_branch: None,
        scope: BranchScope::Bucket("finance".into()),
        as_of: None,
    })?;

    let pre_gen = owner.raw_store().snapshot()?.generation();
    let handler: Arc<dyn StateStore> = Arc::new(ShieldStateHandler::new(shield));
    let token = "worm-test-token-0123456789abcdef0123456789abcdef";
    let srv = start_multiplex(
        ServerConfig::loopback(0, token),
        MultiplexServices::default()
            .with_state(StateServices::new().with_namespace(SHIELD_STATE_NS, handler)),
    )?;
    let client =
        StateClient::with_config(ClientConfig::new(srv.address(), token), SHIELD_STATE_NS)?;

    // 1. Seal active WORM snapshot via __gamja_shield over RPC.
    let seal_req = SealWormRequest {
        lock_id: Some("worm-finance-1".into()),
        target: WormLockTarget {
            scope: "bucket:finance".into(),
            snapshot_id: "snap-pre-attack".into(),
            branch_id: Some("exp/protected".into()),
            base_generation: pre_gen,
            principal_id: "user:mallory".into(),
            reason: "ransomware suspected".into(),
        },
        retain_secs: 86_400,
        sealed_at_ms: None,
        retain_until_ms: None,
        sealed_by: Some("controller".into()),
    };
    client.save(WORM_SEAL_KEY, &serde_json::to_vec(&seal_req).unwrap())?;

    // Duplicate seal must fail closed with Conflict.
    assert!(matches!(
        client.save(WORM_SEAL_KEY, &serde_json::to_vec(&seal_req).unwrap()),
        Err(Error::Conflict(_))
    ));

    // Real WormLockStore pin must block branch deletion and pin GC live receipts/generation.
    let snap = owner.raw_store().snapshot()?;
    assert!(is_branch_worm_locked(&snap, "exp/protected")?);
    assert_eq!(max_worm_pin_generation(&snap)?, Some(pre_gen));
    let mut pinned_count = 0usize;
    visit_worm_live_receipts(&snap, &mut |_| {
        pinned_count += 1;
        Ok(())
    })?;
    assert!(pinned_count >= 2, "expected WORM-pinned blob receipts");
    assert!(matches!(
        branches.delete_branch(&DeleteBranchReq {
            branch_id: branch_id.clone()
        }),
        Err(Error::Unauthorized)
    ));

    // 2. Overwrite objects with ransomware garbage bytes.
    let encrypted = vec![0xDEu8; clean_ledger.len()];
    wrapped.put_object(
        ds,
        "ledger.csv",
        &mut Cursor::new(&encrypted),
        ObjectCondition::Any,
        b"encrypted",
    )?;
    wrapped.put_object(
        ds,
        "report.json",
        &mut Cursor::new(&encrypted),
        ObjectCondition::Any,
        b"encrypted",
    )?;
    let mut overwritten = Vec::new();
    let head = user_objects.head_object(ds, "ledger.csv")?;
    user_objects.get_range(&head, 0, head.size, &mut overwritten)?;
    assert_eq!(overwritten, encrypted);

    // 3. Early delete before retain_until_ms must fail closed with Unauthorized.
    assert!(matches!(
        client.remove(&format!("{WORM_DELETE_PREFIX}worm-finance-1")),
        Err(Error::Unauthorized)
    ));

    // 4. Restore via __gamja_shield must verify checksums and recover original bytes.
    let restore_req = RestoreWormRequest {
        lock_id: "worm-finance-1".into(),
        target_scope: Some("bucket:finance".into()),
        target_generation: Some(pre_gen),
        reason: Some("incident recovery".into()),
    };
    client.save(WORM_RESTORE_KEY, &serde_json::to_vec(&restore_req).unwrap())?;

    for (key, expected, expected_meta) in [
        ("ledger.csv", &clean_ledger, b"text/csv".as_slice()),
        ("report.json", &clean_report, b"application/json".as_slice()),
    ] {
        let info = user_objects.head_object(ds, key)?;
        assert_eq!(
            info.application_metadata.as_slice(),
            expected_meta,
            "restored application_metadata mismatch for {key}"
        );
        let mut got = Vec::new();
        user_objects.get_range(&info, 0, info.size, &mut got)?;
        assert_eq!(&got, expected, "restored bytes mismatch for {key}");
    }

    // 5. Zero worm_blk/ rows may exist; tampering with a stored WORM object entry must fail restore with Corruption.
    assert!(
        owner
            .raw_store()
            .snapshot()?
            .scan_prefix(b"\x82worm_blk/", None, 4)?
            .entries
            .is_empty()
    );
    let obj_prefix = b"\x82worm_obj/worm-finance-1\0";
    let page = owner
        .raw_store()
        .snapshot()?
        .scan_prefix(obj_prefix, None, 1)?;
    let (obj_key, mut obj_val) = page.entries.first().cloned().expect("worm object entry");
    obj_val[0] ^= 0xFF;
    owner
        .raw_store()
        .transaction_wait(std::time::Duration::from_secs(2), |tx| {
            tx.put(&obj_key, &obj_val)
        })?;
    assert!(matches!(
        client.save(WORM_RESTORE_KEY, &serde_json::to_vec(&restore_req).unwrap()),
        Err(Error::Corruption(_))
    ));

    // 6. Expired WORM lock deletes cleanly, missing lock returns NotFound.
    let expired_req = SealWormRequest {
        lock_id: Some("worm-expired-1".into()),
        target: WormLockTarget {
            scope: "bucket:finance".into(),
            snapshot_id: "snap-old".into(),
            branch_id: None,
            base_generation: pre_gen,
            principal_id: "user:eve".into(),
            reason: "expired test".into(),
        },
        retain_secs: 10,
        sealed_at_ms: Some(1_000),
        retain_until_ms: Some(2_000),
        sealed_by: Some("controller".into()),
    };
    client.save(WORM_SEAL_KEY, &serde_json::to_vec(&expired_req).unwrap())?;
    client.remove(&format!("{WORM_DELETE_PREFIX}worm-expired-1"))?;
    assert!(matches!(
        client.remove(&format!("{WORM_DELETE_PREFIX}worm-expired-1")),
        Err(Error::NotFound)
    ));

    srv.shutdown()?;
    Ok(())
}
