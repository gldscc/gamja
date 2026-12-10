//! #991: a projection becomes visible only after its COW branch and inode tree are usable,
//! every failure between branch creation and catalog publish converges on same-id retry, and
//! a visible catalog row always makes a repeated create a `Conflict`.

use super::*;
use contracts::{
    branch::{BranchScope, BranchStatus, CreateBranchReq},
    storage::{KvBatchOp, KvDurabilityPort, Tkv1Limits, decode_tkv1_ops},
};
use std::{path::Path, sync::atomic::AtomicU8};
use volume::{KvOp, Store};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
enum Fault {
    None = 0,
    /// Fail every batch that touches no projection key (the branch catalog writes).
    BranchWrites = 1,
    /// Fail the catalog publish batch without applying it (outcome unknown, lost).
    PublishLost = 2,
    /// Apply the catalog publish batch, then report an unknown outcome (landed).
    PublishLanded = 3,
    /// Reject every write before durability.
    RejectWrites = 4,
}

struct FaultyDurability {
    store: Arc<Store>,
    fault: AtomicU8,
}

impl FaultyDurability {
    fn new(store: Arc<Store>, fault: Fault) -> Arc<Self> {
        Arc::new(Self {
            store,
            fault: AtomicU8::new(fault as u8),
        })
    }

    fn fault(&self) -> Fault {
        match self.fault.load(Ordering::SeqCst) {
            1 => Fault::BranchWrites,
            2 => Fault::PublishLost,
            3 => Fault::PublishLanded,
            4 => Fault::RejectWrites,
            _ => Fault::None,
        }
    }
}

fn op_key<'a>(op: &KvBatchOp<'a>) -> &'a [u8] {
    match *op {
        KvBatchOp::Put(k, _)
        | KvBatchOp::Delete(k)
        | KvBatchOp::AssertAbsent(k)
        | KvBatchOp::AssertEq(k, _) => k,
    }
}

impl KvDurabilityPort for FaultyDurability {
    fn before_write(&self, _scope_id: u64) -> Result<()> {
        if self.fault() == Fault::RejectWrites {
            return Err(Error::resource_exhausted("injected: write rejected"));
        }
        Ok(())
    }

    fn commit_kv_ops(&self, _scope_id: u64, encoded_ops: &[u8]) -> Result<bool> {
        let ops = decode_tkv1_ops(encoded_ops, &Tkv1Limits::default(), |_| true)?;
        let publishes = ops
            .iter()
            .any(|op| matches!(op, KvBatchOp::Put(k, _) if k.starts_with(keys::PROJ_PREFIX)));
        let touches_projection = ops.iter().any(|op| {
            let key = op_key(op);
            key.starts_with(keys::PROJ_PREFIX) || key.starts_with(keys::PROJ_INODE_PREFIX)
        });
        match self.fault() {
            Fault::BranchWrites if !touches_projection => {
                Err(Error::outcome_unknown("injected: branch write failed"))
            }
            Fault::PublishLost if publishes => {
                Err(Error::outcome_unknown("injected: publish lost"))
            }
            Fault::PublishLanded if publishes => {
                let local: Vec<KvOp<'_>> = ops
                    .iter()
                    .filter_map(|op| match *op {
                        KvBatchOp::Put(k, v) => Some(KvOp::Put(k, v)),
                        KvBatchOp::Delete(k) => Some(KvOp::Delete(k)),
                        KvBatchOp::AssertAbsent(_) | KvBatchOp::AssertEq(_, _) => None,
                    })
                    .collect();
                self.store
                    .begin_overlay_write_wait(crate::WRITE_WAIT)?
                    .commit_kv_ops(&local, crate::WRITE_WAIT)
                    .map_err(volume::KvCommitFailure::into_error)?;
                Err(Error::outcome_unknown("injected: publish ack lost"))
            }
            _ => Ok(false),
        }
    }
}

fn faulty_store(pool: &Pool, fault: Fault) -> (ProjectionStore, Arc<FaultyDurability>) {
    let durability = FaultyDurability::new(pool.raw_store(), fault);
    let proj = pool
        .projection_store()
        .with_durability(Arc::clone(&durability) as Arc<dyn KvDurabilityPort>);
    (proj, durability)
}

fn staged_rows(pool: &Pool, pid: &ProjectionId) -> Result<usize> {
    let mut rows = 0usize;
    let mut after: Option<Vec<u8>> = None;
    let prefix = keys::proj_inode_prefix(pid);
    loop {
        let page = pool
            .raw_store()
            .snapshot()?
            .scan_prefix(&prefix, after.as_deref(), 128)?;
        let matched: Vec<_> = page
            .entries
            .iter()
            .take_while(|(k, _)| k.starts_with(&prefix))
            .collect();
        if matched.is_empty() {
            return Ok(rows);
        }
        rows += matched.len();
        after = matched.last().map(|(k, _)| k.clone());
    }
}

/// The invariant under test: a visible projection always opens its branch and root tree.
fn assert_visible_implies_usable(pool: &Pool, pid: &ProjectionId) -> Result<bool> {
    let proj = pool.projection_store();
    match proj.get_projection(pid) {
        Err(Error::NotFound) => Ok(false),
        Err(err) => Err(err),
        Ok(record) => {
            if let ProjectionMode::CowBranchOverlay { branch_id } = &record.mode {
                let branch = BranchStore::new(pool.raw_store()).get_branch(branch_id)?;
                assert_eq!(branch.status, BranchStatus::Active);
            }
            proj.readdir(pid, 1, "alice", &[])?;
            Ok(true)
        }
    }
}

fn cow_req(pid: &str, branch: &str, entries: Vec<ProjectedSourceObject>) -> CreateProjectionReq {
    mount_spec(
        pid,
        &format!("/{pid}"),
        ProjectionMode::CowBranchOverlay {
            branch_id: BranchId::parse(branch).unwrap_or_else(|_| BranchId::main()),
        },
        false,
        entries,
    )
}

fn multi_batch_entries(pool: &Pool) -> Vec<ProjectedSourceObject> {
    let count = pool.raw_store().limits().max_write_operations + 64;
    (0..count)
        .map(|i| entry(&format!("tree/f{i:05}.bin"), 0, Vec::new()))
        .collect()
}

fn reopen(img: &Path) -> Result<Pool> {
    Pool::open(&[img.to_path_buf()], Limits::default())
}

#[test]
fn branch_create_failure_publishes_nothing_and_same_id_retry_converges_after_restart() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("branch-fail.img");
    let pid = ProjectionId::parse("branch-fail")?;
    let branch_id = BranchId::parse("proj/branch-fail")?;
    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let (proj, _) = faulty_store(&pool, Fault::BranchWrites);
        let req = cow_req(
            "branch-fail",
            "proj/branch-fail",
            multi_batch_entries(&pool),
        );
        let err = proj.create_projection(&req).unwrap_err();
        assert!(matches!(err, Error::OutcomeUnknown(ref m) if m.contains("branch write")));
        assert!(!assert_visible_implies_usable(&pool, &pid)?);
        assert_eq!(
            staged_rows(&pool, &pid)?,
            0,
            "nothing is staged before the branch is usable"
        );
        assert!(matches!(
            BranchStore::new(pool.raw_store()).get_branch(&branch_id),
            Err(Error::NotFound)
        ));
    }

    let pool = reopen(&img)?;
    let req = cow_req(
        "branch-fail",
        "proj/branch-fail",
        multi_batch_entries(&pool),
    );
    let created = pool.projection_store().create_projection(&req)?;
    assert!(assert_visible_implies_usable(&pool, &pid)?);
    let rows = staged_rows(&pool, &pid)?;
    assert!(rows > pool.raw_store().limits().max_write_operations);

    // A repeated create of a published projection is a Conflict and leaves it unchanged.
    assert!(matches!(
        pool.projection_store().create_projection(&req),
        Err(Error::Conflict(ref m)) if m.contains("already exists")
    ));
    assert_eq!(pool.projection_store().get_projection(&pid)?, created);
    assert_eq!(staged_rows(&pool, &pid)?, rows);

    // A different spec under the same id conflicts too.
    let other = cow_req(
        "branch-fail",
        "proj/branch-fail",
        vec![entry("x.bin", 0, Vec::new())],
    );
    assert!(matches!(
        pool.projection_store().create_projection(&other),
        Err(Error::Conflict(ref m)) if m.contains("already exists")
    ));
    Ok(())
}

#[test]
fn lost_catalog_publish_retains_staging_and_same_id_retry_converges_after_restart() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("publish-lost.img");
    let pid = ProjectionId::parse("publish-lost")?;
    let branch_id = BranchId::parse("proj/publish-lost")?;
    let retained;
    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let (proj, _) = faulty_store(&pool, Fault::PublishLost);
        let req = cow_req(
            "publish-lost",
            "proj/publish-lost",
            multi_batch_entries(&pool),
        );
        let err = proj.create_projection(&req).unwrap_err();
        assert!(
            matches!(err, Error::OutcomeUnknown(ref m) if m.contains("staged tree retained")),
            "got {err:?}"
        );
        assert!(!assert_visible_implies_usable(&pool, &pid)?);
        // The branch was made usable before the tree was staged.
        let branch = BranchStore::new(pool.raw_store()).get_branch(&branch_id)?;
        assert_eq!(branch.status, BranchStatus::Active);
        // An uncertain publish never triggers unconditional staging cleanup.
        retained = staged_rows(&pool, &pid)?;
        assert!(retained > pool.raw_store().limits().max_write_operations);
    }

    let (created, req) = {
        let pool = reopen(&img)?;
        assert!(!assert_visible_implies_usable(&pool, &pid)?);
        assert_eq!(staged_rows(&pool, &pid)?, retained);
        let req = cow_req(
            "publish-lost",
            "proj/publish-lost",
            multi_batch_entries(&pool),
        );
        let created = pool.projection_store().create_projection(&req)?;
        assert!(assert_visible_implies_usable(&pool, &pid)?);
        assert_eq!(
            staged_rows(&pool, &pid)?,
            retained,
            "retry rebuilds exactly one tree"
        );
        let tree = pool
            .projection_store()
            .lookup(&pid, 1, "tree", "alice", &[])?;
        pool.projection_store()
            .lookup(&pid, tree.inode, "f00000.bin", "alice", &[])?;
        (created, req)
    };

    let restarted = reopen(&img)?;
    assert!(assert_visible_implies_usable(&restarted, &pid)?);
    assert_eq!(restarted.projection_store().get_projection(&pid)?, created);
    assert!(matches!(
        restarted.projection_store().create_projection(&req),
        Err(Error::Conflict(_))
    ));
    Ok(())
}

#[test]
fn landed_catalog_publish_with_unknown_ack_is_usable_and_retry_conflicts() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("publish-landed.img");
    let pid = ProjectionId::parse("publish-landed")?;
    {
        let pool = Pool::create_image(&img, 128 << 20, Limits::default())?;
        let (proj, _) = faulty_store(&pool, Fault::PublishLanded);
        let req = cow_req(
            "publish-landed",
            "proj/publish-landed",
            multi_batch_entries(&pool),
        );
        let err = proj.create_projection(&req).unwrap_err();
        assert!(matches!(err, Error::OutcomeUnknown(_)), "got {err:?}");
        // The row landed: it is visible and, by publish order, already fully usable.
        assert!(assert_visible_implies_usable(&pool, &pid)?);
    }

    let pool = reopen(&img)?;
    assert!(assert_visible_implies_usable(&pool, &pid)?);
    let published = pool.projection_store().get_projection(&pid)?;
    let rows = staged_rows(&pool, &pid)?;
    let req = cow_req(
        "publish-landed",
        "proj/publish-landed",
        multi_batch_entries(&pool),
    );
    // The landed row is the existence authority: a retry reports Conflict, never a rebuild.
    assert!(matches!(
        pool.projection_store().create_projection(&req),
        Err(Error::Conflict(_))
    ));
    assert_eq!(pool.projection_store().get_projection(&pid)?, published);
    assert_eq!(staged_rows(&pool, &pid)?, rows);
    Ok(())
}

#[test]
fn rejected_atomic_publish_discards_staging_and_retry_converges() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("reject.img"), 128 << 20, Limits::default())?;
    let pid = ProjectionId::parse("publish-rejected")?;
    let branch_id = BranchId::parse("proj/publish-rejected")?;
    BranchStore::new(pool.raw_store()).create_branch(&CreateBranchReq {
        branch_id,
        parent_branch: None,
        scope: BranchScope::Namespace("projection:publish-rejected".into()),
        as_of: None,
    })?;
    let (proj, durability) = faulty_store(&pool, Fault::RejectWrites);
    let req = cow_req(
        "publish-rejected",
        "proj/publish-rejected",
        vec![entry("docs/a.txt", 0, Vec::new())],
    );
    let err = proj.create_projection(&req).unwrap_err();
    assert!(
        matches!(err, Error::ResourceExhausted(ref m) if m.contains("injected")),
        "a definitive pre-durability rejection is reported as-is, got {err:?}"
    );
    assert!(!assert_visible_implies_usable(&pool, &pid)?);
    assert_eq!(staged_rows(&pool, &pid)?, 0);

    durability.fault.store(Fault::None as u8, Ordering::SeqCst);
    let created = proj.create_projection(&req)?;
    assert!(assert_visible_implies_usable(&pool, &pid)?);
    // root + docs + a.txt inodes, two dentries, next_inode.
    assert_eq!(staged_rows(&pool, &pid)?, 6);
    assert!(matches!(
        proj.create_projection(&req),
        Err(Error::Conflict(_))
    ));
    assert_eq!(proj.get_projection(&pid)?, created);
    Ok(())
}

#[test]
fn duplicate_create_conflicts_for_every_published_mode_without_mutating_state() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let pool = Pool::create_image(dir.path().join("dup.img"), 128 << 20, Limits::default())?;
    let proj = pool.projection_store();
    let cow = cow_req(
        "dup-cow",
        "proj/dup-cow",
        vec![entry("docs/a.txt", 0, Vec::new())],
    );
    let read_only = mount_spec(
        "dup-ro",
        "/dup-ro",
        ProjectionMode::ReadOnly,
        false,
        vec![entry("b.txt", 0, Vec::new())],
    );
    for req in [cow, read_only] {
        let pid = req.spec.projection_id.clone();
        let created = proj.create_projection(&req)?;
        let rows = staged_rows(&pool, &pid)?;
        for _ in 0..2 {
            assert!(matches!(
                proj.create_projection(&req),
                Err(Error::Conflict(ref m)) if m.contains("already exists")
            ));
        }
        assert_eq!(proj.get_projection(&pid)?, created);
        assert_eq!(staged_rows(&pool, &pid)?, rows);
        assert!(assert_visible_implies_usable(&pool, &pid)?);
    }
    Ok(())
}
