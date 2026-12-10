//! Regression tests for #1013: a retention view read before a write-authority change or a live
//! shard attachment must never approve an ILM delete after it.
//!
//! Each WORM lock below is durable before the stale view is read, so no seal commits between that
//! read and the delete approval: only the role change (failover) or the shard publication can
//! invalidate the view.

use super::super::IlmTickReport;
use super::retention_tests::{
    KEY, Node, expire_policy, named_image, open_owner, put_expirable, seal_req,
};
use crate::lifecycle::{ApprovalWorkers, worm_guard::RetentionView};
use contracts::replication::{AuthorityTerm, ReplicaGroupId, ReplicaId};
use model::Result;
use parking_lot::Mutex;
use placement::MediaClass;
use pool::{DiskSpec, IlmPlannedAction, approval::Owner};
use replication::{
    ApprovalApplyPort, CatchupLog, DEFAULT_MAX_CATCHUP_BYTES, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, ReplicaApplier,
};
use std::{collections::BTreeMap, path::Path, sync::Arc};

const GROUP: ReplicaGroupId = ReplicaGroupId([0x13; 16]);

/// One Tier 1 replica of a shared group: its serving owner and consensus applier.
struct Replica {
    id: ReplicaId,
    name: &'static str,
    owner: Arc<Owner>,
    applier: Arc<ReplicaApplier>,
}

impl Replica {
    fn open(dir: &Path, name: &'static str, id: u8) -> Result<Self> {
        let owner = open_owner(&named_image(dir, name)?)?;
        owner.runtime().set_follower_mode();
        let runtime = Arc::clone(owner.runtime()) as Arc<dyn ApprovalApplyPort>;
        let applier = Arc::new(ReplicaApplier::new(
            GROUP,
            ReplicaId([id; 16]),
            runtime,
            Arc::new(ReplState::new(owner.raw_store())),
            Arc::new(CatchupLog::open(
                dir.join(format!("{name}-catchup")),
                owner.raw_store(),
                DEFAULT_MAX_CATCHUP_BYTES,
            )?),
        )?);
        Ok(Self {
            id: ReplicaId([id; 16]),
            name,
            owner,
            applier,
        })
    }

    fn peer(&self) -> QuorumPeer {
        QuorumPeer {
            replica: self.id,
            node: self.name.into(),
            client: self.applier.clone(),
        }
    }

    /// Win `term` and install verified Primary leadership over `peers` on this runtime.
    fn promote(&self, term: u64, peers: &[&Replica]) -> Result<Arc<QuorumCoordinator>> {
        let term = AuthorityTerm(term);
        self.applier.promote_to_term(term, 0)?;
        let coordinator = self.applier.assume_leadership(
            QuorumConfig::new(GROUP, self.id, term),
            peers.iter().map(|peer| peer.peer()).collect(),
        )?;
        assert!(
            self.owner
                .runtime()
                .replace_quorum(Arc::clone(&coordinator))
                .is_none()
        );
        assert!(!self.owner.runtime().is_follower());
        Ok(coordinator)
    }

    /// Lose write authority: back to Follower, retiring the term's coordinator.
    fn demote(&self) {
        if let Some(coordinator) = self.owner.runtime().demote_to_follower() {
            coordinator.shutdown();
        }
        assert!(self.owner.runtime().is_follower());
    }

    /// Project `leader`'s committed prefix, as its next replicated batch would.
    fn learn(&self, leader: &QuorumCoordinator) -> Result<()> {
        self.applier
            .replicated_log()
            .commit_through(leader.committed_order())
            .map(drop)
    }
}

fn lock_ids(owner_router: &pool::MicroStoreRouter) -> Result<Vec<String>> {
    Ok(owner_router
        .primary_shard()
        .list_worm_locks()?
        .into_iter()
        .map(|lock| lock.lock_id)
        .collect())
}

#[test]
fn expiry_decided_before_failover_rechecks_locks_replicated_while_following() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let a = Replica::open(dir.path(), "a", 1)?;
    let b = Replica::open(dir.path(), "b", 2)?;
    let c = Replica::open(dir.path(), "c", 3)?;
    let mut workers = ApprovalWorkers::start(&[(&a.owner, 1), (&b.owner, 1), (&c.owner, 1)])?;

    // Term 1: A leads B and C; the bucket and an expirable object replicate to both.
    let a_term1 = a.promote(1, &[&b, &c])?;
    let node_a = Node::serve(Arc::clone(&a.owner))?;
    let dataset = node_a.dataset()?;
    let (before, now_ms) = put_expirable(&node_a, &dataset)?;
    b.learn(&a_term1)?;
    c.learn(&a_term1)?;
    let ilm = node_a.ilm(node_a.objects.clone())?;

    // A is partitioned. B wins term 2 with C and seals a lock over the bucket; A, still holding
    // its term-1 authority, has not seen it.
    let b_term2 = b.promote(2, &[&c])?;
    let router_b = Arc::new(pool::MicroStoreRouter::for_primary_owner(Arc::clone(
        &b.owner,
    ))?);
    router_b
        .primary_shard()
        .worm_lock_store()
        .seal_worm_snapshot(&seal_req("worm-term-2", now_ms))?;
    c.learn(&b_term2)?;

    // A's expiry batch reads its retention view under term-1 authority: no lock yet.
    let mut stale = RetentionView::read(&node_a.router, now_ms)?;
    assert!(stale.planning_locks().is_empty());
    assert!(lock_ids(&node_a.router)?.is_empty());

    // A is deposed, follows B and receives the replicated WORM lock, then regains write
    // authority at term 3. No seal ran after the view was read.
    a.demote();
    a.applier.catch_up_from(b.applier.as_ref())?;
    assert_eq!(lock_ids(&node_a.router)?, ["worm-term-2"]);
    b.demote();
    let a_term3 = a.promote(3, &[&b, &c])?;

    // The surviving term-1 decision must not approve the delete.
    let mut report = IlmTickReport::default();
    ilm.execute_expirations(
        &expire_policy(),
        &dataset,
        &[IlmPlannedAction {
            dataset_id: dataset.dataset_id.0,
            key: KEY.into(),
            rule_id: "expire-old".into(),
            age_days: 40,
            size_bytes: before.size,
        }],
        &BTreeMap::from([(KEY.to_owned(), before.version)]),
        &mut stale,
        &mut report,
    )?;
    assert_eq!(report.skipped_worm, 1, "{report:?}");
    assert_eq!(report.expired_objects, 0, "{report:?}");
    assert_eq!(
        node_a.objects.head_object(dataset.dataset_id, KEY)?.version,
        before.version
    );

    // The next sweep under term 3 still keeps the entry.
    let report = ilm.tick_at(now_ms, None)?;
    assert_eq!(report.skipped_worm, 1, "{report:?}");
    assert_eq!(report.expired_objects, 0, "{report:?}");

    a_term3.shutdown();
    workers.shutdown()
}

#[test]
fn shard_attached_after_evaluation_contributes_its_durable_locks() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let node = Node::open(&named_image(dir.path(), "ilm-attach")?)?;
    let dataset = node.dataset()?;
    let (before, now_ms) = put_expirable(&node, &dataset)?;

    // An existing store already holding a durable lock over the bucket, not yet mounted.
    let attached = dir.path().join("attached.img");
    pool::Pool::create_image(&attached, 32 << 20, volume::Limits::default())?
        .worm_lock_store()
        .seal_worm_snapshot(&seal_req("worm-on-attached-disk", now_ms))?;

    // The tick reads its retention view before listing; the disk is attached live right after
    // listing, so its locks are absent from that view.
    let router = Arc::clone(&node.router);
    let added = Arc::new(Mutex::new(Vec::new()));
    let added_ids = Arc::clone(&added);
    let ilm = node.ilm_with_hook(Box::new(move || {
        *added_ids.lock() = router.add_disk(DiskSpec {
            disk_id: "disk-attached".into(),
            control_path: attached,
            devices: Vec::new(),
            media_class: MediaClass::Nvme,
            shards_override: Some(1),
        })?;
        Ok(())
    }))?;
    let report = ilm.tick_at(now_ms, None)?;

    assert_eq!(added.lock().len(), 1);
    assert_eq!(report.skipped_worm, 1, "{report:?}");
    assert_eq!(report.expired_objects, 0, "{report:?}");
    assert_eq!(
        node.objects.head_object(dataset.dataset_id, KEY)?.version,
        before.version
    );
    Ok(())
}
