#![forbid(unsafe_code)]
//! Comprehensive unit, failure-path, crash-resume, concurrency, latency, and property tests
//! for `stack::engine` (Phase S2, #1501).

mod support;

use model::hash::splitmix64;
use model::time::Clock;
use serde_json::json;
use stack::engine::{
    ApplyOptions, ChangeAction, ChangeReason, DEFAULT_CONCURRENCY, DEFAULT_LEASE_TTL,
    DeletionPolicy, DeploymentRecord, DriverRegistry, EngineError, GraphError, JournalEntry,
    PLAN_FORMAT_V1, Pending, PendingOp, PhysicalId, Plan, PlanError, PlanOptions, ReplaceStrategy,
    ResourceAddr, ResourceGraph, ResourceKind, ResourceNode, StackStatePort, StackTarget,
    StateError, apply, drift, plan,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use support::fake::{CrashTrigger, FakeCluster, FakeDriver, FakeOp};
use support::memory_state::InMemoryStackState;
use tokio::sync::Notify;

struct ManualClock {
    now_ms: AtomicU64,
}

impl ManualClock {
    fn new(start_ms: u64) -> Self {
        Self {
            now_ms: AtomicU64::new(start_ms),
        }
    }

    fn advance(&self, delta: Duration) {
        let delta_ms = u64::try_from(delta.as_millis()).unwrap_or(u64::MAX);
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }
}

fn node(
    kind: ResourceKind,
    logical: &str,
    desired: serde_json::Value,
    deps: Vec<ResourceAddr>,
    deletion: DeletionPolicy,
) -> ResourceNode {
    match ResourceNode::new(
        ResourceAddr::new(kind, logical),
        format!("phys-{logical}"),
        desired,
        deps,
        deletion,
        false,
    ) {
        Ok(n) => n,
        Err(e) => panic!("node construction failed: {e}"),
    }
}

fn target() -> StackTarget {
    StackTarget::new("acme", "shop", "main")
}

#[test]
fn graph_rejects_cycles_dangling_deps_and_duplicates() {
    let a = ResourceAddr::new(ResourceKind::Bucket, "a");
    let b = ResourceAddr::new(ResourceKind::Table, "b");
    let c = ResourceAddr::new(ResourceKind::Function, "c");

    // Duplicate address.
    let dup = ResourceGraph::new(vec![
        node(
            ResourceKind::Bucket,
            "a",
            json!({}),
            vec![],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Bucket,
            "a",
            json!({}),
            vec![],
            DeletionPolicy::Retain,
        ),
    ]);
    assert_eq!(dup.unwrap_err(), GraphError::DuplicateNode(a.clone()));

    // Dangling dependency.
    let dangling = ResourceGraph::new(vec![node(
        ResourceKind::Function,
        "c",
        json!({}),
        vec![b.clone()],
        DeletionPolicy::Delete,
    )]);
    assert_eq!(
        dangling.unwrap_err(),
        GraphError::DanglingDep {
            from: c.clone(),
            missing: b.clone(),
        }
    );

    // Self-cycle.
    let self_cycle = ResourceGraph::new(vec![node(
        ResourceKind::Bucket,
        "a",
        json!({}),
        vec![a.clone()],
        DeletionPolicy::Retain,
    )]);
    assert!(matches!(self_cycle.unwrap_err(), GraphError::Cycle(p) if p.len() == 2));

    // 3-node cycle a -> b -> c -> a.
    let cycle3 = ResourceGraph::new(vec![
        node(
            ResourceKind::Bucket,
            "a",
            json!({}),
            vec![c.clone()],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Table,
            "b",
            json!({}),
            vec![a.clone()],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Function,
            "c",
            json!({}),
            vec![b.clone()],
            DeletionPolicy::Delete,
        ),
    ]);
    assert!(matches!(cycle3.unwrap_err(), GraphError::Cycle(p) if p.len() >= 4));

    // Valid diamond DAG: a -> {b, c} -> d.
    let d = ResourceAddr::new(ResourceKind::Trigger, "d");
    let graph = ResourceGraph::new(vec![
        node(
            ResourceKind::Trigger,
            "d",
            json!({}),
            vec![b.clone(), c.clone()],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Function,
            "c",
            json!({}),
            vec![a.clone()],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Table,
            "b",
            json!({}),
            vec![a.clone()],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Bucket,
            "a",
            json!({}),
            vec![],
            DeletionPolicy::Retain,
        ),
    ])
    .expect("valid diamond");
    assert_eq!(
        graph.levels(),
        &[vec![a.clone()], vec![b.clone(), c.clone()], vec![d.clone()],]
    );
}

#[tokio::test]
async fn plan_rules_cover_create_drifted_deleted_update_adopt_not_owned_and_json_contract() {
    let cluster = Arc::new(FakeCluster::new());
    let drivers = cluster.registry();
    let state = InMemoryStackState::new();
    let tgt = target();

    // Pre-seed an unowned bucket live.
    cluster.seed_live(
        ResourceKind::Bucket,
        "phys-existing",
        "bucket:phys-existing",
        json!({"versioning": false}),
    );

    // 1. Present live without adopt => PlanError::NotOwned.
    let n_unowned = node(
        ResourceKind::Bucket,
        "existing",
        json!({"versioning": true}),
        vec![],
        DeletionPolicy::Retain,
    );
    let g_unowned = ResourceGraph::new(vec![n_unowned.clone()]).expect("graph");
    let p_unowned = plan(&tgt, &g_unowned, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan");
    assert_eq!(p_unowned.format, PLAN_FORMAT_V1);
    assert!(matches!(
        p_unowned.errors.as_slice(),
        [PlanError::NotOwned { addr, .. }] if *addr == n_unowned.addr
    ));

    // Apply fails closed with zero mutations when plan has errors.
    let err = apply(&tgt, &g_unowned, &state, &drivers, &ApplyOptions::default())
        .await
        .unwrap_err();
    assert!(matches!(err, EngineError::PlanErrors(_)));
    assert_eq!(cluster.total_mutations(), 0);

    // Plan JSON v1 round-trip.
    let json_bytes = serde_json::to_vec(&p_unowned).expect("serialize plan");
    let decoded: Plan = serde_json::from_slice(&json_bytes).expect("deserialize plan");
    assert_eq!(decoded, p_unowned);

    // 2. Setting adopt = true produces Adopt and brings resource into inventory without re-creating.
    let mut n_adopt = n_unowned;
    n_adopt.adopt = true;
    let n_fresh = node(
        ResourceKind::Queue,
        "jobs",
        json!({"timeout": 30}),
        vec![],
        DeletionPolicy::Delete,
    );
    let g_adopt = ResourceGraph::new(vec![n_adopt.clone(), n_fresh.clone()]).expect("graph");
    let p_adopt = plan(&tgt, &g_adopt, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan");
    assert!(!p_adopt.has_errors());
    assert_eq!(
        p_adopt
            .changes
            .iter()
            .find(|c| c.addr == n_adopt.addr)
            .expect("adopt change")
            .action,
        ChangeAction::Adopt
    );
    assert_eq!(
        p_adopt
            .changes
            .iter()
            .find(|c| c.addr == n_fresh.addr)
            .expect("create change")
            .reason,
        ChangeReason::Missing
    );

    // Input node order invariance of plan_digest.
    let g_reversed = ResourceGraph::new(vec![n_fresh.clone(), n_adopt.clone()]).expect("graph");
    let p_reversed = plan(&tgt, &g_reversed, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan");
    assert_eq!(p_adopt.plan_digest, p_reversed.plan_digest);

    let report = apply(&tgt, &g_adopt, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply");
    assert!(report.is_success());
    assert_eq!(cluster.create_count(&n_adopt.addr), 0);
    assert_eq!(cluster.create_count(&n_fresh.addr), 1);

    // 3. Delete live queue out-of-band => Create with reason DriftedDeleted; mutate bucket => Update.
    let rec = state.load(&tgt).await.expect("load");
    let queue_id = rec.inventory[&n_fresh.addr].id.clone();
    let bucket_id = rec.inventory[&n_adopt.addr].id.clone();
    assert!(cluster.delete_live(&queue_id));
    assert!(cluster.mutate_live(&bucket_id, json!({"versioning": false})));

    let p_drift = plan(&tgt, &g_adopt, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan");
    let q_change = p_drift
        .changes
        .iter()
        .find(|c| c.addr == n_fresh.addr)
        .expect("queue change");
    assert_eq!(q_change.action, ChangeAction::Create);
    assert_eq!(q_change.reason, ChangeReason::DriftedDeleted);

    let b_change = p_drift
        .changes
        .iter()
        .find(|c| c.addr == n_adopt.addr)
        .expect("bucket change");
    assert_eq!(b_change.action, ChangeAction::Update);
    assert_eq!(b_change.reason, ChangeReason::FieldChanged);
}

#[tokio::test]
async fn immutable_change_fails_plan_on_data_kinds_and_replaces_on_function() {
    let cluster = Arc::new(FakeCluster::new());
    let drivers = cluster.registry();
    let state = InMemoryStackState::new();
    let tgt = target();

    let data_kinds = [
        ResourceKind::Bucket,
        ResourceKind::Table,
        ResourceKind::RdbDatabase,
        ResourceKind::KvCluster,
    ];

    let initial_nodes: Vec<ResourceNode> = data_kinds
        .iter()
        .enumerate()
        .map(|(idx, &kind)| {
            node(
                kind,
                &format!("data-{idx}"),
                json!({"engine": "v1", "tag": "a"}),
                vec![],
                DeletionPolicy::Retain,
            )
        })
        .chain(std::iter::once(node(
            ResourceKind::Function,
            "worker",
            json!({"runtime": "js-1", "memoryMb": 256}),
            vec![],
            DeletionPolicy::Delete,
        )))
        .collect();

    let g1 = ResourceGraph::new(initial_nodes).expect("g1");
    let r1 = apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply g1");
    assert!(r1.is_success());

    // Mutate immutable field `engine` on each data kind => PlanError::ImmutableChange for every one.
    for (idx, &kind) in data_kinds.iter().enumerate() {
        let mut mutated: Vec<ResourceNode> = g1.nodes().values().cloned().collect();
        let addr = ResourceAddr::new(kind, format!("data-{idx}"));
        let target_node = mutated
            .iter_mut()
            .find(|n| n.addr == addr)
            .expect("node exists");
        *target_node = node(
            kind,
            &format!("data-{idx}"),
            json!({"engine": "v2", "tag": "a"}),
            vec![],
            DeletionPolicy::Retain,
        );
        let g_bad = ResourceGraph::new(mutated).expect("g_bad");
        let p_bad = plan(&tgt, &g_bad, &state, &drivers, &PlanOptions::default())
            .await
            .expect("plan");
        assert!(
            matches!(
                p_bad.errors.as_slice(),
                [PlanError::ImmutableChange { addr: err_addr, fields }]
                if *err_addr == addr && fields == &vec!["/engine".to_owned()]
            ),
            "expected ImmutableChange for data kind {kind}, got {:?}",
            p_bad.errors
        );

        let before_mutations = cluster.total_mutations();
        let apply_err = apply(&tgt, &g_bad, &state, &drivers, &ApplyOptions::default())
            .await
            .unwrap_err();
        assert!(matches!(apply_err, EngineError::PlanErrors(_)));
        assert_eq!(cluster.total_mutations(), before_mutations);
    }

    // Mutate immutable field `runtime` on Function => ChangeAction::Replace, succeeds cleanly.
    let mut fn_mutated: Vec<ResourceNode> = g1.nodes().values().cloned().collect();
    let fn_addr = ResourceAddr::new(ResourceKind::Function, "worker");
    let fn_node = fn_mutated
        .iter_mut()
        .find(|n| n.addr == fn_addr)
        .expect("fn exists");
    *fn_node = node(
        ResourceKind::Function,
        "worker",
        json!({"runtime": "js-2", "memoryMb": 256}),
        vec![],
        DeletionPolicy::Delete,
    );
    let g_fn = ResourceGraph::new(fn_mutated).expect("g_fn");
    let p_fn = plan(&tgt, &g_fn, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan");
    assert!(!p_fn.has_errors());
    let fn_change = p_fn
        .changes
        .iter()
        .find(|c| c.addr == fn_addr)
        .expect("fn change");
    assert_eq!(fn_change.action, ChangeAction::Replace);

    let r_fn = apply(&tgt, &g_fn, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply replace");
    assert!(r_fn.is_success());

    let p_after = plan(&tgt, &g_fn, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan after");
    assert!(
        p_after
            .changes
            .iter()
            .all(|c| c.action == ChangeAction::NoOp)
    );
}

#[tokio::test]
async fn replace_create_before_delete_updates_dependents_before_deleting_old() {
    let cluster = Arc::new(FakeCluster::new());
    let drivers = cluster.registry();
    let state = InMemoryStackState::new();
    let tgt = target();

    let fn_addr = ResourceAddr::new(ResourceKind::Function, "ingest");
    let trig_addr = ResourceAddr::new(ResourceKind::Trigger, "on-order");

    let g1 = ResourceGraph::new(vec![
        node(
            ResourceKind::Function,
            "ingest",
            json!({"runtime": "js-1"}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "on-order",
            json!({"batchSize": 10}),
            vec![fn_addr.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g1");

    assert!(
        apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("apply g1")
            .is_success()
    );
    let old_fn_id = state.load(&tgt).await.expect("load").inventory[&fn_addr]
        .id
        .clone();
    cluster.clear_events();

    // Immutable change on Function (CreateBeforeDelete) + mutable update on dependent Trigger.
    let g2 = ResourceGraph::new(vec![
        node(
            ResourceKind::Function,
            "ingest",
            json!({"runtime": "js-2"}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "on-order",
            json!({"batchSize": 25}),
            vec![fn_addr.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g2");

    let r2 = apply(&tgt, &g2, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply g2");
    assert!(r2.is_success());

    let events = cluster.events();
    let create_new_fn = events
        .iter()
        .position(|e| e.op == FakeOp::Create && e.addr.as_ref() == Some(&fn_addr))
        .expect("create new fn");
    let update_trig = events
        .iter()
        .position(|e| e.op == FakeOp::Update && e.addr.as_ref() == Some(&trig_addr))
        .expect("update trig");
    let delete_old_fn = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.id == old_fn_id)
        .expect("delete old fn");

    assert!(create_new_fn < update_trig);
    assert!(update_trig < delete_old_fn);

    let new_fn_id = state.load(&tgt).await.expect("load").inventory[&fn_addr]
        .id
        .clone();
    assert_ne!(new_fn_id, old_fn_id);
    assert!(
        !plan(&tgt, &g2, &state, &drivers, &PlanOptions::default())
            .await
            .expect("plan")
            .has_changes()
    );
}

#[tokio::test]
async fn replace_delete_before_create_detaches_dependents_first() {
    let cluster = Arc::new(FakeCluster::new());
    let drivers = cluster.registry();
    let state = InMemoryStackState::new();
    let tgt = target();

    let q_addr = ResourceAddr::new(ResourceKind::Queue, "orders");
    let trig_addr = ResourceAddr::new(ResourceKind::Trigger, "on-queue");

    let g1 = ResourceGraph::new(vec![
        node(
            ResourceKind::Queue,
            "orders",
            json!({"fifo": false}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "on-queue",
            json!({"batchSize": 5}),
            vec![q_addr.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g1");

    assert!(
        apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("apply g1")
            .is_success()
    );
    cluster.clear_events();

    // Immutable change `fifo` on Queue (DeleteBeforeCreate).
    let g2 = ResourceGraph::new(vec![
        node(
            ResourceKind::Queue,
            "orders",
            json!({"fifo": true}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "on-queue",
            json!({"batchSize": 5}),
            vec![q_addr.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g2");

    let r2 = apply(&tgt, &g2, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply g2");
    assert!(r2.is_success());

    let events = cluster.events();
    let detach_trig = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&trig_addr))
        .expect("detach trig");
    let delete_q = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&q_addr))
        .expect("delete old queue");
    let create_q = events
        .iter()
        .position(|e| e.op == FakeOp::Create && e.addr.as_ref() == Some(&q_addr))
        .expect("create new queue");
    let recreate_trig = events
        .iter()
        .position(|e| e.op == FakeOp::Create && e.addr.as_ref() == Some(&trig_addr))
        .expect("recreate trig");

    assert!(detach_trig < delete_q);
    assert!(delete_q < create_q);
    assert!(create_q < recreate_trig);

    assert!(
        !plan(&tgt, &g2, &state, &drivers, &PlanOptions::default())
            .await
            .expect("plan")
            .has_changes()
    );
}

#[tokio::test]
async fn replace_delete_before_create_rejects_data_dependent_detach() {
    let cluster = Arc::new(FakeCluster::new());
    let drivers = cluster.registry();
    let state = InMemoryStackState::new();
    let tgt = target();

    let role_addr = ResourceAddr::new(ResourceKind::IamRole, "app-role");
    let bucket_addr = ResourceAddr::new(ResourceKind::Bucket, "data-bucket");

    let g1 = ResourceGraph::new(vec![
        node(
            ResourceKind::IamRole,
            "app-role",
            json!({"immutable": "v1"}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Bucket,
            "data-bucket",
            json!({"tag": "a"}),
            vec![role_addr.clone()],
            DeletionPolicy::Retain,
        ),
    ])
    .expect("g1");
    assert!(
        apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("apply g1")
            .is_success()
    );

    let g2 = ResourceGraph::new(vec![
        node(
            ResourceKind::IamRole,
            "app-role",
            json!({"immutable": "v2"}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Bucket,
            "data-bucket",
            json!({"tag": "a"}),
            vec![role_addr.clone()],
            DeletionPolicy::Retain,
        ),
    ])
    .expect("g2");

    let p2 = plan(&tgt, &g2, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan g2");
    assert!(matches!(
        p2.errors.as_slice(),
        [PlanError::DataDependentDetach { addr, dependent }]
        if *addr == role_addr && *dependent == bucket_addr
    ));
}

#[tokio::test]
async fn prune_orphans_retain_nodes_and_deletes_dependents_before_dependencies() {
    let cluster = Arc::new(FakeCluster::new());
    let drivers = cluster.registry();
    let state = InMemoryStackState::new();
    let tgt = target();

    let keep_addr = ResourceAddr::new(ResourceKind::Bucket, "keep");
    let root_addr = ResourceAddr::new(ResourceKind::Bucket, "drop-root");
    let mid_addr = ResourceAddr::new(ResourceKind::BucketPolicy, "drop-mid");
    let leaf_addr = ResourceAddr::new(ResourceKind::Trigger, "drop-leaf");
    let stay_addr = ResourceAddr::new(ResourceKind::Queue, "stay");

    let g1 = ResourceGraph::new(vec![
        node(
            ResourceKind::Bucket,
            "keep",
            json!({"tier": "hot"}),
            vec![],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Bucket,
            "drop-root",
            json!({"tier": "tmp"}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::BucketPolicy,
            "drop-mid",
            json!({"effect": "allow"}),
            vec![root_addr.clone()],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "drop-leaf",
            json!({"enabled": true}),
            vec![mid_addr.clone()],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Queue,
            "stay",
            json!({"fifo": false}),
            vec![],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g1");

    assert!(
        apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("apply g1")
            .is_success()
    );
    let keep_id = state.load(&tgt).await.expect("load").inventory[&keep_addr]
        .id
        .clone();
    cluster.clear_events();

    // Remove `keep` (Retain) and the entire `drop-*` chain (Delete), keeping only `stay`.
    let g2 = ResourceGraph::new(vec![node(
        ResourceKind::Queue,
        "stay",
        json!({"fifo": false}),
        vec![],
        DeletionPolicy::Delete,
    )])
    .expect("g2");

    let p2 = plan(&tgt, &g2, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan g2");
    assert_eq!(
        p2.changes
            .iter()
            .find(|c| c.addr == keep_addr)
            .expect("keep")
            .action,
        ChangeAction::Orphan
    );
    for addr in [&root_addr, &mid_addr, &leaf_addr] {
        assert_eq!(
            p2.changes
                .iter()
                .find(|c| c.addr == *addr)
                .expect("drop")
                .action,
            ChangeAction::Delete
        );
    }

    let r2 = apply(&tgt, &g2, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply g2");
    assert!(r2.is_success());

    // Retained node was NOT deleted live, yet was dropped from inventory.
    let live = cluster.live_resources();
    assert!(live.contains_key(&keep_id));
    let inv = state.load(&tgt).await.expect("load").inventory;
    assert_eq!(inv.keys().cloned().collect::<Vec<_>>(), vec![stay_addr]);

    // Deleted chain ran in strict reverse topological order: leaf -> mid -> root.
    let events = cluster.events();
    assert!(
        !events.iter().any(|e| e.id == keep_id),
        "retained resource must never receive a delete call"
    );
    let del_leaf = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&leaf_addr))
        .expect("del leaf");
    let del_mid = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&mid_addr))
        .expect("del mid");
    let del_root = events
        .iter()
        .position(|e| e.op == FakeOp::Delete && e.addr.as_ref() == Some(&root_addr))
        .expect("del root");
    assert!(del_leaf < del_mid);
    assert!(del_mid < del_root);
}

#[tokio::test]
async fn expected_plan_digest_mismatch_returns_plan_stale_with_zero_mutations() {
    let cluster = Arc::new(FakeCluster::new());
    let drivers = cluster.registry();
    let state = InMemoryStackState::new();
    let tgt = target();

    let g1 = ResourceGraph::new(vec![node(
        ResourceKind::Bucket,
        "assets",
        json!({"versioning": false}),
        vec![],
        DeletionPolicy::Retain,
    )])
    .expect("g1");
    let p1 = plan(&tgt, &g1, &state, &drivers, &PlanOptions::default())
        .await
        .expect("p1");

    // Mutate the desired graph so re-plan under lease yields a different digest.
    let g2 = ResourceGraph::new(vec![node(
        ResourceKind::Bucket,
        "assets",
        json!({"versioning": true}),
        vec![],
        DeletionPolicy::Retain,
    )])
    .expect("g2");

    let err = apply(
        &tgt,
        &g2,
        &state,
        &drivers,
        &ApplyOptions::with_expected_plan(&p1),
    )
    .await
    .unwrap_err();
    assert!(matches!(err, EngineError::PlanStale { .. }));
    assert_eq!(cluster.total_mutations(), 0);
}

#[tokio::test]
async fn concurrent_applies_allow_one_holder_and_reject_other_with_stack_busy() {
    let cluster = Arc::new(FakeCluster::new());
    cluster.set_mutation_latency(Duration::from_millis(60));
    let drivers = cluster.registry();
    let state = Arc::new(InMemoryStackState::new());
    let tgt = target();

    let graph = Arc::new(
        ResourceGraph::new(vec![
            node(
                ResourceKind::Bucket,
                "b1",
                json!({}),
                vec![],
                DeletionPolicy::Retain,
            ),
            node(
                ResourceKind::Function,
                "f1",
                json!({"runtime": "js"}),
                vec![ResourceAddr::new(ResourceKind::Bucket, "b1")],
                DeletionPolicy::Delete,
            ),
        ])
        .expect("graph"),
    );

    let opts_a = ApplyOptions {
        holder: "holder-a".to_owned(),
        ..ApplyOptions::default()
    };
    let opts_b = ApplyOptions {
        holder: "holder-b".to_owned(),
        ..ApplyOptions::default()
    };

    let (res_a, res_b) = tokio::join!(
        apply(&tgt, &graph, state.as_ref(), &drivers, &opts_a),
        apply(&tgt, &graph, state.as_ref(), &drivers, &opts_b),
    );

    let (ok_count, busy_count) = match (res_a, res_b) {
        (Ok(r), Err(EngineError::StackBusy { .. })) if r.is_success() => (1, 1),
        (Err(EngineError::StackBusy { .. }), Ok(r)) if r.is_success() => (1, 1),
        (a, b) => panic!("expected exactly one Ok and one StackBusy, got ({a:?}, {b:?})"),
    };
    assert_eq!((ok_count, busy_count), (1, 1));
    // Exactly 2 creates (only the winning holder mutated).
    assert_eq!(cluster.total_mutations(), 2);
}

#[tokio::test]
async fn lease_renewal_keeps_lease_alive_and_expired_lease_allows_takeover() {
    // Part A: deterministic clock verifies TTL 30s takeover and fencing of stale lease.
    let clock = Arc::new(ManualClock::new(1_000));
    let state = InMemoryStackState::with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let tgt = target();

    let lease1 = state
        .acquire_lease(&tgt, "holder-1", DEFAULT_LEASE_TTL)
        .await
        .expect("acquire 1");
    clock.advance(Duration::from_millis(29_999));
    assert!(matches!(
        state
            .acquire_lease(&tgt, "holder-2", DEFAULT_LEASE_TTL)
            .await,
        Err(StateError::StackBusy { .. })
    ));

    clock.advance(Duration::from_millis(1));
    let lease2 = state
        .acquire_lease(&tgt, "holder-2", DEFAULT_LEASE_TTL)
        .await
        .expect("takeover after 30s TTL");
    assert_ne!(lease1.token, lease2.token);

    // Stale holder is fenced on journal and commit.
    assert!(matches!(
        state
            .journal(
                &tgt,
                &lease1,
                JournalEntry::Removed {
                    addr: ResourceAddr::new(ResourceKind::Bucket, "x"),
                },
            )
            .await,
        Err(StateError::LeaseLost { .. })
    ));
    state.release_lease(&tgt, &lease2).await.expect("release");

    // Part B: background renewal extends a short-TTL lease across a multi-level apply.
    let cluster = Arc::new(FakeCluster::new());
    cluster.set_mutation_latency(Duration::from_millis(25));
    let drivers = cluster.registry();
    let real_state = InMemoryStackState::new();

    let mut nodes = Vec::new();
    let mut prev: Option<ResourceAddr> = None;
    for i in 0..4 {
        let addr = ResourceAddr::new(ResourceKind::Queue, format!("q-{i}"));
        let deps = prev.into_iter().collect();
        nodes.push(node(
            ResourceKind::Queue,
            &format!("q-{i}"),
            json!({"step": i}),
            deps,
            DeletionPolicy::Delete,
        ));
        prev = Some(addr);
    }
    let g_chain = ResourceGraph::new(nodes).expect("chain");
    let opts = ApplyOptions {
        holder: "renewing-holder".to_owned(),
        lease_ttl: Duration::from_millis(60),
        lease_renew_interval: Duration::from_millis(15),
        ..ApplyOptions::default()
    };
    let report = apply(&tgt, &g_chain, &real_state, &drivers, &opts)
        .await
        .expect("apply survives past initial TTL via renewal");
    assert!(report.is_success());
    assert_eq!(report.applied.len(), 4);
}

#[tokio::test]
async fn crash_after_every_driver_mutation_converges_with_no_duplicate_creates() {
    // 10-node DAG across 4 topological levels mixing data, name-keyed, and server-ID kinds.
    let b1 = ResourceAddr::new(ResourceKind::Bucket, "b1");
    let t1 = ResourceAddr::new(ResourceKind::Table, "t1");
    let r1 = ResourceAddr::new(ResourceKind::IamRole, "r1");
    let q1 = ResourceAddr::new(ResourceKind::Queue, "q1");
    let bp1 = ResourceAddr::new(ResourceKind::BucketPolicy, "bp1");
    let fn1 = ResourceAddr::new(ResourceKind::Function, "fn1");
    let fn2 = ResourceAddr::new(ResourceKind::Function, "fn2");
    let tr1 = ResourceAddr::new(ResourceKind::Trigger, "tr1");
    let tr2 = ResourceAddr::new(ResourceKind::Trigger, "tr2");
    let ai1 = ResourceAddr::new(ResourceKind::AutoIndex, "ai1");

    let graph = Arc::new(
        ResourceGraph::new(vec![
            node(
                ResourceKind::Bucket,
                "b1",
                json!({"v": 1}),
                vec![],
                DeletionPolicy::Retain,
            ),
            node(
                ResourceKind::Table,
                "t1",
                json!({"v": 1}),
                vec![],
                DeletionPolicy::Retain,
            ),
            node(
                ResourceKind::IamRole,
                "r1",
                json!({"v": 1}),
                vec![],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Queue,
                "q1",
                json!({"v": 1}),
                vec![],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::BucketPolicy,
                "bp1",
                json!({"v": 1}),
                vec![b1.clone()],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::AutoIndex,
                "ai1",
                json!({"v": 1}),
                vec![b1.clone()],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Function,
                "fn1",
                json!({"v": 1}),
                vec![r1.clone(), t1.clone()],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Function,
                "fn2",
                json!({"v": 1}),
                vec![r1.clone(), q1.clone()],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Trigger,
                "tr1",
                json!({"v": 1}),
                vec![fn1.clone(), t1.clone()],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Trigger,
                "tr2",
                json!({"v": 1}),
                vec![fn2.clone(), q1.clone()],
                DeletionPolicy::Delete,
            ),
        ])
        .expect("graph"),
    );

    let total_creates = graph.len();
    for crash_step in 1..=total_creates {
        let clock = Arc::new(ManualClock::new(10_000));
        let state = Arc::new(InMemoryStackState::with_clock(
            Arc::clone(&clock) as Arc<dyn Clock>
        ));
        let cluster = Arc::new(FakeCluster::new());
        let drivers = Arc::new(cluster.registry());
        let tgt = target();

        let reached = Arc::new(Notify::new());
        cluster.set_crash_trigger(Some(CrashTrigger {
            target_seq: crash_step,
            reached: Arc::clone(&reached),
        }));

        // Run with concurrency = 1 so every single mutation step 1..=N is deterministically hit.
        let handle = {
            let tgt = tgt.clone();
            let graph = Arc::clone(&graph);
            let state = Arc::clone(&state);
            let drivers = Arc::clone(&drivers);
            tokio::spawn(async move {
                let opts = ApplyOptions {
                    concurrency: 1,
                    holder: "crashed-holder".to_owned(),
                    ..ApplyOptions::default()
                };
                apply(&tgt, &graph, state.as_ref(), &drivers, &opts).await
            })
        };

        reached.notified().await;
        handle.abort();
        let _ = handle.await;

        // Lease must still be held before TTL expiry.
        clock.advance(Duration::from_secs(10));
        let busy = apply(
            &tgt,
            &graph,
            state.as_ref(),
            &drivers,
            &ApplyOptions {
                holder: "early-resumer".to_owned(),
                ..ApplyOptions::default()
            },
        )
        .await;
        assert!(matches!(busy, Err(EngineError::StackBusy { .. })));

        // Advance past 30s TTL for takeover, disarm crash trigger, and resume.
        clock.advance(Duration::from_secs(21));
        cluster.set_crash_trigger(None);

        let resumed = apply(
            &tgt,
            &graph,
            state.as_ref(),
            &drivers,
            &ApplyOptions {
                holder: "resumer".to_owned(),
                ..ApplyOptions::default()
            },
        )
        .await
        .expect("resumed apply succeeds");
        assert!(resumed.is_success());
        assert!(
            resumed.resumed_pending >= 1,
            "crash step {crash_step} must leave at least one pending entry to resume"
        );

        // Verify convergence and zero duplicate creates.
        let rec = state.load(&tgt).await.expect("load");
        assert!(rec.pending.is_empty());
        assert_eq!(
            rec.inventory.keys().collect::<BTreeSet<_>>(),
            graph.nodes().keys().collect::<BTreeSet<_>>()
        );
        for addr in graph.nodes().keys() {
            assert_eq!(
                cluster.create_count(addr),
                1,
                "crash step {crash_step}: duplicate or missing create for {addr}"
            );
        }
        let post_plan = plan(
            &tgt,
            &graph,
            state.as_ref(),
            &drivers,
            &PlanOptions::default(),
        )
        .await
        .expect("post plan");
        assert!(
            post_plan
                .changes
                .iter()
                .all(|c| c.action == ChangeAction::NoOp),
            "crash step {crash_step}: expected all NoOp after resume"
        );
    }

    // Also verify crash after every mutation during an update + prune transition!
    let g_next = Arc::new(
        ResourceGraph::new(vec![
            node(
                ResourceKind::Bucket,
                "b1",
                json!({"v": 2}),
                vec![],
                DeletionPolicy::Retain,
            ),
            node(
                ResourceKind::Table,
                "t1",
                json!({"v": 2}),
                vec![],
                DeletionPolicy::Retain,
            ),
            node(
                ResourceKind::IamRole,
                "r1",
                json!({"v": 2}),
                vec![],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Function,
                "fn1",
                json!({"v": 2}),
                vec![r1.clone(), t1.clone()],
                DeletionPolicy::Delete,
            ),
            // Removed: bp1, ai1, q1, fn2, tr1, tr2 (all Delete).
        ])
        .expect("g_next"),
    );

    // 4 updates + 6 deletes = 10 driver mutations.
    for crash_step in 1..=10 {
        let clock = Arc::new(ManualClock::new(10_000));
        let state = Arc::new(InMemoryStackState::with_clock(
            Arc::clone(&clock) as Arc<dyn Clock>
        ));
        let cluster = Arc::new(FakeCluster::new());
        let drivers = Arc::new(cluster.registry());
        let tgt = target();

        assert!(
            apply(
                &tgt,
                &graph,
                state.as_ref(),
                &drivers,
                &ApplyOptions::default()
            )
            .await
            .expect("seed g1")
            .is_success()
        );
        let base_mutations = cluster.total_mutations();

        let reached = Arc::new(Notify::new());
        cluster.set_crash_trigger(Some(CrashTrigger {
            target_seq: base_mutations + crash_step,
            reached: Arc::clone(&reached),
        }));

        let handle = {
            let tgt = tgt.clone();
            let g_next = Arc::clone(&g_next);
            let state = Arc::clone(&state);
            let drivers = Arc::clone(&drivers);
            tokio::spawn(async move {
                apply(
                    &tgt,
                    &g_next,
                    state.as_ref(),
                    &drivers,
                    &ApplyOptions {
                        concurrency: 1,
                        holder: "crash-v2".to_owned(),
                        ..ApplyOptions::default()
                    },
                )
                .await
            })
        };
        reached.notified().await;
        handle.abort();
        let _ = handle.await;

        clock.advance(Duration::from_secs(31));
        cluster.set_crash_trigger(None);

        let resumed = apply(
            &tgt,
            &g_next,
            state.as_ref(),
            &drivers,
            &ApplyOptions {
                holder: "resume-v2".to_owned(),
                ..ApplyOptions::default()
            },
        )
        .await
        .expect("resume v2");
        assert!(resumed.is_success());

        let rec = state.load(&tgt).await.expect("load");
        assert!(rec.pending.is_empty());
        assert_eq!(
            rec.inventory.keys().collect::<BTreeSet<_>>(),
            g_next.nodes().keys().collect::<BTreeSet<_>>()
        );
        for (addr, count) in cluster.all_create_counts() {
            assert!(
                count <= 1,
                "transition crash step {crash_step}: create count {count} > 1 for {addr}"
            );
        }
        assert!(
            !plan(
                &tgt,
                &g_next,
                state.as_ref(),
                &drivers,
                &PlanOptions::default()
            )
            .await
            .expect("post plan v2")
            .has_changes()
        );
    }

    let _ = (bp1, fn2, tr1, tr2, ai1);
}

#[tokio::test]
async fn driver_failure_stops_new_work_preserves_completed_work_and_converges_on_retry() {
    let cluster = Arc::new(FakeCluster::new());
    let drivers = cluster.registry();
    let state = InMemoryStackState::new();
    let tgt = target();

    let a = ResourceAddr::new(ResourceKind::Bucket, "a");
    let b = ResourceAddr::new(ResourceKind::Function, "b");
    let c = ResourceAddr::new(ResourceKind::Trigger, "c");

    let graph = ResourceGraph::new(vec![
        node(
            ResourceKind::Bucket,
            "a",
            json!({}),
            vec![],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Function,
            "b",
            json!({}),
            vec![a.clone()],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "c",
            json!({}),
            vec![b.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("graph");

    cluster.fail_next_create(b.clone());

    let report1 = apply(&tgt, &graph, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("apply returns report on driver error");
    assert!(!report1.is_success());
    assert_eq!(report1.failed.as_ref().expect("failed").addr, b);
    // Completed work (`a`) stays journaled (no rollback); downstream (`c`) never started.
    assert_eq!(cluster.create_count(&a), 1);
    assert_eq!(cluster.create_count(&b), 0);
    assert_eq!(cluster.create_count(&c), 0);
    let rec1 = state.load(&tgt).await.expect("load");
    assert!(rec1.inventory.contains_key(&a));

    // Next apply converges cleanly without recreating `a`.
    let report2 = apply(&tgt, &graph, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("retry apply");
    assert!(report2.is_success());
    assert_eq!(cluster.create_count(&a), 1);
    assert_eq!(cluster.create_count(&b), 1);
    assert_eq!(cluster.create_count(&c), 1);
    assert!(
        !plan(&tgt, &graph, &state, &drivers, &PlanOptions::default())
            .await
            .expect("plan")
            .has_changes()
    );

    // Transient update failure on `b` stops before `c`, then converges on retry.
    let g_upd = ResourceGraph::new(vec![
        node(
            ResourceKind::Bucket,
            "a",
            json!({"v": 2}),
            vec![],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Function,
            "b",
            json!({"v": 2}),
            vec![a.clone()],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "c",
            json!({"v": 2}),
            vec![b.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g_upd");
    cluster.fail_next_update(b.clone());
    let r_upd1 = apply(&tgt, &g_upd, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("update fail report");
    assert_eq!(r_upd1.failed.as_ref().expect("failed update").addr, b);
    assert!(
        apply(&tgt, &g_upd, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("update retry")
            .is_success()
    );

    // Transient delete failure on `c` stops before deleting `b`, then converges on retry.
    let c_id = state.load(&tgt).await.expect("load").inventory[&c]
        .id
        .clone();
    cluster.fail_next_delete(c_id);
    let g_prune = ResourceGraph::new(vec![node(
        ResourceKind::Bucket,
        "a",
        json!({"v": 2}),
        vec![],
        DeletionPolicy::Retain,
    )])
    .expect("g_prune");
    let r_del1 = apply(&tgt, &g_prune, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("delete fail report");
    assert_eq!(r_del1.failed.as_ref().expect("failed delete").addr, c);
    assert!(
        state
            .load(&tgt)
            .await
            .expect("load")
            .inventory
            .contains_key(&b)
    );
    assert!(
        apply(&tgt, &g_prune, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("delete retry")
            .is_success()
    );
    assert!(
        !plan(&tgt, &g_prune, &state, &drivers, &PlanOptions::default())
            .await
            .expect("post prune plan")
            .has_changes()
    );
}

#[tokio::test]
async fn drift_reports_all_non_noop_changes() {
    let cluster = Arc::new(FakeCluster::new());
    let drivers = cluster.registry();
    let state = InMemoryStackState::new();
    let tgt = target();

    let b = ResourceAddr::new(ResourceKind::Bucket, "assets");
    let q = ResourceAddr::new(ResourceKind::Queue, "events");
    let f = ResourceAddr::new(ResourceKind::Function, "handler");

    let graph = ResourceGraph::new(vec![
        node(
            ResourceKind::Bucket,
            "assets",
            json!({"tag": "prod"}),
            vec![],
            DeletionPolicy::Retain,
        ),
        node(
            ResourceKind::Queue,
            "events",
            json!({"timeout": 30}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Function,
            "handler",
            json!({"mem": 128}),
            vec![],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("graph");

    assert!(
        apply(&tgt, &graph, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("apply")
            .is_success()
    );

    let clean = drift(&tgt, &graph, &state, &drivers, &PlanOptions::default())
        .await
        .expect("drift clean");
    assert!(!clean.has_drift);
    assert!(clean.drifted.is_empty());

    let inv = state.load(&tgt).await.expect("load").inventory;
    cluster.mutate_live(&inv[&b].id, json!({"tag": "tampered"}));
    cluster.delete_live(&inv[&q].id);

    let report = drift(&tgt, &graph, &state, &drivers, &PlanOptions::default())
        .await
        .expect("drift detected");
    assert!(report.has_drift);
    assert_eq!(report.drifted.len(), 2);
    assert!(
        report
            .drifted
            .iter()
            .all(|c| c.action != ChangeAction::NoOp)
    );
    assert!(
        report
            .drifted
            .iter()
            .any(|c| c.addr == b && c.action == ChangeAction::Update)
    );
    assert!(report.drifted.iter().any(|c| c.addr == q
        && c.action == ChangeAction::Create
        && c.reason == ChangeReason::DriftedDeleted));
    assert!(!report.drifted.iter().any(|c| c.addr == f));
}

#[tokio::test]
async fn plan_500_nodes_5ms_latency_concurrency_16_under_1s_bounded_parallelism() {
    let cluster = Arc::new(FakeCluster::new());
    cluster.set_describe_latency(Duration::from_millis(5));
    let drivers = cluster.registry();
    let state = InMemoryStackState::new();
    let tgt = target();

    let nodes: Vec<ResourceNode> = (0..500)
        .map(|i| {
            let kind = ResourceKind::ALL[i % ResourceKind::ALL.len()];
            node(
                kind,
                &format!("res-{i:04}"),
                json!({"index": i}),
                vec![],
                kind.default_deletion_policy(),
            )
        })
        .collect();
    let graph = ResourceGraph::new(nodes).expect("500-node graph");

    cluster.reset_peak_describes();
    let start = Instant::now();
    let planned = plan(
        &tgt,
        &graph,
        &state,
        &drivers,
        &PlanOptions {
            concurrency: DEFAULT_CONCURRENCY,
        },
    )
    .await
    .expect("plan 500 nodes");
    let elapsed = start.elapsed();

    assert_eq!(planned.changes.len(), 500);
    assert!(!planned.has_errors());
    assert!(
        elapsed < Duration::from_secs(1),
        "planning 500 nodes at 5ms latency / concurrency 16 took {elapsed:?} (>= 1s)"
    );
    let peak = cluster.peak_describes();
    assert!(
        peak > 1 && peak <= DEFAULT_CONCURRENCY,
        "expected bounded parallelism 1 < peak <= {DEFAULT_CONCURRENCY}, got {peak}"
    );
}

#[tokio::test]
async fn property_1000_random_graphs_up_to_200_nodes_converge_idempotently() {
    let mut seed: u64 = 0x57AC_1501_2026_0001;
    let mut next_u64 = || {
        seed = splitmix64(seed.wrapping_add(0x9E37_79B9_7F4A_7C15));
        seed
    };

    let cluster_template_kinds = ResourceKind::ALL;

    for iter in 0..1_000usize {
        let cluster = Arc::new(FakeCluster::new());
        // Register all 12 kinds with varied replace strategies (default mix of CreateBeforeDelete & DeleteBeforeCreate).
        let mut drivers = DriverRegistry::new();
        for kind in cluster_template_kinds {
            let strat = if kind == ResourceKind::Function || kind == ResourceKind::Trigger {
                ReplaceStrategy::CreateBeforeDelete
            } else {
                ReplaceStrategy::DeleteBeforeCreate
            };
            drivers.register(Arc::new(
                FakeDriver::new(Arc::clone(&cluster), kind).with_replace_strategy(strat),
            ));
        }

        let state = InMemoryStackState::new();
        let tgt = StackTarget::new("prop", format!("s-{iter}"), "main");

        // Size distributed across 1..=200 (ensuring top end 200 is exercised repeatedly).
        let n_nodes = if iter % 25 == 0 {
            200
        } else {
            ((next_u64() as usize) % 200) + 1
        };

        let mut nodes = Vec::with_capacity(n_nodes);
        let mut addrs: Vec<ResourceAddr> = Vec::with_capacity(n_nodes);

        for idx in 0..n_nodes {
            let kind = cluster_template_kinds[(next_u64() as usize) % cluster_template_kinds.len()];
            let addr = ResourceAddr::new(kind, format!("n{idx}"));
            let deletion = if (next_u64() & 1) == 0 {
                DeletionPolicy::Delete
            } else {
                DeletionPolicy::Retain
            };

            // Forward-only edges (dep_idx < idx) guarantee an acyclic DAG.
            let max_deps = idx.min(3);
            let dep_count = if max_deps == 0 {
                0
            } else {
                (next_u64() as usize) % (max_deps + 1)
            };
            let mut deps = Vec::with_capacity(dep_count);
            for _ in 0..dep_count {
                let dep_idx = (next_u64() as usize) % idx;
                deps.push(addrs[dep_idx].clone());
            }

            let desired = json!({
                "immutable": format!("imm-{}", next_u64() % 4),
                "mutable": next_u64() % 100,
            });
            nodes.push(
                ResourceNode::new(
                    addr.clone(),
                    format!("p-{iter}-{idx}"),
                    desired,
                    deps,
                    deletion,
                    false,
                )
                .expect("node"),
            );
            addrs.push(addr);
        }

        let g1 = ResourceGraph::new(nodes).expect("random DAG must be valid");

        // 1. Apply G1.
        let r1 = apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("apply g1");
        assert!(
            r1.is_success(),
            "iter {iter}: g1 apply failed: {:?}",
            r1.failed
        );

        // 2. Plan after apply gives all NoOp.
        let p1 = plan(&tgt, &g1, &state, &drivers, &PlanOptions::default())
            .await
            .expect("plan g1");
        assert!(!p1.has_errors(), "iter {iter}: unexpected plan errors");
        assert!(
            p1.changes.iter().all(|c| c.action == ChangeAction::NoOp),
            "iter {iter}: expected all NoOp after apply"
        );

        // 3. Applying twice performs zero driver mutations.
        let before_second = cluster.total_mutations();
        let r1_second = apply(&tgt, &g1, &state, &drivers, &ApplyOptions::default())
            .await
            .expect("second apply g1");
        assert!(r1_second.is_success());
        assert_eq!(
            cluster.total_mutations(),
            before_second,
            "iter {iter}: second apply must perform zero driver mutations"
        );

        // 4. Inventory equals graph.
        let rec1 = state.load(&tgt).await.expect("load rec1");
        assert_eq!(
            rec1.inventory.keys().collect::<BTreeSet<_>>(),
            g1.nodes().keys().collect::<BTreeSet<_>>(),
            "iter {iter}: inventory mismatch after g1"
        );

        // 5. Every 4th iteration also tests a transition G1 -> G2 (updates, prunes, orphans, additions).
        if iter % 4 == 0 {
            let mut next_nodes = Vec::new();
            let mut kept_addrs: BTreeSet<ResourceAddr> = BTreeSet::new();
            let mut orphan_ids: Vec<PhysicalId> = Vec::new();
            let mut deleted_ids: Vec<PhysicalId> = Vec::new();

            for n in g1.nodes().values() {
                // Keep ~70% of nodes whose dependencies are all kept (so graph remains closed).
                let deps_kept = n.deps.iter().all(|d| kept_addrs.contains(d));
                let keep = deps_kept && (next_u64() % 10) < 7;
                if keep {
                    let mut desired = n.desired.clone();
                    if (next_u64() & 1) == 0
                        && let Some(obj) = desired.as_object_mut()
                    {
                        obj.insert("mutable".to_owned(), json!(next_u64() % 1000));
                    }
                    kept_addrs.insert(n.addr.clone());
                    next_nodes.push(
                        ResourceNode::new(
                            n.addr.clone(),
                            n.physical.clone(),
                            desired,
                            n.deps.clone(),
                            n.deletion,
                            false,
                        )
                        .expect("node"),
                    );
                } else {
                    let pid = rec1.inventory[&n.addr].id.clone();
                    match n.deletion {
                        DeletionPolicy::Retain => orphan_ids.push(pid),
                        DeletionPolicy::Delete => deleted_ids.push(pid),
                    }
                }
            }

            // Add 1..=3 new leaf nodes depending on kept nodes.
            let kept_vec: Vec<ResourceAddr> = kept_addrs.iter().cloned().collect();
            let extra = ((next_u64() as usize) % 3) + 1;
            for k in 0..extra {
                let kind =
                    cluster_template_kinds[(next_u64() as usize) % cluster_template_kinds.len()];
                let addr = ResourceAddr::new(kind, format!("added-{k}"));
                let deps = if kept_vec.is_empty() {
                    Vec::new()
                } else {
                    vec![kept_vec[(next_u64() as usize) % kept_vec.len()].clone()]
                };
                next_nodes.push(
                    ResourceNode::new(
                        addr,
                        format!("p-{iter}-added-{k}"),
                        json!({"immutable": "new", "mutable": k}),
                        deps,
                        DeletionPolicy::Delete,
                        false,
                    )
                    .expect("added node"),
                );
            }

            let g2 = ResourceGraph::new(next_nodes).expect("g2");
            let r2 = apply(&tgt, &g2, &state, &drivers, &ApplyOptions::default())
                .await
                .expect("apply g2");
            assert!(
                r2.is_success(),
                "iter {iter}: g2 apply failed: {:?}",
                r2.failed
            );

            let p2 = plan(&tgt, &g2, &state, &drivers, &PlanOptions::default())
                .await
                .expect("plan g2");
            assert!(
                p2.changes.iter().all(|c| c.action == ChangeAction::NoOp),
                "iter {iter}: expected all NoOp after g2 apply"
            );

            let before_g2_second = cluster.total_mutations();
            let r2_second = apply(&tgt, &g2, &state, &drivers, &ApplyOptions::default())
                .await
                .expect("second apply g2");
            assert!(r2_second.is_success());
            assert_eq!(cluster.total_mutations(), before_g2_second);

            // Inventory equals g2 (orphans dropped from inventory, still live; deleted gone live).
            let rec2 = state.load(&tgt).await.expect("load rec2");
            assert_eq!(
                rec2.inventory.keys().collect::<BTreeSet<_>>(),
                g2.nodes().keys().collect::<BTreeSet<_>>(),
                "iter {iter}: inventory mismatch after g2"
            );
            let live = cluster.live_resources();
            for oid in &orphan_ids {
                assert!(
                    live.contains_key(oid),
                    "iter {iter}: orphan {oid} must remain live"
                );
            }
            for did in &deleted_ids {
                assert!(
                    !live.contains_key(did),
                    "iter {iter}: pruned {did} must be deleted live"
                );
            }
        }
    }
}

#[tokio::test]
async fn resume_handles_pending_create_absent_live_and_deployment_record_json_roundtrip() {
    let clock = Arc::new(ManualClock::new(1_000));
    let state = InMemoryStackState::with_clock(Arc::clone(&clock) as Arc<dyn Clock>);
    let cluster = Arc::new(FakeCluster::new());
    let drivers = cluster.registry();
    let tgt = target();

    let n1 = node(
        ResourceKind::Bucket,
        "uploads",
        json!({"versioning": true}),
        vec![],
        DeletionPolicy::Retain,
    );
    let graph = ResourceGraph::new(vec![n1.clone()]).expect("graph");

    // Simulate a crash right after journaling Pending::Create and BEFORE driver.create ran.
    let crashed_lease = state
        .acquire_lease(&tgt, "crashed-before-create", DEFAULT_LEASE_TTL)
        .await
        .expect("lease");
    state
        .journal(
            &tgt,
            &crashed_lease,
            JournalEntry::Pending(Pending {
                addr: n1.addr.clone(),
                op: PendingOp::Create,
                physical: n1.physical.clone(),
                desired_digest: n1.desired_digest.clone(),
                deletion: n1.deletion,
                deps: vec![],
            }),
        )
        .await
        .expect("journal pending");

    // Takeover after TTL expiry: resume sees Live::Absent -> clears pending -> creates once.
    clock.advance(Duration::from_secs(31));
    let report = apply(&tgt, &graph, &state, &drivers, &ApplyOptions::default())
        .await
        .expect("resume apply");
    assert!(report.is_success());
    assert_eq!(report.resumed_pending, 1);
    assert_eq!(cluster.create_count(&n1.addr), 1);

    // DeploymentRecord JSON serialization round-trip (inventory keyed by ResourceAddr).
    let rec = state.load(&tgt).await.expect("load");
    let encoded = serde_json::to_vec(&rec).expect("serialize DeploymentRecord");
    let decoded: DeploymentRecord =
        serde_json::from_slice(&encoded).expect("deserialize DeploymentRecord");
    assert_eq!(decoded, rec);
}

#[tokio::test]
async fn crash_mid_create_before_delete_replace_converges_without_duplicate_creates() {
    let fn_addr = ResourceAddr::new(ResourceKind::Function, "worker");
    let trig_addr = ResourceAddr::new(ResourceKind::Trigger, "hook");

    let g1 = ResourceGraph::new(vec![
        node(
            ResourceKind::Function,
            "worker",
            json!({"runtime": "js-1"}),
            vec![],
            DeletionPolicy::Delete,
        ),
        node(
            ResourceKind::Trigger,
            "hook",
            json!({"batch": 10}),
            vec![fn_addr.clone()],
            DeletionPolicy::Delete,
        ),
    ])
    .expect("g1");
    let g2 = Arc::new(
        ResourceGraph::new(vec![
            node(
                ResourceKind::Function,
                "worker",
                json!({"runtime": "js-2"}),
                vec![],
                DeletionPolicy::Delete,
            ),
            node(
                ResourceKind::Trigger,
                "hook",
                json!({"batch": 20}),
                vec![fn_addr.clone()],
                DeletionPolicy::Delete,
            ),
        ])
        .expect("g2"),
    );

    // Replace has 3 mutations: 1=create new fn, 2=update trigger, 3=delete old fn.
    for crash_step in 1..=3 {
        let clock = Arc::new(ManualClock::new(5_000));
        let state = Arc::new(InMemoryStackState::with_clock(
            Arc::clone(&clock) as Arc<dyn Clock>
        ));
        let cluster = Arc::new(FakeCluster::new());
        let drivers = Arc::new(cluster.registry());
        let tgt = target();

        assert!(
            apply(
                &tgt,
                &g1,
                state.as_ref(),
                &drivers,
                &ApplyOptions::default()
            )
            .await
            .expect("seed g1")
            .is_success()
        );
        let base_mutations = cluster.total_mutations();
        let initial_fn_creates = cluster.create_count(&fn_addr);

        let reached = Arc::new(Notify::new());
        cluster.set_crash_trigger(Some(CrashTrigger {
            target_seq: base_mutations + crash_step,
            reached: Arc::clone(&reached),
        }));

        let handle = {
            let tgt = tgt.clone();
            let g2 = Arc::clone(&g2);
            let state = Arc::clone(&state);
            let drivers = Arc::clone(&drivers);
            tokio::spawn(async move {
                apply(
                    &tgt,
                    &g2,
                    state.as_ref(),
                    &drivers,
                    &ApplyOptions {
                        concurrency: 1,
                        holder: "crash-replace".to_owned(),
                        ..ApplyOptions::default()
                    },
                )
                .await
            })
        };
        reached.notified().await;
        handle.abort();
        let _ = handle.await;

        clock.advance(Duration::from_secs(31));
        cluster.set_crash_trigger(None);

        let resumed = apply(
            &tgt,
            &g2,
            state.as_ref(),
            &drivers,
            &ApplyOptions::default(),
        )
        .await
        .expect("resume replace");
        assert!(resumed.is_success());

        // Exactly 1 replacement create for `worker` (no duplicate creates after crash!).
        assert_eq!(
            cluster.create_count(&fn_addr) - initial_fn_creates,
            1,
            "crash step {crash_step}: expected exactly 1 replacement create"
        );
        assert_eq!(
            cluster.create_count(&trig_addr),
            1,
            "crash step {crash_step}: trigger should only be updated, never recreated"
        );
        // Old function must be cleaned up (only 2 live resources total: new fn + trigger).
        assert_eq!(
            cluster.live_resources().len(),
            2,
            "crash step {crash_step}: old replaced resource must not leak"
        );
        assert!(
            !plan(&tgt, &g2, state.as_ref(), &drivers, &PlanOptions::default())
                .await
                .expect("plan after replace resume")
                .has_changes()
        );
    }
}

#[tokio::test]
async fn expected_plan_digest_matching_allows_apply_to_succeed() {
    let cluster = Arc::new(FakeCluster::new());
    let drivers = cluster.registry();
    let state = InMemoryStackState::new();
    let tgt = target();

    let graph = ResourceGraph::new(vec![node(
        ResourceKind::Bucket,
        "assets",
        json!({"versioning": true}),
        vec![],
        DeletionPolicy::Retain,
    )])
    .expect("graph");

    let planned = plan(&tgt, &graph, &state, &drivers, &PlanOptions::default())
        .await
        .expect("plan");
    let report = apply(
        &tgt,
        &graph,
        &state,
        &drivers,
        &ApplyOptions::with_expected_plan(&planned),
    )
    .await
    .expect("matching plan digest succeeds");
    assert!(report.is_success());
    assert_eq!(report.plan_digest, planned.plan_digest);
    assert_eq!(report.generation, 1);
}
