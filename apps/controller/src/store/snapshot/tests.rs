use super::{
    AgentsSnapshot, CatalogSnapshot, CatalogSnapshotDelta, PersistentMap, TopologySnapshot,
    TopologySnapshotDelta,
};
use crate::{liveness::LivenessLeaseTable, store::commands::RaftMeta};
use contracts::{
    agent::NodeState,
    controller::{AgentRecord, ReplicaGroupRecord},
    replication::{AuthorityTerm, ReplicaGroupId, ReplicaId, ReplicaRole},
    table::{
        AttributeType, KeyAttribute, KeySchema, PartitionDirectorySnapshot, PartitionId,
        PartitionRange, ProvisionedThroughput, TableId, TableOwnership, TableSchema,
    },
};
use std::{collections::BTreeMap, sync::Arc};

fn sample_schema(id: u64, name: &str, created_at_ms: u64) -> TableSchema {
    TableSchema {
        id: TableId(id),
        name: name.to_owned(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: Vec::new(),
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms,
        incarnation: 0,
        stream_specification: None,
        schema_version: 0,
        ownership: TableOwnership::User,
    }
}

fn sample_directory(id: u64, epoch: u64) -> PartitionDirectorySnapshot {
    let mut gbytes = [0u8; 16];
    gbytes[..8].copy_from_slice(&id.to_be_bytes());
    PartitionDirectorySnapshot {
        table_id: TableId(id),
        epoch,
        partitions: vec![PartitionRange {
            id: PartitionId(id),
            table_id: TableId(id),
            start_key: Vec::new(),
            end_key: None,
            group_id: ReplicaGroupId(gbytes),
            epoch,
        }],
    }
}

fn sample_agent(idx: u64, node_id: &str, heartbeat_ms: u64) -> AgentRecord {
    let mut rbytes = [0u8; 16];
    rbytes[..8].copy_from_slice(&idx.to_be_bytes());
    let rid = ReplicaId(rbytes);
    let addr = format!("127.0.0.1:{}", 10_000 + (idx % 50_000));
    AgentRecord {
        replica_id: rid,
        pool_id: "pool-a".into(),
        node_id: node_id.to_owned(),
        rack: "rack-1".into(),
        rpc_addr: addr,
        metrics_addr: None,
        role: ReplicaRole::Primary,
        node_state: NodeState::Active,
        last_heartbeat_ms: heartbeat_ms,
        last_status: None,
        zone: None,
        media_class: None,
        tier_role: None,
        labels: BTreeMap::new(),
        primary_affinity: None,
    }
}

fn sample_group(idx: u64, term: u64) -> ReplicaGroupRecord {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&idx.to_be_bytes());
    ReplicaGroupRecord {
        group_id: ReplicaGroupId(bytes),
        leader_replica: ReplicaId(bytes),
        term: AuthorityTerm(term),
        members: vec![ReplicaId(bytes)],
        erasure: None,
        last_promotion_ms: 0,
        sub_quorum_fail_closed: false,
    }
}

#[test]
fn persistent_map_model_parity_and_invariants() {
    let mut map = PersistentMap::<u64, u64>::new();
    let mut oracle = BTreeMap::<u64, u64>::new();

    // Deterministic LCG covering inserts, overwrites, deletes, and misses across multiple splits/merges.
    let mut state = 0x5eed_cafe_1234_5678u64;
    for step in 0..2_500u64 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let key = (state >> 32) % 400;
        let op = (state >> 16) % 5;
        let snap_before = map.clone();
        let oracle_before = oracle.clone();

        if op < 3 {
            let val = step;
            assert_eq!(map.insert(key, val), oracle.insert(key, val));
        } else {
            assert_eq!(map.remove(&key), oracle.remove(&key));
        }

        if step % 25 == 0 {
            map.validate_invariants();
            // Old snapshot handle must remain bit-for-bit identical to its pre-mutation oracle.
            assert_eq!(snap_before.len(), oracle_before.len());
            assert!(snap_before.iter().eq(oracle_before.iter()));
            assert!(map.iter().eq(oracle.iter()));
            assert!(map.rev_iter().eq(oracle.iter().rev()));
            assert_eq!(map.first_key_value(), oracle.first_key_value());
            assert_eq!(map.last_key_value(), oracle.last_key_value());
        }
    }

    // Logical equality must hold regardless of insertion order (ascending vs descending).
    let asc: PersistentMap<u64, u64> = (0..512u64).map(|k| (k, k * 3)).collect();
    let desc: PersistentMap<u64, u64> = (0..512u64).rev().map(|k| (k, k * 3)).collect();
    asc.validate_invariants();
    desc.validate_invariants();
    assert_eq!(asc, desc);

    // Range seek must match BTreeMap::range exactly.
    for start in [0u64, 1, 15, 16, 17, 255, 511, 512, 999] {
        let got: Vec<_> = asc.range_from(&start).collect();
        let expected: Vec<_> = oracle_from_range(512, start);
        let got_owned: Vec<(u64, u64)> = got.into_iter().map(|(&k, &v)| (k, v)).collect();
        assert_eq!(got_owned, expected);
    }

    // Drain completely to empty via pop_first and verify empty invariants.
    let mut drain = asc.clone();
    let mut popped = Vec::new();
    while let Some(pair) = drain.pop_first() {
        popped.push(pair);
    }
    drain.validate_invariants();
    assert!(drain.is_empty());
    assert_eq!(popped.len(), 512);
    // Original `asc` remains intact.
    assert_eq!(asc.len(), 512);
}

fn oracle_from_range(n: u64, start: u64) -> Vec<(u64, u64)> {
    (start..n).map(|k| (k, k * 3)).collect()
}

#[test]
fn persistent_map_missing_remove_allocates_zero_nodes() {
    let base: PersistentMap<u64, u64> = (0..1024u64).map(|k| (k * 2, k)).collect();
    let mut next = base.clone();
    assert_eq!(next.remove(&3), None);
    let (shared, total) = base.shared_node_count(&next);
    assert_eq!(shared, total);
    assert!(total > 1);
}

#[test]
fn catalog_snapshot_immutability_and_sublinear_node_sharing() {
    fn measure_single_table_delta(n: usize) -> (usize, usize, usize, usize) {
        let mut snap = CatalogSnapshot::default();
        let mut init = CatalogSnapshotDelta::default();
        for i in 1..=(n as u64) {
            init.upsert_tables
                .push(sample_schema(i, &format!("table-{i:05}"), 1000));
            init.upsert_directories.push(sample_directory(i, 1));
        }
        snap.apply_delta(init);

        let before = snap.clone();
        let untouched_schema = Arc::clone(before.table_catalog.tables.get("table-00001").unwrap());
        let untouched_dir = Arc::clone(
            before
                .partition_directory
                .partitions
                .get(&TableId(1))
                .unwrap(),
        );

        let mut delta = CatalogSnapshotDelta::default();
        let target_id = (n as u64) + 1;
        delta
            .upsert_tables
            .push(sample_schema(target_id, "table-99999", 2000));
        delta
            .upsert_directories
            .push(sample_directory(target_id, 2));
        snap.apply_delta(delta);

        // Existing snapshot handle is completely unchanged.
        assert_eq!(before.table_catalog.tables.len(), n);
        assert!(before.table_catalog.tables.get("table-99999").is_none());
        assert!(
            before
                .partition_directory
                .partitions
                .get(&TableId(target_id))
                .is_none()
        );

        // New snapshot reflects the delta and pointer-shares untouched records.
        assert_eq!(snap.table_catalog.tables.len(), n + 1);
        assert!(snap.table_catalog.tables.get("table-99999").is_some());
        assert!(Arc::ptr_eq(
            &untouched_schema,
            snap.table_catalog.tables.get("table-00001").unwrap()
        ));
        assert!(Arc::ptr_eq(
            &untouched_dir,
            snap.partition_directory
                .partitions
                .get(&TableId(1))
                .unwrap()
        ));

        let (shared_tables, total_tables) = before
            .table_catalog
            .tables
            .shared_node_count(&snap.table_catalog.tables);
        let (shared_dirs, total_dirs) = before
            .partition_directory
            .partitions
            .shared_node_count(&snap.partition_directory.partitions);
        (
            total_tables - shared_tables,
            total_tables,
            total_dirs - shared_dirs,
            total_dirs,
        )
    }

    let (copied_small_t, total_small_t, copied_small_d, total_small_d) =
        measure_single_table_delta(256);
    let (copied_large_t, total_large_t, copied_large_d, total_large_d) =
        measure_single_table_delta(4096);

    // 4096 is 16x larger than 256, yet newly allocated nodes stay O(log N) (<= 6 nodes)
    // and unaffected nodes are overwhelmingly shared (>95% for 4096 entries).
    assert!(total_large_t >= total_small_t * 10);
    assert!(total_large_d >= total_small_d * 10);
    assert!(
        copied_small_t <= 6 && copied_large_t <= 6,
        "expected O(log N) table node copies, got small={copied_small_t}/{total_small_t} large={copied_large_t}/{total_large_t}"
    );
    assert!(
        copied_small_d <= 6 && copied_large_d <= 6,
        "expected O(log N) dir node copies, got small={copied_small_d}/{total_small_d} large={copied_large_d}/{total_large_d}"
    );

    // Verify update, delete, overwrite, and empty isolation on CatalogSnapshot.
    let mut s = CatalogSnapshot::default();
    let empty_handle = s.clone();
    s.apply_delta(CatalogSnapshotDelta {
        upsert_tables: vec![sample_schema(1, "alpha", 10), sample_schema(2, "beta", 20)],
        upsert_directories: vec![sample_directory(1, 1), sample_directory(2, 1)],
        ..Default::default()
    });
    let after_insert = s.clone();
    s.apply_delta(CatalogSnapshotDelta {
        upsert_tables: vec![sample_schema(1, "alpha", 99)],
        delete_tables: vec![(TableId(2), "beta".into())],
        upsert_directories: vec![sample_directory(1, 2)],
        delete_directories: vec![TableId(2)],
        ..Default::default()
    });
    let after_update = s.clone();
    s.apply_delta(CatalogSnapshotDelta {
        delete_tables: vec![(TableId(1), "alpha".into())],
        delete_directories: vec![TableId(1)],
        ..Default::default()
    });

    assert!(empty_handle.table_catalog.tables.is_empty());
    assert_eq!(after_insert.table_catalog.tables.len(), 2);
    assert_eq!(
        after_insert
            .table_catalog
            .tables
            .get("alpha")
            .unwrap()
            .created_at_ms,
        10
    );
    assert_eq!(after_update.table_catalog.tables.len(), 1);
    assert_eq!(
        after_update
            .table_catalog
            .tables
            .get("alpha")
            .unwrap()
            .created_at_ms,
        99
    );
    assert!(after_update.table_catalog.tables.get("beta").is_none());
    assert!(s.table_catalog.tables.is_empty());
    assert!(s.partition_directory.partitions.is_empty());
}

#[test]
fn topology_snapshot_immutability_ordering_and_sublinear_node_sharing() {
    fn measure_single_topology_delta(n: usize) -> (usize, usize, usize, usize, usize, usize) {
        let mut snap = TopologySnapshot::default();
        let mut init = TopologySnapshotDelta::default();
        for i in 1..=(n as u64) {
            init.agents
                .push(sample_agent(i, &format!("node-{i:05}"), 100));
            init.replica_groups.push(sample_group(i, 1));
        }
        let meta1 = RaftMeta {
            revision: 1,
            cluster_epoch: 1,
            ..Default::default()
        };
        snap.apply_delta(0, &meta1, init, true);

        let before = snap.clone();
        let untouched_agent = Arc::clone(
            before
                .agents_by_replica
                .get(&sample_agent(1, "node-00001", 100).replica_id)
                .unwrap(),
        );

        let mut delta = TopologySnapshotDelta::default();
        let target_idx = (n as u64) + 1;
        delta
            .agents
            .push(sample_agent(target_idx, "node-99999", 200));
        delta.replica_groups.push(sample_group(target_idx, 2));
        let meta2 = RaftMeta {
            revision: 2,
            cluster_epoch: 1,
            ..Default::default()
        };
        snap.apply_delta(1, &meta2, delta, true);

        // Old snapshot handle is completely immutable.
        assert_eq!(before.agents_by_replica.len(), n);
        assert_eq!(before.agents_sorted.len(), n);
        assert_eq!(before.replica_groups.len(), n);
        assert!(before.agents_by_node.get("node-99999").is_none());

        // New snapshot reflects delta, preserves deterministic sorted order, and shares untouched records.
        assert_eq!(snap.agents_by_replica.len(), n + 1);
        assert_eq!(snap.agents_sorted.len(), n + 1);
        assert_eq!(snap.replica_groups.len(), n + 1);
        assert!(snap.agents_by_node.get("node-99999").is_some());
        assert!(Arc::ptr_eq(
            &untouched_agent,
            snap.agents_by_replica
                .get(&untouched_agent.replica_id)
                .unwrap()
        ));

        let sorted_nodes: Vec<&str> = snap
            .agents_sorted
            .values()
            .map(|a| a.node_id.as_str())
            .collect();
        assert!(sorted_nodes.windows(2).all(|w| w[0] <= w[1]));

        let (shared_rep, total_rep) = before
            .agents_by_replica
            .shared_node_count(&snap.agents_by_replica);
        let (shared_sorted, total_sorted) =
            before.agents_sorted.shared_node_count(&snap.agents_sorted);
        let (shared_grp, total_grp) = before
            .replica_groups
            .shared_node_count(&snap.replica_groups);
        (
            total_rep - shared_rep,
            total_rep,
            total_sorted - shared_sorted,
            total_sorted,
            total_grp - shared_grp,
            total_grp,
        )
    }

    let (cr_s, tr_s, cs_s, ts_s, cg_s, tg_s) = measure_single_topology_delta(256);
    let (cr_l, tr_l, cs_l, ts_l, cg_l, tg_l) = measure_single_topology_delta(4096);

    assert!(tr_l >= tr_s * 10);
    assert!(ts_l >= ts_s * 10);
    assert!(tg_l >= tg_s * 10);
    assert!(
        cr_s <= 6 && cr_l <= 6,
        "expected O(log N) agents_by_replica node copies, got small={cr_s}/{tr_s} large={cr_l}/{tr_l}"
    );
    assert!(
        cs_s <= 6 && cs_l <= 6,
        "expected O(log N) agents_sorted node copies, got small={cs_s}/{ts_s} large={cs_l}/{ts_l}"
    );
    assert!(
        cg_s <= 6 && cg_l <= 6,
        "expected O(log N) replica_groups node copies, got small={cg_s}/{tg_s} large={cg_l}/{tg_l}"
    );
}

#[test]
fn topology_agent_node_index_tracks_smallest_replica_across_removals() {
    let mut snap = TopologySnapshot::default();
    let a1 = sample_agent(10, "shared-node", 100);
    let a2 = sample_agent(20, "shared-node", 100);
    let r1 = a1.replica_id;
    let r2 = a2.replica_id;
    let meta = RaftMeta {
        revision: 1,
        cluster_epoch: 1,
        ..Default::default()
    };
    snap.apply_delta(
        0,
        &meta,
        TopologySnapshotDelta {
            agents: vec![a2, a1],
            ..Default::default()
        },
        false,
    );
    assert_eq!(snap.agents_by_node.get("shared-node"), Some(&r1));

    let before_remove = snap.clone();
    snap.apply_delta(
        1,
        &meta,
        TopologySnapshotDelta {
            removed_agents: vec![r1],
            ..Default::default()
        },
        false,
    );
    assert_eq!(before_remove.agents_by_node.get("shared-node"), Some(&r1));
    assert_eq!(snap.agents_by_node.get("shared-node"), Some(&r2));

    snap.apply_delta(
        1,
        &meta,
        TopologySnapshotDelta {
            removed_agents: vec![r2],
            ..Default::default()
        },
        false,
    );
    assert_eq!(snap.agents_by_node.get("shared-node"), None);
    assert!(snap.agents_sorted.is_empty());
}

#[test]
fn agents_snapshot_zero_copy_read_and_heartbeat_merge_sharing() {
    for n in [256usize, 4096usize] {
        let mut topo = TopologySnapshot::default();
        let mut init = TopologySnapshotDelta::default();
        for i in 1..=(n as u64) {
            init.agents
                .push(sample_agent(i, &format!("node-{i:05}"), 100));
        }
        let meta = RaftMeta {
            revision: 1,
            cluster_epoch: 1,
            ..Default::default()
        };
        topo.apply_delta(0, &meta, init, false);

        // Two snapshot handles taken from the same state share 100% of B+tree nodes (O(1) clone).
        let view1 = AgentsSnapshot::new(topo.agents_sorted.clone());
        let view2 = AgentsSnapshot::new(topo.agents_sorted.clone());
        let (shared, total) = view1.shared_node_count(&view2);
        assert_eq!(shared, total);
        assert_eq!(view1.len(), n);

        // Heartbeat merge path: 1 agent receives a newer ephemeral heartbeat in LivenessLeaseTable.
        let liveness = LivenessLeaseTable::new(5_000);
        let updated_agent = sample_agent(42, "node-00042", 100);
        liveness.record_alive(updated_agent.replica_id, "node-00042", 9_999);

        let merged = liveness.merge_agents(&view1);
        assert_eq!(merged.len(), n);

        let mut shared_records = 0usize;
        let mut overlaid_records = 0usize;
        for (orig, out) in view1.iter().zip(&merged) {
            if orig.replica_id == updated_agent.replica_id {
                assert!(!Arc::ptr_eq(orig, out));
                assert_eq!(out.last_heartbeat_ms, 9_999);
                assert_eq!(orig.last_heartbeat_ms, 100);
                overlaid_records += 1;
            } else {
                assert!(
                    Arc::ptr_eq(orig, out),
                    "untouched agent must share Arc across heartbeat merge"
                );
                shared_records += 1;
            }
        }
        assert_eq!(overlaid_records, 1);
        assert_eq!(shared_records, n - 1);
    }
}
