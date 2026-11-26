//! Real Multi-Process Table + Hybrid Vector E2E Suite (Phase 9 Slice 9D).
//!
//! Spawns real compiled sibling binaries (`gamja-controller`, 3x `gamja-agent`, `gamja-gw-table`,
//! and slim `gamja` CLI) and proves:
//! 1. DynamoDB JSON 1.0 SigV4 CRUD, Query (`PK+SK` & `LSI`), `ConditionExpression`,
//!    `TransactWriteItems` (commit + conditional abort), and background `TTL` expiration.
//! 2. Hybrid Filtered Vector Search (`PK` pruning + `Int8Scalar` & `RaBitQ4` ANN + exact SIMD
//!    rerank) achieving `Recall@10 >= 0.90` with measured p50/p99 latency.
//! 3. Online `SplitPartition` under live write/read traffic with zero lost writes and automatic
//!    gateway `PartitionMoved` rerouting.
//! 4. Tier 1 Primary `SIGKILL` failover promoting a new leader with zero data loss (`RPO=0`).

#[path = "table_vector_helpers.rs"]
mod helpers;

use super::msa_e2e::{
    id_group, id_replica, read_pki_bundle, run_bin_ok, spawn_replicated_agent, wait_readyz,
    write_replicated_agent_cluster_configs,
};
use contracts::{
    agent::{AgentAdmin, NodeState},
    controller::{JoinTokenSpec, PeerRole},
    replication::{AuthorityTerm, ReplicaRole},
};
use helpers::{
    alloc_ports, build_clustered_vectors, cosine_distance, dynamo_op, init_single_controller,
    percentile_ms, spawn_gw_table, spawn_standalone_agent, vector_rest_query,
    verify_dynamo_crud_lsi_tx_and_ttl, wait_for_agents,
};
use serde_json::{Value, json};
use std::{
    cmp::Ordering as CmpOrdering,
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{AgentClient, ClientConfig, ControllerClient};

// ---------------------------------------------------------------------------
// E2E Test 1: DynamoDB CRUD/Tx/TTL + Hybrid Vector Recall@10 + Online Split
// ---------------------------------------------------------------------------

#[test]
fn table_vector_e2e_dynamo_hybrid_vector_and_online_split() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();

        let addrs = alloc_ports(10);
        let (ctrl_addr, ctrl_metrics) = (addrs[0], addrs[1]);
        let agent_addrs = [addrs[2], addrs[4], addrs[6]];
        let agent_metrics = [addrs[3], addrs[5], addrs[7]];
        let (gw_addr, gw_metrics) = (addrs[8], addrs[9]);

        let (_ctrl_proc, ctrl_origin, admin_pki) =
            init_single_controller(dir.path(), ctrl_addr, ctrl_metrics, &logs);
        let ctrl_client =
            ControllerClient::connect_mtls_files(vec![ctrl_origin.clone()], &admin_pki).unwrap();

        let issue = |role: PeerRole, hint: &str| -> String {
            ctrl_client
                .issue_join_token(&JoinTokenSpec {
                    role,
                    node_hint: Some(hint.into()),
                    ttl_secs: 600,
                    max_uses: 1,
                })
                .unwrap()
                .token
        };
        let tok_a1 = issue(PeerRole::Agent, "agent-1");
        let tok_a2 = issue(PeerRole::Agent, "agent-2");
        let tok_a3 = issue(PeerRole::Agent, "agent-3");
        let tok_gw = issue(PeerRole::GatewayS3, "gw-table-1");

        // Start 2 standalone agents before CreateTable so initial partitions are 1-member groups,
        // then start agent-3 before SplitPartition so the split target group gets a disjoint agent.
        let _agent1 = spawn_standalone_agent(
            dir.path(),
            "agent-1",
            "rack-1",
            agent_addrs[0],
            agent_metrics[0],
            &ctrl_origin,
            &tok_a1,
            &logs,
        );
        let _agent2 = spawn_standalone_agent(
            dir.path(),
            "agent-2",
            "rack-2",
            agent_addrs[1],
            agent_metrics[1],
            &ctrl_origin,
            &tok_a2,
            &logs,
        );
        wait_for_agents(&ctrl_client, 2);

        let _gw = spawn_gw_table(
            dir.path(),
            gw_addr,
            gw_metrics,
            &ctrl_origin,
            &tok_gw,
            &logs,
        );
        let http = reqwest::Client::new();

        verify_dynamo_crud_lsi_tx_and_ttl(&http, gw_addr, &ctrl_origin, &admin_pki).await;
        verify_hybrid_vector_recall_and_latency(&http, gw_addr, &ctrl_origin, &admin_pki).await;

        let prom_bodies: Vec<String> = agent_metrics[..2]
            .iter()
            .map(|&addr| scrape_prometheus_metrics(addr))
            .collect();
        for body in &prom_bodies {
            assert!(!body.contains("GJVEC001"), "legacy GJVEC001 found in :9090 metrics");
            assert!(!body.contains("BinaryRaBitQ"), "legacy BinaryRaBitQ found in :9090 metrics");
            assert!(!body.contains("IVF"), "legacy IVF found in :9090 metrics");
        }
        let sum_metric = |name: &str| -> u64 {
            prom_bodies
                .iter()
                .filter_map(|b| parse_prom_metric_u64(b, name))
                .sum()
        };
        let total_vec_queries = sum_metric("gamja_vector_queries_total");
        let total_fastscan = sum_metric("gamja_vector_rabitq4_fastscan_queries_total");
        let total_hot_bytes = sum_metric("gamja_vector_hot_extent_bytes");
        let total_segments = sum_metric("gamja_vector_segments");
        let total_compacted = sum_metric("gamja_vector_compacted_delta_vectors_total");
        let total_splits = sum_metric("gamja_vector_spfresh_splits_total");
        let total_merges = sum_metric("gamja_vector_spfresh_merges_total");
        eprintln!(
            "E2E Prometheus :9090 Scraped [standalone cluster]: vector_queries_total={total_vec_queries}, rabitq4_fastscan_queries_total={total_fastscan}, vector_segments={total_segments}, hot_extent_bytes={total_hot_bytes}, compacted_delta_vectors_total={total_compacted}, spfresh_splits_total={total_splits}, spfresh_merges_total={total_merges}"
        );
        assert!(total_vec_queries >= 40, "expected >=40 vector queries, got {total_vec_queries}");
        assert!(total_fastscan >= 20, "expected >=20 RaBitQ4 FastScan queries, got {total_fastscan}");
        assert!(total_segments >= 2, "expected >=2 SPFresh vector segments, got {total_segments}");
        assert!(total_hot_bytes > 0, "expected hot_extent_bytes > 0");
        assert!(total_compacted >= 152, "expected >=152 compacted vectors, got {total_compacted}");

        let _agent3 = spawn_standalone_agent(
            dir.path(),
            "agent-3",
            "rack-3",
            agent_addrs[2],
            agent_metrics[2],
            &ctrl_origin,
            &tok_a3,
            &logs,
        );
        wait_for_agents(&ctrl_client, 3);

        verify_online_split_under_live_traffic(&http, gw_addr, &ctrl_origin, &admin_pki).await;
    });
}

fn scrape_prometheus_metrics(addr: SocketAddr) -> String {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2))
        .unwrap_or_else(|e| panic!("connect {addr} /metrics: {e}"));
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    write!(
        stream,
        "GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    raw.split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or(raw)
}

fn parse_prom_metric_u64(body: &str, name: &str) -> Option<u64> {
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((metric, val)) = line.rsplit_once(' ')
            && metric == name
            && let Ok(parsed) = val.parse::<u64>()
        {
            return Some(parsed);
        }
    }
    None
}

async fn verify_hybrid_vector_recall_and_latency(
    http: &reqwest::Client,
    gw_addr: SocketAddr,
    ctrl_origin: &str,
    admin_pki: &Path,
) {
    const DIM: usize = 32;
    const PER_PK: usize = 80;
    const QUERIES: usize = 20;
    let (vectors_a, queries) = build_clustered_vectors(0x5150_9D01, DIM, 4, PER_PK, QUERIES);
    let (vectors_b, _) = build_clustered_vectors(0x9999_1234, DIM, 4, PER_PK, 1);

    for (table_name, quant) in [("vec_int8_tbl", "INT8"), ("vec_rabitq_tbl", "RABITQ4")] {
        let (s, created) = dynamo_op(
            http,
            gw_addr,
            "DynamoDB_20120810.CreateTable",
            &json!({
                "TableName": table_name,
                "AttributeDefinitions": [
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "N"}
                ],
                "KeySchema": [
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"}
                ],
                "VectorIndexes": [{
                    "IndexName": "emb_idx",
                    "VectorAttribute": "emb",
                    "Dimension": DIM,
                    "DistanceMetric": "COSINE",
                    "Quantization": quant,
                    "Nlist": 4
                }]
            }),
        )
        .await;
        assert_eq!(s, 200, "CreateTable {table_name} failed: {created}");

        let mut eligible_a: Vec<(usize, Vec<f32>)> = Vec::new();
        let sealed_count = PER_PK - 4;
        for (idx, vec) in vectors_a[..sealed_count].iter().enumerate() {
            let category = if idx % 3 == 0 { "skip" } else { "keep" };
            if category == "keep" {
                eligible_a.push((idx, vec.clone()));
            }
            let (s, body) = dynamo_op(
                http,
                gw_addr,
                "DynamoDB_20120810.PutItem",
                &json!({
                    "TableName": table_name,
                    "Item": {
                        "pk": {"S": "tenant-a"},
                        "sk": {"N": idx.to_string()},
                        "category": {"S": category},
                        "emb": {"V": vec}
                    }
                }),
            )
            .await;
            assert_eq!(s, 200, "PutItem vector {idx} failed: {body}");
        }
        for (idx, vec) in vectors_b.iter().enumerate() {
            let (s, body) = dynamo_op(
                http,
                gw_addr,
                "DynamoDB_20120810.PutItem",
                &json!({
                    "TableName": table_name,
                    "Item": {
                        "pk": {"S": "tenant-b"},
                        "sk": {"N": idx.to_string()},
                        "category": {"S": "keep"},
                        "emb": {"V": vec}
                    }
                }),
            )
            .await;
            assert_eq!(s, 200, "PutItem tenant-b {idx} failed: {body}");
        }

        let compact_out = run_bin_ok(
            "gamja",
            &[
                "table",
                "compact-vectors",
                table_name,
                "emb_idx",
                "--controller",
                ctrl_origin,
                "--pki-dir",
                admin_pki.to_str().unwrap(),
            ],
            &[],
        );
        let compact_json: Value = serde_json::from_slice(&compact_out.stdout).unwrap();
        assert!(
            compact_json["compacted_vectors"].as_u64().unwrap() >= sealed_count as u64,
            "compact-vectors count mismatch: {compact_json}"
        );

        for (offset, vec) in vectors_a[sealed_count..].iter().enumerate() {
            let idx = sealed_count + offset;
            eligible_a.push((idx, vec.clone()));
            let (s, body) = dynamo_op(
                http,
                gw_addr,
                "DynamoDB_20120810.PutItem",
                &json!({
                    "TableName": table_name,
                    "Item": {
                        "pk": {"S": "tenant-a"},
                        "sk": {"N": idx.to_string()},
                        "category": {"S": "keep"},
                        "emb": {"V": vec}
                    }
                }),
            )
            .await;
            assert_eq!(s, 200, "PutItem hot delta {idx} failed: {body}");
        }

        let mut total_hits = 0usize;
        let mut latencies_us = Vec::with_capacity(QUERIES);
        for q in &queries {
            let mut scored: Vec<(usize, f32)> = eligible_a
                .iter()
                .map(|(sk, v)| (*sk, cosine_distance(q, v)))
                .collect();
            scored.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(CmpOrdering::Equal));
            let truth_top10: BTreeSet<usize> = scored.iter().take(10).map(|(sk, _)| *sk).collect();

            let started = Instant::now();
            let (s, resp) = vector_rest_query(
                http,
                gw_addr,
                table_name,
                &json!({
                    "IndexName": "emb_idx",
                    "PartitionKey": "tenant-a",
                    "Vector": q,
                    "TopK": 10,
                    "Nprobe": 4,
                    "Oversample": 32,
                    "FilterExpression": "category = :cat",
                    "ExpressionAttributeValues": {":cat": {"S": "keep"}}
                }),
            )
            .await;
            latencies_us.push(started.elapsed().as_micros());
            assert_eq!(s, 200, "Vector REST query failed on {table_name}: {resp}");

            let hits = resp["hits"].as_array().unwrap();
            assert_eq!(hits.len(), 10, "expected 10 hits on {table_name}: {resp}");
            for hit in hits {
                assert_eq!(hit["key"]["pk"]["S"], "tenant-a");
                assert_eq!(hit["item"]["category"]["S"], "keep");
                let sk: usize = hit["item"]["sk"]["N"].as_str().unwrap().parse().unwrap();
                if truth_top10.contains(&sk) {
                    total_hits += 1;
                }
            }
        }

        latencies_us.sort_unstable();
        let recall = total_hits as f64 / (QUERIES * 10) as f64;
        let p50_ms = percentile_ms(&latencies_us, 50, 100);
        let p99_ms = percentile_ms(&latencies_us, 99, 100);
        eprintln!(
            "E2E Hybrid Vector Search [{quant}]: Recall@10={recall:.3}, p50={p50_ms:.2}ms, p99={p99_ms:.2}ms"
        );
        assert!(
            recall >= 0.90,
            "Recall@10 for {quant} was {recall:.3}, expected >= 0.90"
        );
    }
}

/// Poll until `live_count` reaches `min_count` or fail after `timeout`.
async fn wait_for_live_count(live_count: &AtomicUsize, min_count: usize, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while live_count.load(Ordering::Acquire) < min_count {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for live_count >= {min_count} (got {})",
            live_count.load(Ordering::Acquire)
        );
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn verify_online_split_under_live_traffic(
    http: &reqwest::Client,
    gw_addr: SocketAddr,
    ctrl_origin: &str,
    admin_pki: &Path,
) {
    let (s, created) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.CreateTable",
        &json!({
            "TableName": "split_tbl",
            "AttributeDefinitions": [
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "N"}
            ],
            "KeySchema": [
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"}
            ]
        }),
    )
    .await;
    assert_eq!(s, 200, "CreateTable split_tbl failed: {created}");

    let mut expected_keys = Vec::new();
    for i in 0..40 {
        let pk = format!("k-{i:03}");
        let (s, body) = dynamo_op(
            http,
            gw_addr,
            "DynamoDB_20120810.PutItem",
            &json!({
                "TableName": "split_tbl",
                "Item": {"pk": {"S": pk}, "sk": {"N": "1"}, "gen": {"N": "0"}}
            }),
        )
        .await;
        assert_eq!(s, 200, "seed PutItem {pk} failed: {body}");
        expected_keys.push(pk);
    }

    let desc_before = run_bin_ok(
        "gamja",
        &[
            "table",
            "describe",
            "split_tbl",
            "--controller",
            ctrl_origin,
            "--pki-dir",
            admin_pki.to_str().unwrap(),
        ],
        &[],
    );
    let desc_json: Value = serde_json::from_slice(&desc_before.stdout).unwrap();
    let part_id = desc_json["directory"]["partitions"][0]["id"]
        .as_u64()
        .expect("initial partition id");

    let stop_traffic = Arc::new(AtomicBool::new(false));
    let stop_ref = stop_traffic.clone();
    let live_count = Arc::new(AtomicUsize::new(0));
    let live_ref = live_count.clone();
    let http_bg = http.clone();
    let traffic_task = tokio::spawn(async move {
        let mut committed = Vec::new();
        let mut seq = 0usize;
        while !stop_ref.load(Ordering::Acquire) {
            let pk = if seq.is_multiple_of(2) {
                format!("a-live-{seq:04}")
            } else {
                format!("z-live-{seq:04}")
            };
            let mut ok = false;
            let mut last_status = 0u16;
            let mut last_body = Value::Null;
            for _ in 0..60 {
                let (s, body) = dynamo_op(
                    &http_bg,
                    gw_addr,
                    "DynamoDB_20120810.PutItem",
                    &json!({
                        "TableName": "split_tbl",
                        "Item": {"pk": {"S": pk}, "sk": {"N": "1"}, "gen": {"N": seq.to_string()}}
                    }),
                )
                .await;
                last_status = s;
                last_body = body;
                if s == 200 {
                    ok = true;
                    break;
                }
                if s != 400 && s != 500 && s != 503 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                ok,
                "live PutItem {pk} dropped during online split (last_status={last_status}, body={last_body})"
            );
            committed.push(pk);
            let mut get_ok = false;
            let mut last_get_status = 0u16;
            let mut last_get_body = Value::Null;
            for _ in 0..60 {
                let (rs, rbody) = dynamo_op(
                    &http_bg,
                    gw_addr,
                    "DynamoDB_20120810.GetItem",
                    &json!({
                        "TableName": "split_tbl",
                        "Key": {"pk": {"S": "k-000"}, "sk": {"N": "1"}}
                    }),
                )
                .await;
                last_get_status = rs;
                last_get_body = rbody;
                if rs == 200 {
                    get_ok = true;
                    break;
                }
                if rs != 400 && rs != 500 && rs != 503 {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            assert!(
                get_ok,
                "live GetItem k-000 failed during online split (last_status={last_get_status}, body={last_get_body})"
            );
            seq += 1;
            live_ref.fetch_add(1, Ordering::Release);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        committed
    });

    wait_for_live_count(&live_count, 3, Duration::from_secs(5)).await;
    let ctrl_owned = ctrl_origin.to_owned();
    let pki_owned = admin_pki.to_path_buf();
    let split_out = tokio::task::spawn_blocking(move || {
        run_bin_ok(
            "gamja",
            &[
                "table",
                "split-partition",
                "split_tbl",
                &part_id.to_string(),
                "--controller",
                &ctrl_owned,
                "--pki-dir",
                pki_owned.to_str().unwrap(),
            ],
            &[],
        )
    })
    .await
    .unwrap();
    let split_json: Value = serde_json::from_slice(&split_out.stdout).unwrap();
    assert_eq!(
        split_json["epoch"], 2,
        "unexpected split reply: {split_json}"
    );
    assert_eq!(
        split_json["directory"]["partitions"]
            .as_array()
            .unwrap()
            .len(),
        2
    );

    wait_for_live_count(&live_count, 12, Duration::from_secs(5)).await;
    stop_traffic.store(true, Ordering::Release);
    let live_keys = traffic_task.await.unwrap();
    assert!(
        live_keys.len() >= 10,
        "expected >=10 live writes across split, got {}",
        live_keys.len()
    );

    for pk in ["a-post-split", "z-post-split"] {
        let (s, body) = dynamo_op(
            http,
            gw_addr,
            "DynamoDB_20120810.PutItem",
            &json!({
                "TableName": "split_tbl",
                "Item": {"pk": {"S": pk}, "sk": {"N": "1"}, "gen": {"N": "999"}}
            }),
        )
        .await;
        assert_eq!(s, 200, "post-split PutItem {pk} failed: {body}");
        expected_keys.push(pk.to_owned());
    }
    expected_keys.extend(live_keys);

    for pk in &expected_keys {
        let (s, got) = dynamo_op(
            http,
            gw_addr,
            "DynamoDB_20120810.GetItem",
            &json!({
                "TableName": "split_tbl",
                "Key": {"pk": {"S": pk}, "sk": {"N": "1"}},
                "ConsistentRead": true
            }),
        )
        .await;
        assert_eq!(s, 200, "post-split GetItem {pk} failed: {got}");
        assert_eq!(
            got["Item"]["pk"]["S"],
            pk.as_str(),
            "lost key {pk} after online split: {got}"
        );
    }
}

// ---------------------------------------------------------------------------
// E2E Test 2: Tier 1 Primary Failover (SIGKILL -> RPO=0 Tables & Vectors)
// ---------------------------------------------------------------------------

#[test]
fn table_vector_e2e_tier1_primary_failover_rpo0() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();

        let addrs = alloc_ports(10);
        let (ctrl_addr, ctrl_metrics) = (addrs[0], addrs[1]);
        let agent_addrs = [addrs[2], addrs[3], addrs[4]];
        let agent_metrics = [addrs[5], addrs[6], addrs[7]];
        let (gw_addr, gw_metrics) = (addrs[8], addrs[9]);

        let (_ctrl_proc, ctrl_origin, admin_pki) =
            init_single_controller(dir.path(), ctrl_addr, ctrl_metrics, &logs);
        let ctrl_client =
            ControllerClient::connect_mtls_files(vec![ctrl_origin.clone()], &admin_pki).unwrap();

        let issue = |role: PeerRole, hint: &str| -> String {
            ctrl_client
                .issue_join_token(&JoinTokenSpec {
                    role,
                    node_hint: Some(hint.into()),
                    ttl_secs: 600,
                    max_uses: 1,
                })
                .unwrap()
                .token
        };
        let agent_tokens = [
            issue(PeerRole::Agent, "agent-1"),
            issue(PeerRole::Agent, "agent-2"),
            issue(PeerRole::Agent, "agent-3"),
        ];
        let tok_gw = issue(PeerRole::GatewayS3, "gw-table-1");

        let grp = id_group(91);
        let rep_ids = [id_replica(21), id_replica(22), id_replica(23)];
        let repl_cfg = write_replicated_agent_cluster_configs(
            dir.path(),
            grp,
            rep_ids,
            agent_addrs,
            agent_metrics,
        );

        let mut agent2 =
            spawn_replicated_agent(1, &repl_cfg, &ctrl_origin, Some(&agent_tokens[1]), &logs);
        let mut agent3 =
            spawn_replicated_agent(2, &repl_cfg, &ctrl_origin, Some(&agent_tokens[2]), &logs);
        wait_readyz(&mut agent2, agent_metrics[1], Duration::from_secs(20));
        wait_readyz(&mut agent3, agent_metrics[2], Duration::from_secs(20));

        let mut agent1 =
            spawn_replicated_agent(0, &repl_cfg, &ctrl_origin, Some(&agent_tokens[0]), &logs);
        wait_readyz(&mut agent1, agent_metrics[0], Duration::from_secs(20));

        let reg_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let snap = ctrl_client.cluster_snapshot().unwrap();
            if snap.agents.len() == 3
                && snap.replica_groups.len() == 1
                && snap.replica_groups[0].members.len() == 3
                && snap.replica_groups[0].leader_replica == rep_ids[0]
            {
                break;
            }
            assert!(
                Instant::now() < reg_deadline,
                "3 replicated agents did not converge: {snap:?}"
            );
            thread::sleep(Duration::from_millis(80));
        }

        let _gw = spawn_gw_table(
            dir.path(),
            gw_addr,
            gw_metrics,
            &ctrl_origin,
            &tok_gw,
            &logs,
        );
        let http = reqwest::Client::new();

        let (s, created) = dynamo_op(
            &http,
            gw_addr,
            "DynamoDB_20120810.CreateTable",
            &json!({
                "TableName": "failover_tbl",
                "AttributeDefinitions": [
                    {"AttributeName": "pk", "AttributeType": "S"},
                    {"AttributeName": "sk", "AttributeType": "N"}
                ],
                "KeySchema": [
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "sk", "KeyType": "RANGE"}
                ],
                "VectorIndexes": [{
                    "IndexName": "emb_idx",
                    "VectorAttribute": "emb",
                    "Dimension": 16,
                    "DistanceMetric": "COSINE",
                    "Quantization": "RABITQ4",
                    "Nlist": 2
                }]
            }),
        )
        .await;
        assert_eq!(s, 200, "CreateTable failover_tbl failed: {created}");

        let (vecs, _) = build_clustered_vectors(0xFA11_0001, 16, 2, 20, 1);
        for (i, vec) in vecs.iter().enumerate() {
            let (s, body) = dynamo_op(
                &http,
                gw_addr,
                "DynamoDB_20120810.PutItem",
                &json!({
                    "TableName": "failover_tbl",
                    "Item": {
                        "pk": {"S": format!("row-{i:02}")},
                        "sk": {"N": i.to_string()},
                        "payload": {"S": format!("rpo0-value-{i}")},
                        "emb": {"V": vec}
                    }
                }),
            )
            .await;
            assert_eq!(s, 200, "pre-failover PutItem row-{i:02} failed: {body}");
        }

        // Compact vectors on Primary via SPFresh maintainer so TKV1 OP_EXTENT_PUT replicates
        // 1-hop `b"\x82ext/vec/"` extents onto followers before Primary SIGKILL!
        let compact_out = run_bin_ok(
            "gamja",
            &[
                "table",
                "compact-vectors",
                "failover_tbl",
                "emb_idx",
                "--controller",
                &ctrl_origin,
                "--pki-dir",
                admin_pki.to_str().unwrap(),
            ],
            &[],
        );
        let compact_json: Value = serde_json::from_slice(&compact_out.stdout).unwrap();
        assert_eq!(compact_json["compacted_vectors"].as_u64(), Some(20));

        let (ctrl_ca, ctrl_cert, ctrl_key) = read_pki_bundle(&admin_pki);
        let agent_cli = |addr: SocketAddr| {
            AgentClient::with_tls(ClientConfig::mtls(addr), &ctrl_ca, &ctrl_cert, &ctrl_key)
                .unwrap()
        };
        let target_order = agent_cli(agent_addrs[0]).status().unwrap().committed_order;
        assert!(target_order >= 22);
        let repl_deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let f2 = agent_cli(agent_addrs[1]).status().unwrap();
            let f3 = agent_cli(agent_addrs[2]).status().unwrap();
            if f2.applied_order >= target_order && f3.applied_order >= target_order {
                break;
            }
            assert!(
                Instant::now() < repl_deadline,
                "followers did not apply table+vector quorum commits ({target_order}): f2={f2:?} f3={f3:?}"
            );
            thread::sleep(Duration::from_millis(50));
        }

        agent1.kill_and_wait();

        let failover_deadline = Instant::now() + Duration::from_secs(15);
        let promoted_idx = loop {
            let snap = ctrl_client.cluster_snapshot().unwrap();
            let g = &snap.replica_groups[0];
            if g.term >= AuthorityTerm(2)
                && g.leader_replica != rep_ids[0]
                && !g.sub_quorum_fail_closed
                && snap.agents.iter().any(|a| {
                    a.replica_id == g.leader_replica
                        && a.role == ReplicaRole::Primary
                        && a.node_state == NodeState::Active
                })
            {
                break rep_ids
                    .iter()
                    .position(|id| *id == g.leader_replica)
                    .expect("promoted leader idx");
            }
            assert!(
                Instant::now() < failover_deadline,
                "controller did not promote new Tier 1 leader: {snap:?}"
            );
            thread::sleep(Duration::from_millis(100));
        };
        assert!(promoted_idx == 1 || promoted_idx == 2);

        let reroute_deadline = Instant::now() + Duration::from_secs(12);
        loop {
            let (s, got) = dynamo_op(
                &http,
                gw_addr,
                "DynamoDB_20120810.GetItem",
                &json!({
                    "TableName": "failover_tbl",
                    "Key": {"pk": {"S": "row-00"}, "sk": {"N": "0"}},
                    "ConsistentRead": true
                }),
            )
            .await;
            if s == 200 && got["Item"]["payload"]["S"] == "rpo0-value-0" {
                break;
            }
            assert!(
                Instant::now() < reroute_deadline,
                "gamja-gw-table did not reroute after Primary SIGKILL (last={s} {got})"
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
        }

        for i in 0..20 {
            let (s, got) = dynamo_op(
                &http,
                gw_addr,
                "DynamoDB_20120810.GetItem",
                &json!({
                    "TableName": "failover_tbl",
                    "Key": {"pk": {"S": format!("row-{i:02}")}, "sk": {"N": i.to_string()}},
                    "ConsistentRead": true
                }),
            )
            .await;
            assert_eq!(s, 200, "RPO=0 GetItem row-{i:02} failed: {got}");
            assert_eq!(got["Item"]["payload"]["S"], format!("rpo0-value-{i}"));
        }

        let (s, vresp) = dynamo_op(
            &http,
            gw_addr,
            "GamjaVector_20260101.QueryVectors",
            &json!({
                "TableName": "failover_tbl",
                "IndexName": "emb_idx",
                "Vector": vecs[0],
                "TopK": 3,
                "Nprobe": 2,
                "Oversample": 4,
                "ConsistentRead": true
            }),
        )
        .await;
        assert_eq!(s, 200, "post-failover QueryVectors failed: {vresp}");
        assert_eq!(vresp["Hits"][0]["Key"]["pk"]["S"], "row-00");

        let prom = scrape_prometheus_metrics(agent_metrics[promoted_idx]);
        assert!(!prom.contains("GJVEC001"), "legacy GJVEC001 found after failover");
        assert!(!prom.contains("BinaryRaBitQ"), "legacy BinaryRaBitQ found after failover");
        assert!(!prom.contains("IVF"), "legacy IVF found after failover");
        let q_cnt = parse_prom_metric_u64(&prom, "gamja_vector_queries_total").unwrap_or(0);
        let fastscan_cnt =
            parse_prom_metric_u64(&prom, "gamja_vector_rabitq4_fastscan_queries_total").unwrap_or(0);
        let seg_cnt = parse_prom_metric_u64(&prom, "gamja_vector_segments").unwrap_or(0);
        let seg_bytes = parse_prom_metric_u64(&prom, "gamja_vector_segment_bytes").unwrap_or(0);
        eprintln!(
            "E2E Prometheus :9090 Scraped [post-failover promoted node]: vector_queries_total={q_cnt}, rabitq4_fastscan_queries_total={fastscan_cnt}, vector_segments={seg_cnt}, vector_segment_bytes={seg_bytes}"
        );
        assert!(q_cnt >= 1, "expected >=1 vector query on promoted primary, got {q_cnt}");
        assert!(fastscan_cnt >= 1, "expected >=1 RaBitQ4 FastScan query on promoted primary, got {fastscan_cnt}");
        assert!(seg_cnt >= 1, "expected >=1 SPFresh vector segment on promoted primary, got {seg_cnt}");

        let (s, post_put) = dynamo_op(
            &http,
            gw_addr,
            "DynamoDB_20120810.PutItem",
            &json!({
                "TableName": "failover_tbl",
                "Item": {
                    "pk": {"S": "row-post"},
                    "sk": {"N": "100"},
                    "payload": {"S": "post-failover-committed"},
                    "emb": {"V": vecs[1]}
                }
            }),
        )
        .await;
        assert_eq!(s, 200, "post-failover PutItem failed: {post_put}");
    });
}
