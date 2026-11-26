//! Helpers and DynamoDB JSON 1.0 CRUD/LSI/Tx/TTL verification for `table_vector_e2e`.

use super::super::msa_e2e::{
    ProcessGuard, hex_lower, hmac_sha256, id_group, id_replica, reserve_loopback_addrs, run_bin_ok,
    sibling_bin, unix_to_utc, wait_readyz,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Command,
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use transport::ControllerClient;

pub(super) const TABLE_ACCESS_KEY: &str = "AKIA_GAMJA_TBL_E2E";
pub(super) const TABLE_SECRET_KEY: &str = "secret-gamja-table-vector-e2e-32b";
pub(super) const AWS_REGION: &str = "us-east-1";

pub(super) async fn signed_table_post(
    client: &reqwest::Client,
    addr: SocketAddr,
    service: &str,
    path: &str,
    target: Option<&str>,
    body: &Value,
) -> (u16, Value) {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let (year, month, day, hour, min, sec) = unix_to_utc(now_secs);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    let host = addr.to_string();
    let payload = serde_json::to_vec(body).unwrap();
    let payload_hash = hex_lower(&Sha256::digest(&payload));

    let mut headers = vec![
        ("host", host.as_str()),
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date.as_str()),
    ];
    if let Some(t) = target {
        headers.push(("x-amz-target", t));
    }
    headers.sort_by(|a, b| a.0.cmp(b.0));

    let mut canonical_headers = String::new();
    let mut signed_names = Vec::with_capacity(headers.len());
    for (k, v) in &headers {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v.trim());
        canonical_headers.push('\n');
        signed_names.push(*k);
    }
    let signed_headers = signed_names.join(";");
    let canonical_request =
        format!("POST\n{path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date_stamp}/{AWS_REGION}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex_lower(&Sha256::digest(canonical_request.as_bytes()))
    );
    let k_date = hmac_sha256(
        format!("AWS4{TABLE_SECRET_KEY}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, AWS_REGION.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={TABLE_ACCESS_KEY}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let url = format!("http://{host}{path}");
    let mut req = client
        .post(&url)
        .header("host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header(
            "content-type",
            if target.is_some() {
                "application/x-amz-json-1.0"
            } else {
                "application/json"
            },
        )
        .header("authorization", auth);
    if let Some(t) = target {
        req = req.header("x-amz-target", t);
    }
    let resp = req
        .body(payload)
        .send()
        .await
        .expect("table gateway HTTP POST");
    let status = resp.status().as_u16();
    let raw = resp.bytes().await.expect("table gateway response bytes");
    let json_val = serde_json::from_slice(&raw)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&raw).to_string() }));
    (status, json_val)
}

pub(super) async fn dynamo_op(
    client: &reqwest::Client,
    addr: SocketAddr,
    target: &str,
    body: &Value,
) -> (u16, Value) {
    signed_table_post(client, addr, "dynamodb", "/", Some(target), body).await
}

pub(super) async fn vector_rest_query(
    client: &reqwest::Client,
    addr: SocketAddr,
    table: &str,
    body: &Value,
) -> (u16, Value) {
    let path = format!("/v1/tables/{table}/vectors/query");
    signed_table_post(client, addr, "gamjavector", &path, None, body).await
}

pub(super) fn alloc_ports(count: usize) -> Vec<SocketAddr> {
    reserve_loopback_addrs(count)
}

pub(super) fn init_single_controller(
    dir: &Path,
    ctrl_addr: SocketAddr,
    metrics_addr: SocketAddr,
    logs: &Path,
) -> (ProcessGuard, String, PathBuf) {
    let ctrl_origin = format!("https://{ctrl_addr}");
    let ctrl_state = dir.join("ctrl-state");
    let ctrl_cfg_path = dir.join("ctrl.json");
    fs::write(
        &ctrl_cfg_path,
        serde_json::to_vec_pretty(&json!({
            "cluster_id": "table-vector-e2e",
            "group_id": id_group(81),
            "replica_id": id_replica(1),
            "node_id": "ctrl-1",
            "bind": ctrl_addr,
            "advertise_addr": ctrl_origin,
            "metrics_bind": metrics_addr,
            "state_dir": ctrl_state,
            "peers": [],
            "cert_dns_names": ["localhost"],
            "cert_ip_addrs": ["127.0.0.1"],
            "heartbeat_interval_ms": 150,
            "election_timeout_min_ms": 400,
            "election_timeout_max_ms": 800
        }))
        .unwrap(),
    )
    .unwrap();
    run_bin_ok(
        "gamja-controller",
        &["init", ctrl_cfg_path.to_str().unwrap()],
        &[],
    );
    let mut cmd = Command::new(sibling_bin("gamja-controller"));
    cmd.args(["serve", ctrl_cfg_path.to_str().unwrap()])
        .env("GAMJA_CTRL_FAILOVER_GRACE_MS", "1000")
        .env("GAMJA_CTRL_FAILOVER_CHECK_MS", "250");
    let mut guard = ProcessGuard::spawn("gamja-controller", cmd, logs);
    wait_readyz(&mut guard, metrics_addr, Duration::from_secs(15));
    let pki = ctrl_state.join("pki");
    (guard, ctrl_origin, pki)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_standalone_agent(
    dir: &Path,
    node_id: &str,
    rack: &str,
    rpc_addr: SocketAddr,
    metrics_addr: SocketAddr,
    ctrl_origin: &str,
    join_token: &str,
    logs: &Path,
) -> ProcessGuard {
    let img = dir.join(format!("{node_id}.img"));
    run_bin_ok(
        "gamja",
        &["storage", "create-image", img.to_str().unwrap(), "67108864"],
        &[],
    );
    let mut cmd = Command::new(sibling_bin("gamja-agent"));
    cmd.arg("serve")
        .env("GAMJA_NODE_ID", node_id)
        .env("GAMJA_RACK", rack)
        .env("GAMJA_DEVICES", img.to_str().unwrap())
        .env("GAMJA_AGENT_BIND", rpc_addr.to_string())
        .env("GAMJA_METRICS_BIND", metrics_addr.to_string())
        .env("GAMJA_CONTROLLER", ctrl_origin)
        .env("GAMJA_JOIN_TOKEN", join_token)
        .env("GAMJA_PKI_DIR", dir.join(format!("pki-{node_id}")))
        .env("GAMJA_HEARTBEAT_INTERVAL_MS", "250")
        .env("GAMJA_AGENT_ALLOW_CONSOLE_ADMIN", "true");
    let mut guard = ProcessGuard::spawn(node_id, cmd, logs);
    wait_readyz(&mut guard, metrics_addr, Duration::from_secs(20));
    guard
}

pub(super) fn spawn_gw_table(
    dir: &Path,
    bind_addr: SocketAddr,
    metrics_addr: SocketAddr,
    ctrl_origin: &str,
    join_token: &str,
    logs: &Path,
) -> ProcessGuard {
    let origin = format!("http://{bind_addr}");
    let mut cmd = Command::new(sibling_bin("gamja-gw-table"));
    cmd.arg("serve")
        .env("GAMJA_NODE_ID", "gw-table-1")
        .env("GAMJA_TABLE_BIND", bind_addr.to_string())
        .env("GAMJA_METRICS_BIND", metrics_addr.to_string())
        .env("GAMJA_TABLE_WORK_DIR", dir.join("gw-table-spool"))
        .env("GAMJA_TABLE_REGION", AWS_REGION)
        .env("GAMJA_PUBLIC_ORIGIN", &origin)
        .env("GAMJA_ALLOW_INSECURE_LOOPBACK", "true")
        .env("GAMJA_TABLE_USE_IDENTITY", "false")
        .env("GAMJA_TABLE_ACCESS_KEY", TABLE_ACCESS_KEY)
        .env("GAMJA_TABLE_SECRET_KEY", TABLE_SECRET_KEY)
        .env("GAMJA_CONTROLLER", ctrl_origin)
        .env("GAMJA_JOIN_TOKEN", join_token)
        .env("GAMJA_PKI_DIR", dir.join("pki-gw-table"));
    let mut guard = ProcessGuard::spawn("gamja-gw-table", cmd, logs);
    wait_readyz(&mut guard, metrics_addr, Duration::from_secs(20));
    guard
}

pub(super) fn wait_for_agents(ctrl: &ControllerClient, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let snap = ctrl.cluster_snapshot().unwrap();
        if snap.agents.len() >= expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "expected {expected} agents on controller, got {}: {snap:?}",
            snap.agents.len()
        );
        thread::sleep(Duration::from_millis(60));
    }
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_signed(&mut self) -> f32 {
        let bits = (self.next_u64() >> 40) as f32 / ((1u32 << 24) as f32);
        bits * 2.0 - 1.0
    }
}

fn normalize(v: &mut [f32]) {
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-8);
    for x in v {
        *x /= norm;
    }
}

pub(super) fn cosine_distance(a: &[f32], b: &[f32]) -> f32 {
    let dot: f32 = a.iter().zip(b.iter()).map(|(x, y)| x * y).sum();
    let na: f32 = a.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-8);
    let nb: f32 = b.iter().map(|x| x * x).sum::<f32>().sqrt().max(1e-8);
    1.0 - (dot / (na * nb))
}

pub(super) fn build_clustered_vectors(
    seed: u64,
    dim: usize,
    clusters: usize,
    total: usize,
    queries: usize,
) -> (Vec<Vec<f32>>, Vec<Vec<f32>>) {
    let mut rng = SplitMix64(seed);
    let mut centroids = Vec::with_capacity(clusters);
    for _ in 0..clusters {
        let mut c: Vec<f32> = (0..dim).map(|_| rng.next_signed()).collect();
        normalize(&mut c);
        centroids.push(c);
    }
    let mut data = Vec::with_capacity(total);
    for i in 0..total {
        let c = &centroids[i % clusters];
        let mut v: Vec<f32> = c
            .iter()
            .map(|&val| val + 0.18 * rng.next_signed())
            .collect();
        normalize(&mut v);
        data.push(v);
    }
    let mut qvecs = Vec::with_capacity(queries);
    for i in 0..queries {
        let c = &centroids[i % clusters];
        let mut q: Vec<f32> = c
            .iter()
            .map(|&val| val + 0.22 * rng.next_signed())
            .collect();
        normalize(&mut q);
        qvecs.push(q);
    }
    (data, qvecs)
}

pub(super) fn percentile_ms(sorted_us: &[u128], num: usize, den: usize) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_us.len() - 1) * num) / den;
    (sorted_us[idx] as f64) / 1000.0
}

pub(super) async fn verify_dynamo_crud_lsi_tx_and_ttl(
    http: &reqwest::Client,
    gw_addr: SocketAddr,
    ctrl_origin: &str,
    admin_pki: &Path,
) {
    let (status, created) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.CreateTable",
        &json!({
            "TableName": "orders_tbl",
            "AttributeDefinitions": [
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "N"},
                {"AttributeName": "score", "AttributeType": "N"}
            ],
            "KeySchema": [
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"}
            ],
            "LocalSecondaryIndexes": [{
                "IndexName": "by_score",
                "KeySchema": [
                    {"AttributeName": "pk", "KeyType": "HASH"},
                    {"AttributeName": "score", "KeyType": "RANGE"}
                ],
                "Projection": {"ProjectionType": "ALL"}
            }],
            "TimeToLiveSpecification": {"AttributeName": "ttl", "Enabled": true}
        }),
    )
    .await;
    assert_eq!(status, 200, "CreateTable orders_tbl failed: {created}");

    let list_out = run_bin_ok(
        "gamja",
        &[
            "table",
            "list",
            "--controller",
            ctrl_origin,
            "--pki-dir",
            admin_pki.to_str().unwrap(),
        ],
        &[],
    );
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert!(
        list_json["tables"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "orders_tbl"),
        "gamja table list missing orders_tbl: {list_json}"
    );
    let desc_out = run_bin_ok(
        "gamja",
        &[
            "table",
            "describe",
            "orders_tbl",
            "--controller",
            ctrl_origin,
            "--pki-dir",
            admin_pki.to_str().unwrap(),
        ],
        &[],
    );
    let desc_json: Value = serde_json::from_slice(&desc_out.stdout).unwrap();
    assert_eq!(desc_json["schema"]["name"], "orders_tbl");

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    for (pk, sk, score, cnt, ttl) in [
        ("u1", 1, 50, 1, None),
        ("u1", 2, 90, 2, None),
        ("u1", 3, 20, 3, None),
        ("u2", 1, 70, 5, None),
        ("u1", 999, 99, 1, Some(now_secs.saturating_sub(60))),
    ] {
        let mut item = json!({
            "pk": {"S": pk},
            "sk": {"N": sk.to_string()},
            "score": {"N": score.to_string()},
            "cnt": {"N": cnt.to_string()},
            "status": {"S": "open"}
        });
        if let Some(exp) = ttl {
            item["ttl"] = json!({"N": exp.to_string()});
        }
        let (s, body) = dynamo_op(
            http,
            gw_addr,
            "DynamoDB_20120810.PutItem",
            &json!({"TableName": "orders_tbl", "Item": item}),
        )
        .await;
        assert_eq!(s, 200, "PutItem ({pk},{sk}) failed: {body}");
    }

    let (s, cond_err) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.PutItem",
        &json!({
            "TableName": "orders_tbl",
            "Item": {
                "pk": {"S": "u1"},
                "sk": {"N": "1"},
                "score": {"N": "1"},
                "cnt": {"N": "1"},
                "status": {"S": "dup"}
            },
            "ConditionExpression": "attribute_not_exists(pk)"
        }),
    )
    .await;
    assert_eq!(
        s, 400,
        "expected ConditionalCheckFailedException: {cond_err}"
    );
    assert!(
        cond_err["__type"]
            .as_str()
            .unwrap()
            .ends_with("ConditionalCheckFailedException"),
        "unexpected error body: {cond_err}"
    );

    let (s, upd) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.UpdateItem",
        &json!({
            "TableName": "orders_tbl",
            "Key": {"pk": {"S": "u1"}, "sk": {"N": "1"}},
            "UpdateExpression": "SET #st = :closed, cnt = cnt + :inc",
            "ConditionExpression": "cnt = :expected",
            "ExpressionAttributeNames": {"#st": "status"},
            "ExpressionAttributeValues": {
                ":closed": {"S": "closed"},
                ":inc": {"N": "9"},
                ":expected": {"N": "1"}
            },
            "ReturnValues": "ALL_NEW"
        }),
    )
    .await;
    assert_eq!(s, 200, "UpdateItem failed: {upd}");
    assert_eq!(upd["Attributes"]["status"]["S"], "closed");
    assert_eq!(upd["Attributes"]["cnt"]["N"], "10");

    let (s, del) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.DeleteItem",
        &json!({
            "TableName": "orders_tbl",
            "Key": {"pk": {"S": "u2"}, "sk": {"N": "1"}},
            "ReturnValues": "ALL_OLD"
        }),
    )
    .await;
    assert_eq!(s, 200, "DeleteItem failed: {del}");
    assert_eq!(del["Attributes"]["pk"]["S"], "u2");

    let (s, gone) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.GetItem",
        &json!({
            "TableName": "orders_tbl",
            "Key": {"pk": {"S": "u2"}, "sk": {"N": "1"}},
            "ConsistentRead": true
        }),
    )
    .await;
    assert_eq!(s, 200);
    assert!(
        gone.get("Item").is_none(),
        "deleted item still present: {gone}"
    );

    let (s, q_base) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.Query",
        &json!({
            "TableName": "orders_tbl",
            "KeyConditionExpression": "pk = :pk AND sk BETWEEN :lo AND :hi",
            "ExpressionAttributeValues": {
                ":pk": {"S": "u1"},
                ":lo": {"N": "1"},
                ":hi": {"N": "10"}
            },
            "ScanIndexForward": false,
            "ConsistentRead": true
        }),
    )
    .await;
    assert_eq!(s, 200, "Query base failed: {q_base}");
    let sks: Vec<&str> = q_base["Items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["sk"]["N"].as_str().unwrap())
        .collect();
    assert_eq!(sks, vec!["3", "2", "1"]);

    let (s, q_lsi) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.Query",
        &json!({
            "TableName": "orders_tbl",
            "IndexName": "by_score",
            "KeyConditionExpression": "pk = :pk AND score >= :min_score",
            "ExpressionAttributeValues": {
                ":pk": {"S": "u1"},
                ":min_score": {"N": "50"}
            },
            "ScanIndexForward": true
        }),
    )
    .await;
    assert_eq!(s, 200, "Query LSI failed: {q_lsi}");
    let lsi_scores: Vec<&str> = q_lsi["Items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| it["score"]["N"].as_str().unwrap())
        .collect();
    assert!(lsi_scores.starts_with(&["50", "90"]));

    let (s, tx_abort) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.TransactWriteItems",
        &json!({
            "TransactItems": [
                {
                    "Put": {
                        "TableName": "orders_tbl",
                        "Item": {"pk": {"S": "u3"}, "sk": {"N": "1"}, "score": {"N": "5"}, "cnt": {"N": "1"}}
                    }
                },
                {
                    "ConditionCheck": {
                        "TableName": "orders_tbl",
                        "Key": {"pk": {"S": "u1"}, "sk": {"N": "1"}},
                        "ConditionExpression": "cnt = :wrong",
                        "ExpressionAttributeValues": {":wrong": {"N": "999"}}
                    }
                }
            ]
        }),
    )
    .await;
    assert_eq!(s, 400, "expected TransactWriteItems abort: {tx_abort}");
    assert!(
        tx_abort["__type"]
            .as_str()
            .unwrap()
            .ends_with("TransactionCanceledException"),
        "unexpected tx abort error: {tx_abort}"
    );
    let (s, check_u3) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.GetItem",
        &json!({
            "TableName": "orders_tbl",
            "Key": {"pk": {"S": "u3"}, "sk": {"N": "1"}},
            "ConsistentRead": true
        }),
    )
    .await;
    assert_eq!(s, 200);
    assert!(
        check_u3.get("Item").is_none(),
        "aborted tx leaked item: {check_u3}"
    );

    let tx_commit_req = json!({
        "ClientRequestToken": "e2e-tx-commit-001",
        "TransactItems": [
            {
                "Put": {
                    "TableName": "orders_tbl",
                    "Item": {"pk": {"S": "u3"}, "sk": {"N": "1"}, "score": {"N": "5"}, "cnt": {"N": "1"}}
                }
            },
            {
                "Update": {
                    "TableName": "orders_tbl",
                    "Key": {"pk": {"S": "u1"}, "sk": {"N": "1"}},
                    "UpdateExpression": "SET cnt = cnt + :inc",
                    "ExpressionAttributeValues": {":inc": {"N": "5"}}
                }
            }
        ]
    });
    let (s, tx_ok) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.TransactWriteItems",
        &tx_commit_req,
    )
    .await;
    assert_eq!(s, 200, "TransactWriteItems commit failed: {tx_ok}");
    let (s, got_u3) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.GetItem",
        &json!({
            "TableName": "orders_tbl",
            "Key": {"pk": {"S": "u3"}, "sk": {"N": "1"}},
            "ConsistentRead": true
        }),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(got_u3["Item"]["pk"]["S"], "u3");
    let (s, got_u1) = dynamo_op(
        http,
        gw_addr,
        "DynamoDB_20120810.GetItem",
        &json!({
            "TableName": "orders_tbl",
            "Key": {"pk": {"S": "u1"}, "sk": {"N": "1"}},
            "ConsistentRead": true
        }),
    )
    .await;
    assert_eq!(s, 200);
    assert_eq!(got_u1["Item"]["cnt"]["N"], "15");

    let ttl_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let (s, ttl_get) = dynamo_op(
            http,
            gw_addr,
            "DynamoDB_20120810.GetItem",
            &json!({
                "TableName": "orders_tbl",
                "Key": {"pk": {"S": "u1"}, "sk": {"N": "999"}},
                "ConsistentRead": true
            }),
        )
        .await;
        assert_eq!(s, 200);
        if ttl_get.get("Item").is_none() {
            break;
        }
        assert!(
            Instant::now() < ttl_deadline,
            "TTL item (u1,999) was not reaped within 15s: {ttl_get}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}
