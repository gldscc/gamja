#![allow(clippy::unwrap_used)]
use bytes::Bytes;
use contracts::{
    ObjectPublication, ObjectService, StateCondition, StateMutation, StatePage, StateStore,
    StateValue,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    events::{CloudEvent, EventSeverity},
    security_shield::{
        QuarantinedPrincipal, RANSOMWARE_SUSPECTED_EVENT_TYPE, RansomwareAlertPayload, ShieldPolicy,
    },
    state::RecordVisit,
};
use gamja_gw_s3::{
    S3GatewayConfig, S3GatewayNode,
    config::{BootstrapSettings, StaticCredential},
    outbox::AUTO_RAG_STATE_NS,
};
use hmac::{Hmac, KeyInit, Mac};
use model::{
    DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, PublicationRequest, Result,
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    CatalogServices, MultiplexServices, ObjectServices, ServerConfig, StateServices,
    start_multiplex,
};

const AGENT_TOKEN: &str = "gamja-gw-s3-shield-test-token-32b";

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

#[derive(Default)]
struct MemObjects {
    data: Mutex<ObjectMap>,
}

impl ObjectService for MemObjects {
    fn publication(&self) -> Option<&dyn ObjectPublication> {
        Some(self)
    }

    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.data
            .lock()
            .unwrap()
            .get(&(dataset.0, key.to_owned()))
            .map(|(i, _)| i.clone())
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        self.put_object_bytes(dataset, key, &buf, condition, metadata)
    }

    fn put_object_bytes(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &[u8],
        _condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let hash = model::ChunkId::from_bytes(input);
        let mut map = self.data.lock().unwrap();
        let next_gen = map.len() as u64 + 1;
        let info = ObjectInfo::from_file(
            dataset,
            key.to_owned(),
            model::FileReference {
                export_id: [1; 16],
                inode: next_gen,
                generation: next_gen,
                change: next_gen,
            },
            input.len() as u64,
            Some(hash),
            metadata.to_vec(),
            Some(1_700_000_000),
        )?;
        map.insert((dataset.0, key.to_owned()), (info.clone(), input.to_vec()));
        Ok(info)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let map = self.data.lock().unwrap();
        let (_, bytes) = map
            .get(&(object.dataset_id.0, object.key.clone()))
            .ok_or(Error::NotFound)?;
        let start = offset as usize;
        let end = start + length as usize;
        output.write_all(&bytes[start..end])?;
        Ok(())
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        _condition: ObjectCondition,
    ) -> Result<()> {
        self.data
            .lock()
            .unwrap()
            .remove(&(dataset.0, key.to_owned()));
        Ok(())
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let map = self.data.lock().unwrap();
        let mut objects = Vec::new();
        for ((ds, key), (info, _)) in map.iter() {
            if *ds == dataset.0 && key.starts_with(prefix) && after.is_none_or(|a| key.as_str() > a)
            {
                objects.push(info.clone());
                if objects.len() == limit {
                    break;
                }
            }
        }
        Ok(ObjectPage {
            objects,
            next_cursor: None,
        })
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let mut map = self.data.lock().unwrap();
        let (mut info, bytes) = map
            .remove(&(dataset.0, source.to_owned()))
            .ok_or(Error::NotFound)?;
        info.key = destination.to_owned();
        map.insert((dataset.0, destination.to_owned()), (info, bytes));
        Ok(())
    }
}

impl ObjectPublication for MemObjects {
    fn lookup_publication(&self, _request: &PublicationRequest) -> Result<Option<ObjectInfo>> {
        Ok(None)
    }

    fn put_object_once(
        &self,
        request: &PublicationRequest,
        input: &mut dyn Read,
    ) -> Result<ObjectInfo> {
        self.put_object(
            request.dataset_id,
            &request.key,
            input,
            request.condition,
            &request.application_metadata,
        )
    }
}

#[derive(Default)]
struct MemState {
    map: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl StateStore for MemState {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        Ok(self.map.lock().unwrap().get(key).cloned().map(Bytes::from))
    }

    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        visit(&|k| self.load(k))
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.map
            .lock()
            .unwrap()
            .insert(key.to_owned(), bytes.to_vec());
        Ok(())
    }

    fn remove(&self, key: &str) -> Result<()> {
        self.map.lock().unwrap().remove(key);
        Ok(())
    }

    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let map = self.map.lock().unwrap();
        let mut keys = Vec::new();
        for key in map.keys() {
            if key.starts_with(prefix) && after.is_none_or(|a| key.as_str() > a) {
                keys.push(key.clone());
                if keys.len() == limit {
                    break;
                }
            }
        }
        Ok(StatePage {
            keys,
            next_cursor: None,
        })
    }

    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut map = self.map.lock().unwrap();
        for c in changes {
            match &c.condition {
                StateCondition::Missing if map.contains_key(&c.key) => {
                    return Err(Error::Conflict("exists".into()));
                }
                StateCondition::Revision(rev) => {
                    let cur = map.get(&c.key).map(|v| model::ChunkId::from_bytes(v));
                    if cur != Some(*rev) {
                        return Err(Error::Conflict("revision mismatch".into()));
                    }
                }
                _ => {}
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => {
                    map.insert(c.key.clone(), v.to_vec());
                }
                None => {
                    map.remove(&c.key);
                }
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct RecordingOutboxState {
    events: Mutex<Vec<CloudEvent>>,
}

impl RecordingOutboxState {
    fn snapshot(&self) -> Vec<CloudEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl StateStore for RecordingOutboxState {
    fn load(&self, _: &str) -> Result<Option<StateValue>> {
        Ok(None)
    }

    fn read_inline(&self, _: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        if key.starts_with("event/") {
            let evt = CloudEvent::from_json_bytes(bytes)?;
            self.events.lock().unwrap().push(evt);
        }
        Ok(())
    }

    fn remove(&self, _: &str) -> Result<()> {
        Ok(())
    }

    fn list(&self, _: &str, _: Option<&str>, _: usize) -> Result<StatePage> {
        Ok(StatePage {
            keys: Vec::new(),
            next_cursor: None,
        })
    }

    fn apply(&self, _: &[StateMutation]) -> Result<()> {
        Ok(())
    }
}

struct MemCatalog(Mutex<Vec<Container>>);

impl Directory for MemCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect())
    }

    fn create(&self, request: Create) -> Result<Container> {
        let mut list = self.0.lock().unwrap();
        let c = Container {
            kind: request.kind,
            name: request.name.clone(),
            id: request.name,
            dataset: 100 + list.len() as u64,
            revision: 1,
            slot: 0,
            read_only: request.read_only,
        };
        list.push(c.clone());
        Ok(c)
    }

    fn delete(&self, kind: ContainerKind, name: &str, _revision: u64) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .retain(|c| !(c.kind == kind && c.name == name));
        Ok(())
    }

    fn enter(&self, _dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn utc_now_amz() -> (String, String) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = y + i64::from(mo <= 2);
    let date_stamp = format!("{yr:04}{mo:02}{d:02}");
    let amz_date = format!("{date_stamp}T{h:02}{m:02}{s:02}Z");
    (amz_date, date_stamp)
}

fn sign_v4(method: &str, host: &str, path: &str, body: &[u8]) -> (String, String, String) {
    let access_key = "AKTEST0001";
    let secret_key = "SKTESTSECRET0001";
    let (amz_date, date_stamp) = utc_now_amz();
    let region = "us-east-1";
    let service = "s3";
    let payload_hash = hex_lower(&Sha256::digest(body));

    let hdrs = BTreeMap::from([
        ("host", host.to_owned()),
        ("x-amz-content-sha256", payload_hash.clone()),
        ("x-amz-date", amz_date.clone()),
    ]);
    let mut canonical_headers = String::new();
    let mut signed_list = Vec::new();
    for (k, v) in &hdrs {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_list.push(*k);
    }
    let signed_headers = signed_list.join(";");
    let canonical_request =
        format!("{method}\n{path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex_lower(&Sha256::digest(canonical_request.as_bytes()))
    );
    let k_date = hmac_sha256(
        format!("AWS4{secret_key}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    (amz_date, payload_hash, authorization)
}

fn pseudo_random_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut state = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    while out.len() < len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let bytes = z.to_le_bytes();
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&bytes[..take]);
    }
    out
}

fn gw_config(work_dir: &std::path::Path, agent_addr: SocketAddr) -> S3GatewayConfig {
    let mut cfg = S3GatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: None,
        work_directory: work_dir.to_path_buf(),
        static_credentials: vec![StaticCredential {
            access_key: "AKTEST0001".into(),
            secret_key: "SKTESTSECRET0001".into(),
            buckets: vec!["demo".into()],
            read: true,
            write: true,
        }],
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent_addr.to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..S3GatewayConfig::default()
    };
    cfg.auth.public_origin = "http://127.0.0.1:9000".into();
    cfg.auth.allow_insecure_loopback = true;
    cfg
}

#[tokio::test]
async fn precompressed_parquet_and_png_burst_yields_zero_ransomware_events() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let user_obj = Arc::new(MemObjects::default());
    let parts_obj = Arc::new(MemObjects::default());
    let s3_state = Arc::new(MemState::default());
    let outbox_state = Arc::new(RecordingOutboxState::default());
    let catalog = Arc::new(MemCatalog(Mutex::new(vec![Container {
        kind: ContainerKind::Bucket,
        name: "demo".into(),
        id: "demo".into(),
        dataset: 10,
        revision: 1,
        slot: 0,
        read_only: false,
    }])));

    let services = MultiplexServices::default()
        .with_objects(
            ObjectServices::scoped()
                .with_scope("user", user_obj)
                .with_scope("tenant:s3-parts", parts_obj),
        )
        .with_state(
            StateServices::new()
                .with_namespace("s3-state", s3_state)
                .with_namespace(AUTO_RAG_STATE_NS, outbox_state.clone()),
        )
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let gw = S3GatewayNode::start(gw_config(&dir.path().join("spool"), agent.address())).await?;
    gw.shield().update_policy(ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 8,
        min_burst_bytes: 128 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: Vec::new(),
        exempt_buckets: Vec::new(),
    })?;

    let host = gw.s3_addr().to_string();
    let client = reqwest::Client::new();

    for i in 0..10u64 {
        let mut parquet_body = b"PAR1".to_vec();
        parquet_body.extend_from_slice(&pseudo_random_bytes(32 * 1024, i + 1));
        let path = format!("/demo/warehouse/part-{i:02}.parquet");
        let (d, h, a) = sign_v4("PUT", &host, &path, &parquet_body);
        let res = client
            .put(format!("http://{host}{path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .body(parquet_body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);

        let mut png_body = b"\x89PNG\r\n\x1a\n".to_vec();
        png_body.extend_from_slice(&pseudo_random_bytes(32 * 1024, i + 100));
        let path = format!("/demo/images/img-{i:02}.png");
        let (d, h, a) = sign_v4("PUT", &host, &path, &png_body);
        let res = client
            .put(format!("http://{host}{path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .body(png_body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while gw.outbox_stats().delivered_total < 20 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let events = outbox_state.snapshot();
    assert_eq!(events.len(), 20);
    assert!(
        events
            .iter()
            .all(|e| e.event_type != RANSOMWARE_SUSPECTED_EVENT_TYPE),
        "precompressed burst must yield 0 ransomware events"
    );
    assert_eq!(gw.shield().suspected_alerts_total(), 0);

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn bulk_new_encrypted_creates_and_compressible_overwrites_produce_zero_alerts() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let user_obj = Arc::new(MemObjects::default());
    let parts_obj = Arc::new(MemObjects::default());
    let s3_state = Arc::new(MemState::default());
    let outbox_state = Arc::new(RecordingOutboxState::default());
    let catalog = Arc::new(MemCatalog(Mutex::new(vec![Container {
        kind: ContainerKind::Bucket,
        name: "demo".into(),
        id: "demo".into(),
        dataset: 10,
        revision: 1,
        slot: 0,
        read_only: false,
    }])));

    let services = MultiplexServices::default()
        .with_objects(
            ObjectServices::scoped()
                .with_scope("user", user_obj)
                .with_scope("tenant:s3-parts", parts_obj),
        )
        .with_state(
            StateServices::new()
                .with_namespace("s3-state", s3_state)
                .with_namespace(AUTO_RAG_STATE_NS, outbox_state.clone()),
        )
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let gw = S3GatewayNode::start(gw_config(&dir.path().join("spool"), agent.address())).await?;
    gw.shield().update_policy(ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 8,
        min_burst_bytes: 128 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: Vec::new(),
        exempt_buckets: Vec::new(),
    })?;

    let host = gw.s3_addr().to_string();
    let client = reqwest::Client::new();

    // 1. Restic/AES-style bulk new encrypted file Create (including .bin and .enc) -> 0 alerts.
    for i in 0..12u64 {
        let body = pseudo_random_bytes(32 * 1024, 500 + i);
        let path = if i % 2 == 0 {
            format!("/demo/restic/data/{i:02x}/chunk-{i:02}.bin")
        } else {
            format!("/demo/velero/backups/snap-{i:02}.enc")
        };
        let (d, h, a) = sign_v4("PUT", &host, &path, &body);
        let res = client
            .put(format!("http://{host}{path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }

    // 2. Normal compressible JSON bulk overwrites -> 0 alerts.
    for i in 0..10u64 {
        let path = format!("/demo/docs/doc-{i:02}.json");
        let v1 = format!("{{\"version\":1,\"id\":{i}}}\n")
            .repeat(1024)
            .into_bytes();
        let (d, h, a) = sign_v4("PUT", &host, &path, &v1);
        let res = client
            .put(format!("http://{host}{path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .body(v1)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);

        let v2 = format!("{{\"version\":2,\"id\":{i}}}\n")
            .repeat(1024)
            .into_bytes();
        let (d, h, a) = sign_v4("PUT", &host, &path, &v2);
        let res = client
            .put(format!("http://{host}{path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .body(v2)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while gw.outbox_stats().delivered_total < 32 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let events = outbox_state.snapshot();
    assert!(
        events
            .iter()
            .all(|e| e.event_type != RANSOMWARE_SUSPECTED_EVENT_TYPE),
        "bulk new encrypted Creates and compressible overwrites must emit 0 alerts"
    );
    assert_eq!(gw.shield().suspected_alerts_total(), 0);
    assert!(!gw.is_quarantined("AKTEST0001"));

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn exempt_principals_and_buckets_bypass_detector_and_quarantine_gate() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let user_obj = Arc::new(MemObjects::default());
    let parts_obj = Arc::new(MemObjects::default());
    let s3_state = Arc::new(MemState::default());
    let outbox_state = Arc::new(RecordingOutboxState::default());
    let catalog = Arc::new(MemCatalog(Mutex::new(vec![Container {
        kind: ContainerKind::Bucket,
        name: "demo".into(),
        id: "demo".into(),
        dataset: 10,
        revision: 1,
        slot: 0,
        read_only: false,
    }])));

    let services = MultiplexServices::default()
        .with_objects(
            ObjectServices::scoped()
                .with_scope("user", user_obj)
                .with_scope("tenant:s3-parts", parts_obj),
        )
        .with_state(
            StateServices::new()
                .with_namespace("s3-state", s3_state)
                .with_namespace(AUTO_RAG_STATE_NS, outbox_state.clone()),
        )
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let gw = S3GatewayNode::start(gw_config(&dir.path().join("spool"), agent.address())).await?;
    gw.shield().update_policy(ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 4,
        min_burst_bytes: 64 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: vec!["AKTEST0001".into()],
        exempt_buckets: Vec::new(),
    })?;

    // Even if principal was listed in quarantine, exempt principal bypasses auth gate and detector.
    gw.quarantine_principal(QuarantinedPrincipal {
        principal_id: "AKTEST0001".into(),
        reason: "test".into(),
        incident_id: "inc-exempt-1".into(),
        worm_lock_id: None,
        quarantined_at_ms: 1_700_000_000,
        quarantined_by: "native-decision-engine".into(),
    })?;

    let host = gw.s3_addr().to_string();
    let client = reqwest::Client::new();
    for i in 0..6u64 {
        let encrypted = pseudo_random_bytes(32 * 1024, 1200 + i);
        let path = format!("/demo/docs/item-{i:02}.locked");
        let (d, h, a) = sign_v4("PUT", &host, &path, &encrypted);
        let res = client
            .put(format!("http://{host}{path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .body(encrypted)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }

    // Also test exempt_buckets bypass when principal is not exempt.
    gw.shield().update_policy(ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 4,
        min_burst_bytes: 64 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: Vec::new(),
        exempt_buckets: vec!["demo".into()],
    })?;
    for i in 0..6u64 {
        let encrypted = pseudo_random_bytes(32 * 1024, 1300 + i);
        let path = format!("/demo/docs/item-{i:02}.locked");
        let (d, h, a) = sign_v4("PUT", &host, &path, &encrypted);
        let res = client
            .put(format!("http://{host}{path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .body(encrypted)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while gw.outbox_stats().delivered_total < 12 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(gw.shield().suspected_alerts_total(), 0);
    assert!(
        outbox_state
            .snapshot()
            .iter()
            .all(|e| e.event_type != RANSOMWARE_SUSPECTED_EVENT_TYPE)
    );

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn definite_ransomware_delete_and_locked_chain_emits_definite_alert_and_403_quarantine()
-> Result<()> {
    let dir = tempfile::tempdir()?;
    let user_obj = Arc::new(MemObjects::default());
    let parts_obj = Arc::new(MemObjects::default());
    let s3_state = Arc::new(MemState::default());
    let outbox_state = Arc::new(RecordingOutboxState::default());
    let shield_state = Arc::new(MemState::default());
    let catalog = Arc::new(MemCatalog(Mutex::new(vec![Container {
        kind: ContainerKind::Bucket,
        name: "demo".into(),
        id: "demo".into(),
        dataset: 10,
        revision: 1,
        slot: 0,
        read_only: false,
    }])));

    let services = MultiplexServices::default()
        .with_objects(
            ObjectServices::scoped()
                .with_scope("user", user_obj)
                .with_scope("tenant:s3-parts", parts_obj),
        )
        .with_state(
            StateServices::new()
                .with_namespace("s3-state", s3_state)
                .with_namespace(AUTO_RAG_STATE_NS, outbox_state.clone())
                .with_namespace("__gamja_shield", shield_state.clone()),
        )
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let gw = S3GatewayNode::start(gw_config(&dir.path().join("spool"), agent.address())).await?;
    gw.shield().update_policy(ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 6,
        min_burst_bytes: 128 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: Vec::new(),
        exempt_buckets: Vec::new(),
    })?;

    let host = gw.s3_addr().to_string();
    let client = reqwest::Client::new();

    // 1. Seed existing clean files.
    for i in 0..6u64 {
        let csv = format!("id,department,amount\n{i},finance,{}\n", i * 100)
            .repeat(512)
            .into_bytes();
        let path = format!("/demo/docs/victim-{i:02}.csv");
        let (d, h, a) = sign_v4("PUT", &host, &path, &csv);
        let res = client
            .put(format!("http://{host}{path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .body(csv)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }

    // 2. Ransomware deletes original files then creates .locked encrypted replacements + ransom note.
    for i in 0..6u64 {
        let del_path = format!("/demo/docs/victim-{i:02}.csv");
        let (d, h, a) = sign_v4("DELETE", &host, &del_path, &[]);
        let res = client
            .delete(format!("http://{host}{del_path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .send()
            .await
            .unwrap();
        assert!(res.status().is_success());

        let encrypted = pseudo_random_bytes(32 * 1024, 1500 + i);
        let locked_path = format!("/demo/docs/victim-{i:02}.csv.locked");
        let (d, h, a) = sign_v4("PUT", &host, &locked_path, &encrypted);
        let res = client
            .put(format!("http://{host}{locked_path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .body(encrypted)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut found = None;
    while tokio::time::Instant::now() < deadline {
        if let Some(evt) = outbox_state
            .snapshot()
            .into_iter()
            .find(|e| e.event_type == RANSOMWARE_SUSPECTED_EVENT_TYPE)
        {
            found = Some(evt);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let alert_evt = found.expect("delete + .locked create chain must emit definite alert");
    let payload = RansomwareAlertPayload::from_cloud_event(&alert_evt)?;
    assert_eq!(payload.delete_ops, 6);
    assert_eq!(payload.extension_mutated_ops, 6);
    assert!(payload.has_definite_ransomware_signal());

    // 3. Quarantine sync blocks further S3 mutations with 403 Forbidden.
    shield_state.save(
        "quarantine_list",
        &serde_json::to_vec(&vec![QuarantinedPrincipal {
            principal_id: "AKTEST0001".into(),
            reason: "definite ransomware signal".into(),
            incident_id: "inc-def-1".into(),
            worm_lock_id: Some("worm-def-1".into()),
            quarantined_at_ms: 1_700_000_200,
            quarantined_by: "native-decision-engine".into(),
        }])
        .unwrap(),
    )?;
    gw.sync_quarantine_now()?;
    let blocked_body = b"blocked".to_vec();
    let (d, h, a) = sign_v4("PUT", &host, "/demo/docs/after.txt", &blocked_body);
    let res = client
        .put(format!("http://{host}/demo/docs/after.txt"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .body(blocked_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403);

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn high_entropy_overwrite_burst_emits_alert_and_quarantine_rejects_403() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let user_obj = Arc::new(MemObjects::default());
    let parts_obj = Arc::new(MemObjects::default());
    let s3_state = Arc::new(MemState::default());
    let outbox_state = Arc::new(RecordingOutboxState::default());
    let shield_state = Arc::new(MemState::default());
    let catalog = Arc::new(MemCatalog(Mutex::new(vec![Container {
        kind: ContainerKind::Bucket,
        name: "demo".into(),
        id: "demo".into(),
        dataset: 10,
        revision: 1,
        slot: 0,
        read_only: false,
    }])));

    let services = MultiplexServices::default()
        .with_objects(
            ObjectServices::scoped()
                .with_scope("user", user_obj)
                .with_scope("tenant:s3-parts", parts_obj),
        )
        .with_state(
            StateServices::new()
                .with_namespace("s3-state", s3_state)
                .with_namespace(AUTO_RAG_STATE_NS, outbox_state.clone())
                .with_namespace("__gamja_shield", shield_state.clone()),
        )
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let gw = S3GatewayNode::start(gw_config(&dir.path().join("spool"), agent.address())).await?;
    gw.shield().update_policy(ShieldPolicy {
        enabled: true,
        compression_ratio_floor: 0.96,
        min_burst_ops: 8,
        min_burst_bytes: 128 * 1024,
        window_secs: 30,
        auto_worm_freeze: true,
        auto_quarantine_principal: true,
        worm_retain_secs: 86_400,
        exempt_principals: Vec::new(),
        exempt_buckets: Vec::new(),
    })?;

    let mut rx = gw.subscribe_outbox();
    let host = gw.s3_addr().to_string();
    let client = reqwest::Client::new();

    // 1. Compressible CSV uploads produce 0 ransomware alerts.
    for i in 0..8u64 {
        let csv = format!("id,department,amount\n{i},finance,{}\n", i * 100)
            .repeat(1024)
            .into_bytes();
        let path = format!("/demo/docs/ledger-{i:02}.csv");
        let (d, h, a) = sign_v4("PUT", &host, &path, &csv);
        let res = client
            .put(format!("http://{host}{path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .body(csv)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }
    assert_eq!(gw.shield().suspected_alerts_total(), 0);

    // 2. High-entropy encrypted overwrite burst triggers io.gamja.security.ransomware_suspected.
    for i in 0..10u64 {
        let encrypted = pseudo_random_bytes(32 * 1024, 900 + i);
        let path = format!("/demo/docs/ledger-{i:02}.csv");
        let (d, h, a) = sign_v4("PUT", &host, &path, &encrypted);
        let res = client
            .put(format!("http://{host}{path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .body(encrypted)
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }

    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut found_in_outbox = None;
    while tokio::time::Instant::now() < deadline {
        if let Some(evt) = outbox_state
            .snapshot()
            .into_iter()
            .find(|e| e.event_type == RANSOMWARE_SUSPECTED_EVENT_TYPE)
        {
            found_in_outbox = Some(evt);
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let alert_evt = found_in_outbox.expect("expected ransomware_suspected CloudEvent in outbox");
    assert_eq!(alert_evt.severity, EventSeverity::Critical);
    let payload = RansomwareAlertPayload::from_cloud_event(&alert_evt)?;
    assert_eq!(payload.principal_id, "AKTEST0001");
    assert_eq!(payload.bucket, "demo");
    assert!(payload.burst_ops >= 8);
    assert!(payload.observed_ratio_pct >= 96);

    // Also verify broadcast receiver observed the ransomware CloudEvent.
    let mut saw_broadcast = false;
    while let Ok(Ok(evt)) = tokio::time::timeout(Duration::from_millis(200), rx.recv()).await {
        if evt.event_type == RANSOMWARE_SUSPECTED_EVENT_TYPE {
            saw_broadcast = true;
            break;
        }
    }
    assert!(saw_broadcast, "broadcast receiver should observe alert");

    // 3. Quarantine via __gamja_shield sync -> S3 mutations immediately return 403 Forbidden.
    let quarantined = vec![QuarantinedPrincipal {
        principal_id: "AKTEST0001".into(),
        reason: "ransomware entropy burst".into(),
        incident_id: "inc-s3-1".into(),
        worm_lock_id: None,
        quarantined_at_ms: 1_700_000_100,
        quarantined_by: "native-decision-engine".into(),
    }];
    shield_state.save(
        "quarantine_list",
        &serde_json::to_vec(&quarantined).unwrap(),
    )?;
    gw.sync_quarantine_now()?;
    assert!(gw.is_quarantined("AKTEST0001"));

    let blocked_body = b"should fail".to_vec();
    let (d, h, a) = sign_v4("PUT", &host, "/demo/docs/blocked.txt", &blocked_body);
    let res = client
        .put(format!("http://{host}/demo/docs/blocked.txt"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .body(blocked_body.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 403);

    // 4. Unquarantine restores write access.
    assert!(gw.unquarantine_principal("AKTEST0001").is_some());
    let (d, h, a) = sign_v4("PUT", &host, "/demo/docs/restored.txt", &blocked_body);
    let res = client
        .put(format!("http://{host}/demo/docs/restored.txt"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .body(blocked_body)
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
