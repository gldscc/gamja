#![allow(
    clippy::unwrap_used,
    clippy::disallowed_methods,
    clippy::disallowed_types
)]
use bytes::Bytes;
use contracts::{
    ObjectPublication, ObjectService, StateMutation, StatePage, StateStore, StateValue,
    auto_rag::{AutoRagEventKind, AutoRagObjectEvent},
    containers::{Container, Create, Directory, Kind as ContainerKind},
    events::CloudEvent,
    state::RecordVisit,
};
use gamja_gw_s3::{
    S3GatewayConfig, S3GatewayNode,
    config::{BootstrapSettings, StaticCredential},
    outbox::{AUTO_RAG_STATE_NS, EVENT_OBJECT_DELETE, EVENT_OBJECT_PUT},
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
    time::{Duration, Instant},
};
use transport::{
    CatalogServices, MultiplexServices, ObjectServices, ServerConfig, StateServices,
    start_multiplex,
};

const AGENT_TOKEN: &str = "gamja-gw-s3-outbox-test-token-32b";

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
        for k in map.keys() {
            if k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a) {
                keys.push(k.clone());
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

    fn apply(&self, changes: &[contracts::StateMutation]) -> Result<()> {
        let mut map = self.map.lock().unwrap();
        for c in changes {
            match &c.condition {
                contracts::StateCondition::Missing if map.contains_key(&c.key) => {
                    return Err(Error::Conflict("exists".into()));
                }
                contracts::StateCondition::Revision(rev) => {
                    let cur = map.get(&c.key).ok_or(Error::Conflict("missing".into()))?;
                    if model::ChunkId::from_bytes(cur) != *rev {
                        return Err(Error::Conflict("rev mismatch".into()));
                    }
                }
                _ => {}
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => {
                    map.insert(c.key.clone(), v.clone());
                }
                None => {
                    map.remove(&c.key);
                }
            }
        }
        Ok(())
    }
}

struct RecordingAutoRagState {
    events: Mutex<Vec<CloudEvent>>,
    delay: Duration,
}

impl RecordingAutoRagState {
    fn new(delay: Duration) -> Self {
        Self {
            events: Mutex::new(Vec::new()),
            delay,
        }
    }

    fn snapshot(&self) -> Vec<CloudEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl StateStore for RecordingAutoRagState {
    fn load(&self, _: &str) -> Result<Option<StateValue>> {
        Ok(None)
    }

    fn read_inline(&self, _: &mut RecordVisit<'_>) -> Result<()> {
        Ok(())
    }

    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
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

fn sign_v4_query(
    method: &str,
    host: &str,
    path: &str,
    canonical_query: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (String, String, String) {
    let access_key = "AKTEST0001";
    let secret_key = "SKTESTSECRET0001";
    let (amz_date, date_stamp) = utc_now_amz();
    let region = "us-east-1";
    let service = "s3";
    let payload_hash = hex_lower(&Sha256::digest(body));

    let mut hdrs: BTreeMap<String, String> = BTreeMap::new();
    hdrs.insert("host".into(), host.to_owned());
    hdrs.insert("x-amz-content-sha256".into(), payload_hash.clone());
    hdrs.insert("x-amz-date".into(), amz_date.clone());
    for (k, v) in extra_headers {
        hdrs.insert(k.to_ascii_lowercase(), v.trim().to_owned());
    }

    let mut canonical_headers = String::new();
    let mut signed_list = Vec::new();
    for (k, v) in &hdrs {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_list.push(k.as_str());
    }
    let signed_headers = signed_list.join(";");
    let canonical_request = format!(
        "{method}\n{path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
    );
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
async fn s3_gateway_emits_outbox_cloudevents_for_put_copy_multipart_and_delete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let user_obj = Arc::new(MemObjects::default());
    let parts_obj = Arc::new(MemObjects::default());
    let s3_state = Arc::new(MemState::default());
    let rag_state = Arc::new(RecordingAutoRagState::new(Duration::ZERO));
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
                .with_namespace(AUTO_RAG_STATE_NS, rag_state.clone()),
        )
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let gw = S3GatewayNode::start(gw_config(&dir.path().join("spool"), agent.address())).await?;
    let host = gw.s3_addr().to_string();
    let client = reqwest::Client::new();

    // 1. PutObject
    let body = b"# Gamja Auto-RAG Guide\n\nZero-ms S3 outbox event emission.";
    let (d, h, a) = sign_v4_query("PUT", &host, "/demo/docs/guide.md", "", &[], body);
    let res = client
        .put(format!("http://{host}/demo/docs/guide.md"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .header("content-type", "text/markdown")
        .body(body.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    // 2. CopyObject
    let (d, h, a) = sign_v4_query(
        "PUT",
        &host,
        "/demo/docs/copy.md",
        "",
        &[("x-amz-copy-source", "/demo/docs/guide.md")],
        b"",
    );
    let res = client
        .put(format!("http://{host}/demo/docs/copy.md"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .header("x-amz-copy-source", "/demo/docs/guide.md")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    // 3. MultipartUpload (Create + UploadPart + Complete)
    let (d, h, a) = sign_v4_query("POST", &host, "/demo/docs/multi.md", "uploads=", &[], b"");
    let create_res = client
        .post(format!("http://{host}/demo/docs/multi.md?uploads="))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .send()
        .await
        .unwrap();
    assert_eq!(create_res.status(), 200);
    let create_xml = create_res.text().await.unwrap();
    let uid_start = create_xml.find("<UploadId>").unwrap() + "<UploadId>".len();
    let uid_end = create_xml[uid_start..].find("</UploadId>").unwrap() + uid_start;
    let upload_id = &create_xml[uid_start..uid_end];

    let part_bytes = b"Multipart chunk body for Auto-RAG indexing.";
    let part_q = format!("partNumber=1&uploadId={upload_id}");
    let (d, h, a) = sign_v4_query(
        "PUT",
        &host,
        "/demo/docs/multi.md",
        &part_q,
        &[],
        part_bytes,
    );
    let part_res = client
        .put(format!("http://{host}/demo/docs/multi.md?{part_q}"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .body(part_bytes.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(part_res.status(), 200);
    let part_etag = part_res
        .headers()
        .get("etag")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();

    let complete_xml = format!(
        "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>{part_etag}</ETag></Part></CompleteMultipartUpload>"
    );
    let complete_q = format!("uploadId={upload_id}");
    let (d, h, a) = sign_v4_query(
        "POST",
        &host,
        "/demo/docs/multi.md",
        &complete_q,
        &[],
        complete_xml.as_bytes(),
    );
    let complete_res = client
        .post(format!("http://{host}/demo/docs/multi.md?{complete_q}"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .body(complete_xml)
        .send()
        .await
        .unwrap();
    assert_eq!(complete_res.status(), 200);

    // 4. DeleteObject
    let (d, h, a) = sign_v4_query("DELETE", &host, "/demo/docs/guide.md", "", &[], b"");
    let del_res = client
        .delete(format!("http://{host}/demo/docs/guide.md"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .send()
        .await
        .unwrap();
    assert_eq!(del_res.status(), 204);

    // Wait for async outbox background worker to finish delivering all 4 CloudEvents to __gamja_auto_rag.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        if (rag_state.snapshot().len() >= 4 && gw.outbox_stats().delivered_total >= 4)
            || tokio::time::Instant::now() >= deadline
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let events = rag_state.snapshot();
    assert_eq!(
        events.len(),
        4,
        "expected 4 outbox CloudEvents, got {events:?}"
    );
    let parsed: Vec<AutoRagObjectEvent> = events
        .iter()
        .map(|ce| AutoRagObjectEvent::from_cloud_event(ce, None))
        .collect::<Result<_>>()?;

    assert_eq!(events[0].event_type, EVENT_OBJECT_PUT);
    assert_eq!(parsed[0].kind, AutoRagEventKind::Put);
    assert_eq!(parsed[0].bucket, "demo");
    assert_eq!(parsed[0].object_key, "docs/guide.md");

    assert_eq!(events[1].event_type, EVENT_OBJECT_PUT);
    assert_eq!(parsed[1].object_key, "docs/copy.md");

    assert_eq!(events[2].event_type, EVENT_OBJECT_PUT);
    assert_eq!(parsed[2].object_key, "docs/multi.md");

    assert_eq!(events[3].event_type, EVENT_OBJECT_DELETE);
    assert_eq!(parsed[3].kind, AutoRagEventKind::Delete);
    assert_eq!(parsed[3].object_key, "docs/guide.md");

    let stats = gw.outbox_stats();
    assert_eq!(stats.enqueued_total, 4);
    assert_eq!(stats.delivered_total, 4);
    assert_eq!(stats.dropped_full_total, 0);

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn s3_put_object_has_zero_ms_blocking_when_outbox_sink_stalls() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let user_obj = Arc::new(MemObjects::default());
    let parts_obj = Arc::new(MemObjects::default());
    let s3_state = Arc::new(MemState::default());
    // Outbox StateStore blocks 400ms per event!
    let slow_rag_state = Arc::new(RecordingAutoRagState::new(Duration::from_millis(400)));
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
                .with_namespace(AUTO_RAG_STATE_NS, slow_rag_state.clone()),
        )
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let gw = S3GatewayNode::start(gw_config(&dir.path().join("spool"), agent.address())).await?;
    let host = gw.s3_addr().to_string();
    let client = reqwest::Client::new();

    // 5 sequential S3 PutObject requests must finish well below 1 single 400ms outbox sink delay!
    let started = Instant::now();
    for idx in 0..5 {
        let path = format!("/demo/docs/item-{idx}.txt");
        let payload = format!("fast payload {idx}");
        let (d, h, a) = sign_v4_query("PUT", &host, &path, "", &[], payload.as_bytes());
        let res = client
            .put(format!("http://{host}{path}"))
            .header("x-amz-date", &d)
            .header("x-amz-content-sha256", &h)
            .header("authorization", &a)
            .body(payload.into_bytes())
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200);
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_millis(350),
        "S3 PutObject blocked on slow outbox sink (5 * 400ms = 2000ms): elapsed={elapsed:?}"
    );
    assert_eq!(gw.outbox_stats().enqueued_total, 5);

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
