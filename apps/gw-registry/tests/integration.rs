#![allow(clippy::unwrap_used)]
use bytes::Bytes;
use contracts::{
    ObjectService, StateCondition, StateMutation, StatePage, StateStore, StateValue,
    state::RecordVisit,
};
use gamja_gw_registry::{RegistryGatewayConfig, RegistryGatewayNode, config::BootstrapSettings};
use http::HeaderMap;
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use registry::{Action, Authorizer};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{MultiplexServices, ObjectServices, ServerConfig, StateServices, start_multiplex};

const AGENT_TOKEN: &str = "gamja-gw-registry-test-token-32bytes";

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

#[derive(Default)]
struct MemObjects(Mutex<ObjectMap>);

impl ObjectService for MemObjects {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.0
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
        let mut map = self.0.lock().unwrap();
        let next_gen = map.len() as u64 + 1;
        let info = ObjectInfo::from_file(
            dataset,
            key.to_owned(),
            model::FileReference {
                export_id: [2; 16],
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
        let map = self.0.lock().unwrap();
        let (_, data) = map
            .get(&(object.dataset_id.0, object.key.clone()))
            .ok_or(Error::NotFound)?;
        let start = offset as usize;
        output.write_all(&data[start..start + length as usize])?;
        Ok(())
    }
    fn delete_object(&self, dataset: DatasetId, key: &str, _c: ObjectCondition) -> Result<()> {
        self.0.lock().unwrap().remove(&(dataset.0, key.to_owned()));
        Ok(())
    }
    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        let map = self.0.lock().unwrap();
        let objects = map
            .iter()
            .filter(|((ds, k), _)| {
                *ds == dataset.0 && k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a)
            })
            .take(limit)
            .map(|(_, (info, _))| info.clone())
            .collect();
        Ok(ObjectPage {
            objects,
            next_cursor: None,
        })
    }
    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        let mut map = self.0.lock().unwrap();
        let (mut info, data) = map
            .remove(&(dataset.0, source.to_owned()))
            .ok_or(Error::NotFound)?;
        info.key = destination.to_owned();
        map.insert((dataset.0, destination.to_owned()), (info, data));
        Ok(())
    }
}

#[derive(Default)]
struct MemState(Mutex<BTreeMap<String, Vec<u8>>>);

impl StateStore for MemState {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        Ok(self.0.lock().unwrap().get(key).cloned().map(Bytes::from))
    }
    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        visit(&|k| self.load(k))
    }
    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .insert(key.to_owned(), bytes.to_vec());
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let map = self.0.lock().unwrap();
        let keys = map
            .keys()
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit)
            .cloned()
            .collect();
        Ok(StatePage {
            keys,
            next_cursor: None,
        })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut map = self.0.lock().unwrap();
        for c in changes {
            match &c.condition {
                StateCondition::Missing if map.contains_key(&c.key) => {
                    return Err(Error::Conflict("exists".into()));
                }
                StateCondition::Revision(rev) => {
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

struct AllowAllTestAuth;

#[async_trait::async_trait]
impl Authorizer for AllowAllTestAuth {
    async fn authorize(
        &self,
        _peer: IpAddr,
        _headers: &HeaderMap,
        _repository: Option<&str>,
        _action: Action,
    ) -> Result<Option<String>> {
        Ok(Some("test-registry-user".into()))
    }
    fn challenge(&self, _repository: Option<&str>, _action: Action) -> String {
        "Basic realm=\"test\"".into()
    }
}

#[tokio::test]
async fn registry_gateway_serves_v2_discover_and_blob_upload_over_remote_agent() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let reg_objects = Arc::new(MemObjects::default());
    let reg_state = Arc::new(MemState::default());
    let id_state = Arc::new(MemState::default());

    let services = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("protocol:registry", reg_objects))
        .with_state(
            StateServices::new()
                .with_namespace("registry", reg_state)
                .with_namespace("identity", id_state),
        );
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let cfg = RegistryGatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        public_origin: "http://127.0.0.1:5000".into(),
        allow_insecure_loopback: true,
        work_directory: dir.path().join("spool"),
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..RegistryGatewayConfig::default()
    };

    let gw =
        RegistryGatewayNode::start_with_authorizer(cfg, Some(Arc::new(AllowAllTestAuth))).await?;
    let addr = gw.registry_addr();
    let metrics_addr = gw.metrics_addr().expect("metrics");

    let mut probe = TcpStream::connect_timeout(&metrics_addr, Duration::from_secs(2))?;
    probe.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut raw = String::new();
    probe.read_to_string(&mut raw)?;
    assert!(raw.starts_with("HTTP/1.1 200"));

    let client = reqwest::Client::new();
    let base = format!("http://{addr}");
    let v2 = client.get(format!("{base}/v2/")).send().await.unwrap();
    assert_eq!(v2.status(), 200);

    // Monolithic blob upload (empty digest sha256:e3b0c442...)
    let empty_digest = "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    let up = client
        .post(format!(
            "{base}/v2/team/app/blobs/uploads/?digest={empty_digest}"
        ))
        .header("content-length", "0")
        .send()
        .await
        .unwrap();
    let status = up.status();
    let body = up.text().await.unwrap();
    assert_eq!(status, 201, "upload failed: {body}");

    let head = client
        .head(format!("{base}/v2/team/app/blobs/{empty_digest}"))
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), 200);

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[tokio::test]
async fn registry_gateway_fastcdc_dedup_and_range_lazy_pull_206_416() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let reg_objects = Arc::new(MemObjects::default());
    let reg_state = Arc::new(MemState::default());
    let id_state = Arc::new(MemState::default());

    let services = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("protocol:registry", reg_objects.clone()))
        .with_state(
            StateServices::new()
                .with_namespace("registry", reg_state)
                .with_namespace("identity", id_state),
        );
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let cfg = RegistryGatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: None,
        public_origin: "http://127.0.0.1:5000".into(),
        allow_insecure_loopback: true,
        work_directory: dir.path().join("spool"),
        cdc_dedup_min_bytes: 64 * 1024,
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..RegistryGatewayConfig::default()
    };

    let gw =
        RegistryGatewayNode::start_with_authorizer(cfg, Some(Arc::new(AllowAllTestAuth))).await?;
    let client = reqwest::Client::new();
    let base = format!("http://{}/v2", gw.registry_addr());

    let mut layer = vec![0u8; 320 * 1024];
    let mut seed = 0x1234_5678_9abc_def0u64;
    for b in &mut layer {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        *b = seed as u8;
    }
    let digest = format!("sha256:{}", sha256_hex(&layer));

    let init = client
        .post(format!("{base}/models/safetensors/blobs/uploads/"))
        .send()
        .await
        .unwrap();
    assert_eq!(init.status(), 202);
    let loc = init
        .headers()
        .get("location")
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned();
    let path = loc.strip_prefix("http://127.0.0.1:5000/v2").unwrap_or(&loc);
    let patch = client
        .patch(format!("{base}{path}"))
        .header("content-type", "application/octet-stream")
        .header("content-range", format!("0-{}", layer.len() - 1))
        .body(layer.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(patch.status(), 202);
    let put = client
        .put(format!("{base}{path}?digest={digest}"))
        .send()
        .await
        .unwrap();
    assert_eq!(put.status(), 201);

    let chunk_keys_after_first = reg_objects
        .0
        .lock()
        .unwrap()
        .keys()
        .filter(|(_, k)| k.starts_with("cdc/chunks/"))
        .count();
    assert!(chunk_keys_after_first >= 2);

    // Upload identical layer into another repository -> zero new cdc/chunks/ objects.
    let put2 = client
        .post(format!(
            "{base}/models/safetensors-v2/blobs/uploads/?digest={digest}"
        ))
        .body(layer.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(put2.status(), 201);
    let chunk_keys_after_second = reg_objects
        .0
        .lock()
        .unwrap()
        .keys()
        .filter(|(_, k)| k.starts_with("cdc/chunks/"))
        .count();
    assert_eq!(chunk_keys_after_second, chunk_keys_after_first);

    // Range GET + HEAD (206 + Accept-Ranges + Content-Range) & 416 on out-of-bounds.
    let part = client
        .get(format!("{base}/models/safetensors/blobs/{digest}"))
        .header("range", "bytes=100000-104095")
        .send()
        .await
        .unwrap();
    assert_eq!(part.status(), 206);
    assert_eq!(part.headers()["accept-ranges"], "bytes");
    assert_eq!(
        part.headers()["content-range"],
        format!("bytes 100000-104095/{}", layer.len()).as_str()
    );
    let part_bytes = part.bytes().await.unwrap();
    assert_eq!(&part_bytes[..], &layer[100_000..104_096]);

    let head = client
        .head(format!("{base}/models/safetensors/blobs/{digest}"))
        .header("range", "bytes=0-63")
        .send()
        .await
        .unwrap();
    assert_eq!(head.status(), 206);
    assert_eq!(head.headers()["accept-ranges"], "bytes");
    assert_eq!(
        head.headers()["content-range"],
        format!("bytes 0-63/{}", layer.len()).as_str()
    );
    assert_eq!(head.headers()["content-length"], "64");

    let oob = client
        .get(format!("{base}/models/safetensors/blobs/{digest}"))
        .header("range", "bytes=9999999-")
        .send()
        .await
        .unwrap();
    assert_eq!(oob.status(), 416);

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[4 * i],
                block[4 * i + 1],
                block[4 * i + 2],
                block[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (slot, delta) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(delta);
        }
    }
    h.iter().map(|word| format!("{word:08x}")).collect()
}
