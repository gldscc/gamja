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
