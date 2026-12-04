#![allow(clippy::unwrap_used)]
#![allow(clippy::disallowed_types)]
use auth::sigv4::sha256_hex;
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

const TOKEN: &str = "gamja-gw-registry-test-token-32bytes";

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

#[derive(Default)]
struct MemObjects(Mutex<ObjectMap>);

impl ObjectService for MemObjects {
    fn head_object(&self, ds: DatasetId, key: &str) -> Result<ObjectInfo> {
        let g = self.0.lock().unwrap();
        g.get(&(ds.0, key.into()))
            .map(|(i, _)| i.clone())
            .ok_or(Error::NotFound)
    }
    fn put_object(
        &self,
        ds: DatasetId,
        k: &str,
        r: &mut dyn Read,
        c: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        let mut buf = Vec::new();
        r.read_to_end(&mut buf)?;
        self.put_object_bytes(ds, k, &buf, c, m)
    }
    fn put_object_bytes(
        &self,
        ds: DatasetId,
        k: &str,
        b: &[u8],
        _: ObjectCondition,
        m: &[u8],
    ) -> Result<ObjectInfo> {
        let mut map = self.0.lock().unwrap();
        let g = map.len() as u64 + 1;
        let f = model::FileReference {
            export_id: [2; 16],
            inode: g,
            generation: g,
            change: g,
        };
        let info = ObjectInfo::from_file(
            ds,
            k.into(),
            f,
            b.len() as u64,
            Some(model::ChunkId::from_bytes(b)),
            m.to_vec(),
            Some(1_700_000_000),
        )?;
        map.insert((ds.0, k.into()), (info.clone(), b.to_vec()));
        Ok(info)
    }
    fn get_range(&self, obj: &ObjectInfo, off: u64, len: u64, out: &mut dyn Write) -> Result<()> {
        let map = self.0.lock().unwrap();
        let (_, data) = map
            .get(&(obj.dataset_id.0, obj.key.clone()))
            .ok_or(Error::NotFound)?;
        out.write_all(&data[off as usize..(off + len) as usize])?;
        Ok(())
    }
    fn delete_object(&self, ds: DatasetId, key: &str, _: ObjectCondition) -> Result<()> {
        self.0.lock().unwrap().remove(&(ds.0, key.into()));
        Ok(())
    }
    fn list_objects(
        &self,
        ds: DatasetId,
        pfx: &str,
        after: Option<&str>,
        lim: usize,
    ) -> Result<ObjectPage> {
        let map = self.0.lock().unwrap();
        let objects = map
            .iter()
            .filter(|((d, k), _)| {
                *d == ds.0 && k.starts_with(pfx) && after.is_none_or(|a| k.as_str() > a)
            })
            .take(lim)
            .map(|(_, (i, _))| i.clone())
            .collect();
        Ok(ObjectPage {
            objects,
            next_cursor: None,
        })
    }
    fn rename_object(&self, ds: DatasetId, src: &str, dst: &str) -> Result<()> {
        let mut map = self.0.lock().unwrap();
        let (mut info, data) = map.remove(&(ds.0, src.into())).ok_or(Error::NotFound)?;
        info.key = dst.into();
        map.insert((ds.0, dst.into()), (info, data));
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
        self.0.lock().unwrap().insert(key.into(), bytes.to_vec());
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
    fn list(&self, pfx: &str, after: Option<&str>, lim: usize) -> Result<StatePage> {
        let keys = self
            .0
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(pfx) && after.is_none_or(|a| k.as_str() > a))
            .take(lim)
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
                StateCondition::Revision(rev)
                    if map.get(&c.key).map(|v| model::ChunkId::from_bytes(v)) != Some(*rev) =>
                {
                    return Err(Error::Conflict("rev".into()));
                }
                _ => {}
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => _ = map.insert(c.key.clone(), v.clone()),
                None => _ = map.remove(&c.key),
            }
        }
        Ok(())
    }
}

struct AllowAll;

#[async_trait::async_trait]
impl Authorizer for AllowAll {
    async fn authorize(
        &self,
        _: IpAddr,
        _: &HeaderMap,
        _: Option<&str>,
        _: Action,
    ) -> Result<Option<String>> {
        Ok(Some("test-registry-user".into()))
    }
    fn challenge(&self, _: Option<&str>, _: Action) -> String {
        "Basic realm=\"test\"".into()
    }
}

#[tokio::test]
async fn registry_gateway_readyz_v2_fastcdc_dedup_and_range_lazy_pull() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let unused_spool = dir.path().join("must-not-be-created");
    let objs = Arc::new(MemObjects::default());
    let reg_state = Arc::new(MemState::default());
    let services = MultiplexServices::default()
        .with_objects(ObjectServices::scoped().with_scope("protocol:registry", objs.clone()))
        .with_state(
            StateServices::new()
                .with_namespace("registry", reg_state.clone())
                .with_namespace("identity", Arc::new(MemState::default())),
        );
    let agent = start_multiplex(ServerConfig::loopback(0, TOKEN), services)?;
    let make_cfg = || {
        let mut cfg = RegistryGatewayConfig::default();
        cfg.base.bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
        cfg.base.metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
        cfg.origin.public_origin = "http://127.0.0.1:5000".into();
        cfg.origin.allow_insecure_loopback = true;
        cfg.work_directory = Some(unused_spool.clone());
        cfg.limits.cdc_dedup_min_bytes = 64 * 1024;
        cfg.base.bootstrap = Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: None,
            agent_token: Some(TOKEN.into()),
            agent_token_file: None,
        });
        cfg
    };
    let gw =
        RegistryGatewayNode::start_with_authorizer(make_cfg(), Some(Arc::new(AllowAll))).await?;
    let gw_b =
        RegistryGatewayNode::start_with_authorizer(make_cfg(), Some(Arc::new(AllowAll))).await?;
    assert!(
        !unused_spool.exists(),
        "stateless gw-registry must not create local spool directories or lock files"
    );

    // 1. /readyz + /v2/ discovery + monolithic empty blob upload.
    let mut probe =
        TcpStream::connect_timeout(&gw.metrics_addr().expect("metrics"), Duration::from_secs(2))?;
    probe.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut raw = String::new();
    probe.read_to_string(&mut raw)?;
    assert!(raw.starts_with("HTTP/1.1 200"));

    let client = transport::http_client::HttpClient::new(Default::default()).unwrap();
    let base = format!("http://{}/v2", gw.registry_addr());
    let base_b = format!("http://{}/v2", gw_b.registry_addr());
    assert_eq!(
        client
            .send(transport::http_client::HttpRequest::get(format!("{base}/")))
            .await
            .unwrap()
            .status,
        200
    );
    let empty = format!("sha256:{}", sha256_hex(b""));
    assert_eq!(
        client
            .send(
                transport::http_client::HttpRequest::post(format!(
                    "{base}/team/app/blobs/uploads/?digest={empty}"
                ))
                .header("content-length", "0")
                .unwrap(),
            )
            .await
            .unwrap()
            .status,
        201
    );
    assert_eq!(
        client
            .send(transport::http_client::HttpRequest::head(format!(
                "{base}/team/app/blobs/{empty}"
            )))
            .await
            .unwrap()
            .status,
        200
    );

    // 2. FastCDC chunked upload across two stateless replicas + cross-repo dedup + 206/416 lazy pull.
    let mut seed = 0x1234_5678_9abc_def0u64;
    let layer: Vec<u8> = (0..320 * 1024)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed as u8
        })
        .collect();
    let d = format!("sha256:{}", sha256_hex(&layer));
    let init = client
        .send(transport::http_client::HttpRequest::post(format!(
            "{base}/models/safetensors/blobs/uploads/"
        )))
        .await
        .unwrap();
    assert_eq!(init.status, 202);
    let loc = init.headers["location"].to_str().unwrap().to_owned();
    let p = loc.strip_prefix("http://127.0.0.1:5000/v2").unwrap_or(&loc);
    // Stream the 320 KiB chunk to replica B, then finalize on replica A!
    let patch = client
        .send(
            transport::http_client::HttpRequest::patch(format!("{base_b}{p}"))
                .header("content-type", "application/octet-stream")
                .unwrap()
                .header("content-range", &format!("0-{}", layer.len() - 1))
                .unwrap()
                .body(layer.clone()),
        )
        .await
        .unwrap();
    assert_eq!(patch.status, 202);
    assert_eq!(
        client
            .send(transport::http_client::HttpRequest::put(format!(
                "{base}{p}?digest={d}"
            )))
            .await
            .unwrap()
            .status,
        201
    );

    let cdc_n = || {
        objs.0
            .lock()
            .unwrap()
            .keys()
            .filter(|(_, k)| k.starts_with("cdc/chunks/"))
            .count()
    };
    let c1 = cdc_n();
    assert!(c1 >= 2);
    let u2 = format!("{base}/models/safetensors-v2/blobs/uploads/?digest={d}");
    assert_eq!(
        client
            .send(transport::http_client::HttpRequest::post(u2).body(layer.clone()))
            .await
            .unwrap()
            .status,
        201
    );
    assert_eq!(cdc_n(), c1);

    let url = format!("{base_b}/models/safetensors/blobs/{d}");
    let part = client
        .send(
            transport::http_client::HttpRequest::get(&url)
                .header("range", "bytes=100000-104095")
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(part.status, 206);
    assert_eq!(part.headers["accept-ranges"], "bytes");
    assert_eq!(
        part.headers["content-range"],
        format!("bytes 100000-104095/{}", layer.len()).as_str()
    );
    assert_eq!(&part.body[..], &layer[100_000..104_096]);

    let hd = client
        .send(
            transport::http_client::HttpRequest::head(&url)
                .header("range", "bytes=0-63")
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(hd.status, 206);
    assert_eq!(hd.headers["accept-ranges"], "bytes");
    assert_eq!(hd.headers["content-length"], "64");
    assert_eq!(
        hd.headers["content-range"],
        format!("bytes 0-63/{}", layer.len()).as_str()
    );
    assert_eq!(
        client
            .send(
                transport::http_client::HttpRequest::get(&url)
                    .header("range", "bytes=9999999-")
                    .unwrap(),
            )
            .await
            .unwrap()
            .status,
        416
    );

    assert!(
        !unused_spool.exists(),
        "stateless gw-registry must never create local spool files during uploads"
    );
    assert!(
        reg_state.list("intent/", None, 128)?.keys.is_empty(),
        "no leaked upload intents"
    );
    gw_b.shutdown().await?;
    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
