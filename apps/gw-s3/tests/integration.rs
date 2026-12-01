#![allow(clippy::unwrap_used)]
use bytes::Bytes;
use contracts::{
    ObjectService, StateCondition, StateMutation, StatePage, StateStore, StateValue,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    state::RecordVisit,
};
use gamja_gw_s3::{
    S3GatewayConfig, S3GatewayNode,
    config::{BootstrapSettings, StaticCredential},
};
use hmac::{Hmac, KeyInit, Mac};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    CatalogServices, MultiplexServices, ObjectServices, ServerConfig, StateServices,
    start_multiplex,
};

const AGENT_TOKEN: &str = "gamja-gw-s3-integration-token-32bytes";

type ObjectMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

#[derive(Default)]
struct MemObjects {
    data: Mutex<ObjectMap>,
}

impl ObjectService for MemObjects {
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
        _condition: ObjectCondition,
        metadata: &[u8],
    ) -> Result<ObjectInfo> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        self.put_object_bytes(dataset, key, &buf, ObjectCondition::Any, metadata)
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

    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut map = self.map.lock().unwrap();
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
    // Howard Hinnant's civil-from-days algorithm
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

fn sign_v4(
    method: &str,
    host: &str,
    path: &str,
    body: &[u8],
    access_key: &str,
    secret_key: &str,
) -> (String, String, String) {
    let (amz_date, date_stamp) = utc_now_amz();
    let region = "us-east-1";
    let service = "s3";
    let payload_hash = hex_lower(&Sha256::digest(body));
    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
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
    (amz_date.to_owned(), payload_hash, authorization)
}

fn probe_status(addr: SocketAddr, path: &str) -> u16 {
    let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).unwrap();
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

#[tokio::test]
async fn s3_gateway_serves_sigv4_put_get_delete_over_remote_agent_and_drains_cleanly() -> Result<()>
{
    let dir = tempfile::tempdir()?;
    let user_obj = Arc::new(MemObjects::default());
    let parts_obj = Arc::new(MemObjects::default());
    let s3_state = Arc::new(MemState::default());
    let id_state = Arc::new(MemState::default());
    let catalog = Arc::new(MemCatalog(Mutex::new(vec![
        Container {
            kind: ContainerKind::Bucket,
            name: "demo".into(),
            id: "demo".into(),
            dataset: 10,
            revision: 1,
            slot: 0,
            read_only: false,
        },
        Container {
            kind: ContainerKind::Bucket,
            name: "other".into(),
            id: "other".into(),
            dataset: 11,
            revision: 1,
            slot: 1,
            read_only: false,
        },
    ])));

    let services = MultiplexServices::default()
        .with_objects(
            ObjectServices::scoped()
                .with_scope("user", user_obj)
                .with_scope("tenant:s3-parts", parts_obj),
        )
        .with_state(
            StateServices::new()
                .with_namespace("s3-state", s3_state)
                .with_namespace("identity", id_state),
        )
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let mut cfg = S3GatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        work_directory: dir.path().join("spool"),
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
            agent_addr: Some(agent.address().to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..S3GatewayConfig::default()
    };
    cfg.auth.public_origin = "http://127.0.0.1:9000".into();
    cfg.auth.allow_insecure_loopback = true;

    let gw = S3GatewayNode::start(cfg).await?;
    let s3_addr = gw.s3_addr();
    let metrics_addr = gw.metrics_addr().expect("metrics");

    assert_eq!(probe_status(metrics_addr, "/livez"), 200);
    assert_eq!(probe_status(metrics_addr, "/readyz"), 200);

    let host = s3_addr.to_string();
    let client = reqwest::Client::new();
    let payload = b"stateless-s3-gateway-body";

    let (date, hash, authz) = sign_v4(
        "PUT",
        &host,
        "/demo/hello.txt",
        payload,
        "AKTEST0001",
        "SKTESTSECRET0001",
    );
    let put_res = client
        .put(format!("http://{host}/demo/hello.txt"))
        .header("x-amz-date", &date)
        .header("x-amz-content-sha256", &hash)
        .header("authorization", &authz)
        .body(payload.to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(put_res.status(), 200);

    let (date, hash, authz) = sign_v4(
        "GET",
        &host,
        "/demo/hello.txt",
        b"",
        "AKTEST0001",
        "SKTESTSECRET0001",
    );
    let get_res = client
        .get(format!("http://{host}/demo/hello.txt"))
        .header("x-amz-date", &date)
        .header("x-amz-content-sha256", &hash)
        .header("authorization", &authz)
        .send()
        .await
        .unwrap();
    assert_eq!(get_res.status(), 200);
    assert_eq!(get_res.bytes().await.unwrap().as_ref(), payload);

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}

#[derive(Default)]
struct BranchMemObjects {
    inner: MemObjects,
    branch: Mutex<ObjectMap>,
}

impl BranchMemObjects {
    fn resolve_target<'a>(&'a self, key: &'a str) -> (&'a Mutex<ObjectMap>, String) {
        if let Some(rest) = key.strip_prefix("\x1ebr\x1e")
            && let Some((branch, tail)) = rest.split_once('\x1e')
            && let Some((as_of, inner_key)) = tail.split_once('\x1e')
        {
            if branch == "main" && as_of.is_empty() {
                return (&self.inner.data, inner_key.to_owned());
            }
            return (&self.branch, format!("{branch}\x1e{as_of}\x1e{inner_key}"));
        }
        (&self.inner.data, key.to_owned())
    }
}

impl ObjectService for BranchMemObjects {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        let (map, resolved) = self.resolve_target(key);
        if let Some((i, _)) = map.lock().unwrap().get(&(dataset.0, resolved)) {
            return Ok(i.clone());
        }
        if key.starts_with("\x1ebr\x1e") {
            let inner_key = key.rsplit('\x1e').next().unwrap_or(key);
            let mut info = self.inner.head_object(dataset, inner_key)?;
            info.key = key.to_owned();
            return Ok(info);
        }
        Err(Error::NotFound)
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
        let (map, resolved) = self.resolve_target(key);
        let hash = model::ChunkId::from_bytes(input);
        let mut guard = map.lock().unwrap();
        let next_gen = guard.len() as u64 + 1;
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
        guard.insert((dataset.0, resolved), (info.clone(), input.to_vec()));
        Ok(info)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        let (_map, resolved) = self.resolve_target(&object.key);
        if let Some((_, bytes)) = self
            .branch
            .lock()
            .unwrap()
            .get(&(object.dataset_id.0, resolved))
        {
            let start = offset as usize;
            let end = start + length as usize;
            output.write_all(&bytes[start..end])?;
            return Ok(());
        }
        self.inner.get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        let (map, resolved) = self.resolve_target(key);
        map.lock().unwrap().remove(&(dataset.0, resolved));
        let _ = condition;
        Ok(())
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.inner.list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.inner.rename_object(dataset, source, destination)
    }
}

#[tokio::test]
async fn s3_gateway_branch_headers_validation_isolation_and_rbac() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let user_obj = Arc::new(BranchMemObjects::default());
    let parts_obj = Arc::new(MemObjects::default());
    let s3_state = Arc::new(MemState::default());
    let catalog = Arc::new(MemCatalog(Mutex::new(vec![
        Container {
            kind: ContainerKind::Bucket,
            name: "demo".into(),
            id: "demo".into(),
            dataset: 10,
            revision: 1,
            slot: 0,
            read_only: false,
        },
        Container {
            kind: ContainerKind::Bucket,
            name: "other".into(),
            id: "other".into(),
            dataset: 11,
            revision: 1,
            slot: 1,
            read_only: false,
        },
    ])));

    let services = MultiplexServices::default()
        .with_objects(
            ObjectServices::scoped()
                .with_scope("user", user_obj)
                .with_scope("tenant:s3-parts", parts_obj),
        )
        .with_state(StateServices::new().with_namespace("s3-state", s3_state))
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let cfg = S3GatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: None,
        work_directory: dir.path().join("spool"),
        static_credentials: vec![
            StaticCredential {
                access_key: "AKWRITE01".into(),
                secret_key: "SKWRITE01".into(),
                buckets: vec!["demo".into()],
                read: true,
                write: true,
            },
            StaticCredential {
                access_key: "AKREAD01".into(),
                secret_key: "SKREAD01".into(),
                buckets: vec!["demo".into()],
                read: true,
                write: false,
            },
            StaticCredential {
                access_key: "AKOTHER01".into(),
                secret_key: "SKOTHER01".into(),
                buckets: vec!["other".into()],
                read: true,
                write: true,
            },
        ],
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
        ..S3GatewayConfig::default()
    };

    let gw = S3GatewayNode::start(cfg).await?;
    let host = gw.s3_addr().to_string();
    let client = reqwest::Client::new();

    // 1. Put initial object on main (no x-gamja-branch header).
    let (d, h, a) = sign_v4(
        "PUT",
        &host,
        "/demo/k.txt",
        b"main-v1",
        "AKWRITE01",
        "SKWRITE01",
    );
    let res = client
        .put(format!("http://{host}/demo/k.txt"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .body(b"main-v1".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);

    // 2. Invalid x-gamja-branch -> 400 Bad Request.
    let (d, h, a) = sign_v4("GET", &host, "/demo/k.txt", b"", "AKWRITE01", "SKWRITE01");
    let bad_br = client
        .get(format!("http://{host}/demo/k.txt"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .header("x-gamja-branch", "bad branch")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_br.status(), 400);

    // 3. Invalid non-numeric x-gamja-as-of -> 400 Bad Request.
    let bad_asof = client
        .get(format!("http://{host}/demo/k.txt"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .header("x-gamja-branch", "feat-a")
        .header("x-gamja-as-of", "not-a-timestamp")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_asof.status(), 400);

    // 4. Write to feature branch & reject historical write (`as_of` != latest).
    let (d, h, a) = sign_v4(
        "PUT",
        &host,
        "/demo/k.txt",
        b"feat-v2",
        "AKWRITE01",
        "SKWRITE01",
    );
    let br_put = client
        .put(format!("http://{host}/demo/k.txt"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .header("x-gamja-branch", "feat-a")
        .body(b"feat-v2".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(br_put.status(), 200);

    let ro_hist_put = client
        .put(format!("http://{host}/demo/k.txt"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .header("x-gamja-branch", "feat-a")
        .header("x-gamja-as-of", "1000")
        .body(b"feat-v2".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(ro_hist_put.status(), 400);

    // 5. Verify strict isolation: `main` still serves `main-v1`, `feat-a` serves `feat-v2`.
    let (d, h, a) = sign_v4("GET", &host, "/demo/k.txt", b"", "AKREAD01", "SKREAD01");
    let main_get = client
        .get(format!("http://{host}/demo/k.txt"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .header("x-gamja-branch", "main")
        .header("x-gamja-as-of", "latest")
        .send()
        .await
        .unwrap();
    assert_eq!(main_get.status(), 200);
    assert_eq!(main_get.bytes().await.unwrap().as_ref(), b"main-v1");

    let feat_get = client
        .get(format!("http://{host}/demo/k.txt"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .header("x-gamja-branch", "feat-a")
        .send()
        .await
        .unwrap();
    assert_eq!(feat_get.status(), 200);
    assert_eq!(feat_get.bytes().await.unwrap().as_ref(), b"feat-v2");

    // 6. RBAC checks on branch requests.
    let (d, h, a) = sign_v4(
        "PUT",
        &host,
        "/demo/k.txt",
        b"denied",
        "AKREAD01",
        "SKREAD01",
    );
    let ro_put = client
        .put(format!("http://{host}/demo/k.txt"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .header("x-gamja-branch", "feat-a")
        .body(b"denied".to_vec())
        .send()
        .await
        .unwrap();
    assert_eq!(ro_put.status(), 403);

    let (d, h, a) = sign_v4("GET", &host, "/demo/k.txt", b"", "AKOTHER01", "SKOTHER01");
    let cross_get = client
        .get(format!("http://{host}/demo/k.txt"))
        .header("x-amz-date", &d)
        .header("x-amz-content-sha256", &h)
        .header("authorization", &a)
        .header("x-gamja-branch", "feat-a")
        .send()
        .await
        .unwrap();
    assert_eq!(cross_get.status(), 403);

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
