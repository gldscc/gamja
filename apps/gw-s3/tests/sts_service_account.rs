#![allow(clippy::unwrap_used, clippy::expect_used)]
use auth::{
    Authority, Config, Mapping, WorkloadOidcConfig, rbac,
    sigv4::{SigV4Credentials, sha256_hex, sign_v4 as auth_sign_v4},
};
use bytes::Bytes;
use contracts::{
    ObjectService, StateCondition, StateMutation, StatePage, StateStore, StateValue,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    security_shield::QuarantinedPrincipal,
    state::RecordVisit,
};
use gamja_gw_s3::{S3GatewayConfig, S3GatewayNode, config::BootstrapSettings};
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, Result};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};
use transport::{
    CatalogServices, MultiplexServices, ObjectServices, ServerConfig, StateServices,
    start_multiplex,
};

const AGENT_TOKEN: &str = "gamja-gw-s3-irsa-e2e-token-32bytes";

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

mod rs256_test_helper {
    use sha2::{Digest, Sha256};
    use std::cmp::Ordering;

    pub const N_B64: &str = "0gfAvmldUuMyvPgbEDPy3LWyy25cXUdBvkJubekItQDjXO0uEjPvxlyyNmF_NadprBCFMWYpJBiTW2zzgX6VzRNG6JfJNJC2vzGlIqU1YUSCuulAku7T9LeXFmRsBVQRwl309hE14PzfOwZgbDun0FD8g0UUTRFQWYxhwD7gVniMr0uwpSY3XtFp1IUvWGErlwf7Mgj0sxcWYsotQxVH05k3AGkJMLdRsrujsBjPXd61TX8GSX4IYIOoQA-5G3AiyLo5msJ_iBH1qa3MstpVQ9PM3-9Hf1sP2cXMUf5fsDwitH2QVMlEr_MQOrRLXUMUp5595gW7MrCsEKVYH8nWWQ";
    pub const E_B64: &str = "AQAB";
    const N_HEX: &str = "d207c0be695d52e332bcf81b1033f2dcb5b2cb6e5c5d4741be426e6de908b500e35ced2e1233efc65cb236617f35a769ac10853166292418935b6cf3817e95cd1346e897c93490b6bf31a522a535614482bae94092eed3f4b79716646c055411c25df4f61135e0fcdf3b06606c3ba7d050fc8345144d1150598c61c03ee056788caf4bb0a526375ed169d4852f58612b9707fb3208f4b3171662ca2d431547d3993700690930b751b2bba3b018cf5ddeb54d7f06497e086083a8400fb91b7022c8ba399ac27f8811f5a9adccb2da5543d3ccdfef477f5b0fd9c5cc51fe5fb03c22b47d9054c944aff3103ab44b5d4314a79e7de605bb32b0ac10a5581fc9d659";
    const D_HEX: &str = "3fe165c94448c336212f8292d0a9cc3b3ef463956c785e7ceb7e4f1214e7b60dd0196a7631c9242b83f41c40292dcb7e837bfed6d888b8d6d4b2e0ff6b2a722b8eaa6982090b78dc6c68901e6a7b42db509bc2e80608a7e4ed960194879a53489782764805520add3e94384b498017796fb86dc0abfd08c0148c730ac2d4fed75c099d8dcbb549abe4e2b9f0c1262c0de3b00dcbad70ad0a9a21e615eb4db84932582b52b63e186bd41141635e4e11197433d9c9b9753c29e1ff9f41563c833241de8b099ca1bdf473e2e999db4ba0b427b62b6000234e344abd394d59e83b4106fc8fa5f9d4983fe1029c254fc3290fdbf06ec295b121bb0d3d4a115c92acd5";

    fn b64url(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        for chunk in input.chunks(3) {
            let b0 = u32::from(chunk[0]);
            let b1 = u32::from(*chunk.get(1).unwrap_or(&0));
            let b2 = u32::from(*chunk.get(2).unwrap_or(&0));
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 63) as usize] as char);
            out.push(TABLE[((n >> 12) & 63) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 63) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 63) as usize] as char);
            }
        }
        out
    }

    fn from_hex_2048(hex: &str) -> [u64; 32] {
        let mut bytes = [0u8; 256];
        for i in 0..256 {
            bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap();
        }
        from_be_2048(&bytes)
    }

    fn from_be_2048(bytes: &[u8; 256]) -> [u64; 32] {
        let mut limbs = [0u64; 32];
        for (i, limb) in limbs.iter_mut().enumerate() {
            let start = 256 - (i + 1) * 8;
            let chunk: [u8; 8] = bytes[start..start + 8].try_into().unwrap();
            *limb = u64::from_be_bytes(chunk);
        }
        limbs
    }

    fn to_be_2048(limbs: &[u64; 32]) -> [u8; 256] {
        let mut bytes = [0u8; 256];
        for (i, limb) in limbs.iter().enumerate() {
            let start = 256 - (i + 1) * 8;
            bytes[start..start + 8].copy_from_slice(&limb.to_be_bytes());
        }
        bytes
    }

    fn cmp_mod(rem: &[u64; 33], m: &[u64; 32]) -> Ordering {
        if rem[32] != 0 {
            return Ordering::Greater;
        }
        for i in (0..32).rev() {
            match rem[i].cmp(&m[i]) {
                Ordering::Equal => continue,
                ord => return ord,
            }
        }
        Ordering::Equal
    }

    fn sub_mod_in_place(rem: &mut [u64; 33], m: &[u64; 32]) {
        let mut borrow = 0u128;
        for i in 0..32 {
            let diff = u128::from(rem[i]).wrapping_sub(u128::from(m[i]) + borrow);
            rem[i] = diff as u64;
            borrow = (diff >> 127) & 1;
        }
        rem[32] = rem[32].wrapping_sub(borrow as u64);
    }

    fn mul_mod(a: &[u64; 32], b: &[u64; 32], m: &[u64; 32]) -> [u64; 32] {
        let mut prod = [0u64; 64];
        for i in 0..32 {
            let mut carry = 0u128;
            for j in 0..32 {
                let cur = u128::from(a[i]) * u128::from(b[j]) + u128::from(prod[i + j]) + carry;
                prod[i + j] = cur as u64;
                carry = cur >> 64;
            }
            prod[i + 32] = carry as u64;
        }
        let mut rem = [0u64; 33];
        for bit in (0..4096).rev() {
            let mut carry = (prod[bit / 64] >> (bit % 64)) & 1;
            for r in &mut rem {
                let next = (*r >> 63) & 1;
                *r = (*r << 1) | carry;
                carry = next;
            }
            if cmp_mod(&rem, m) != Ordering::Less {
                sub_mod_in_place(&mut rem, m);
            }
        }
        rem[..32].try_into().unwrap()
    }

    fn pow_mod(base: &[u64; 32], exp: &[u64; 32], m: &[u64; 32]) -> [u64; 32] {
        let mut acc = [0u64; 32];
        acc[0] = 1;
        let mut cur = *base;
        for limb in exp {
            for bit in 0..64 {
                if (limb >> bit) & 1 == 1 {
                    acc = mul_mod(&acc, &cur, m);
                }
                cur = mul_mod(&cur, &cur, m);
            }
        }
        acc
    }

    pub fn sign_rs256_jwt(claims: &serde_json::Value, kid: &str) -> String {
        let header = serde_json::json!({ "alg": "RS256", "typ": "JWT", "kid": kid });
        let signing_input = format!(
            "{}.{}",
            b64url(header.to_string().as_bytes()),
            b64url(claims.to_string().as_bytes()),
        );
        let digest = Sha256::digest(signing_input.as_bytes());
        const DIGEST_INFO_PREFIX: [u8; 19] = [
            0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
            0x01, 0x05, 0x00, 0x04, 0x20,
        ];
        let mut em = [0xffu8; 256];
        em[0] = 0x00;
        em[1] = 0x01;
        let t_start = 256 - (DIGEST_INFO_PREFIX.len() + digest.len());
        em[t_start - 1] = 0x00;
        em[t_start..t_start + DIGEST_INFO_PREFIX.len()].copy_from_slice(&DIGEST_INFO_PREFIX);
        em[t_start + DIGEST_INFO_PREFIX.len()..].copy_from_slice(&digest);

        let n = from_hex_2048(N_HEX);
        let d = from_hex_2048(D_HEX);
        let sig_limbs = pow_mod(&from_be_2048(&em), &d, &n);
        let sig = to_be_2048(&sig_limbs);
        format!("{signing_input}.{}", b64url(&sig))
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn amz_date_now() -> String {
    let secs = now_secs();
    let sec = secs % 60;
    let rem = secs / 60;
    let min = rem % 60;
    let rem = rem / 60;
    let hour = rem % 24;
    let days = (rem / 24) as i64;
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
    format!("{yr:04}{mo:02}{d:02}T{hour:02}{min:02}{sec:02}Z")
}

fn xml_tag<'a>(xml: &'a str, tag: &str) -> &'a str {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open).unwrap() + open.len();
    let end = xml[start..].find(&close).unwrap() + start;
    &xml[start..end]
}

async fn start_mock_k8s_oidc() -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", listener.local_addr().unwrap());
    let iss_clone = issuer.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = streaming::net::accept_resilient(&listener).await;
            let iss = iss_clone.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let path = req_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (status, body) = match path {
                    "/.well-known/openid-configuration" => (
                        "200 OK",
                        serde_json::json!({
                            "issuer": iss,
                            "jwks_uri": format!("{iss}/openid/v1/jwks"),
                            "response_types_supported": ["id_token"],
                            "subject_types_supported": ["public"],
                            "id_token_signing_alg_values_supported": ["RS256"]
                        })
                        .to_string(),
                    ),
                    "/openid/v1/jwks" => (
                        "200 OK",
                        serde_json::json!({
                            "keys": [{
                                "kty": "RSA",
                                "kid": "k8s-sa-kid-1",
                                "alg": "RS256",
                                "use": "sig",
                                "n": rs256_test_helper::N_B64,
                                "e": rs256_test_helper::E_B64
                            }]
                        })
                        .to_string(),
                    ),
                    _ => ("404 Not Found", "{}".to_owned()),
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            });
        }
    });
    (issuer, task)
}

#[allow(clippy::too_many_arguments)]
async fn send_s3(
    client: &reqwest::Client,
    method: &str,
    s3_addr: SocketAddr,
    path: &str,
    body: &[u8],
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
) -> reqwest::Response {
    let host = s3_addr.to_string();
    let amz_date = amz_date_now();
    let payload_hash = sha256_hex(body);
    let mut headers = vec![
        ("host", host.as_str()),
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date.as_str()),
    ];
    if let Some(tok) = session_token {
        headers.push(("x-amz-security-token", tok));
    }
    let authz = auth_sign_v4(
        SigV4Credentials {
            access_key,
            secret_key,
            region: "us-east-1",
            service: "s3",
        },
        method,
        path,
        "",
        &headers,
        &amz_date,
        &payload_hash,
    );
    let url = format!("http://{host}{path}");
    let req_method = match method {
        "PUT" => reqwest::Method::PUT,
        "GET" => reqwest::Method::GET,
        "DELETE" => reqwest::Method::DELETE,
        other => panic!("unsupported method {other}"),
    };
    let mut req = client
        .request(req_method, url)
        .header("host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("authorization", authz)
        .body(body.to_vec());
    if let Some(tok) = session_token {
        req = req.header("x-amz-security-token", tok);
    }
    req.send().await.unwrap()
}

async fn signed_sts_post(
    client: &reqwest::Client,
    auth_addr: SocketAddr,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    params: &[(&str, &str)],
) -> reqwest::Response {
    let form_body = params
        .iter()
        .map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let host = auth_addr.to_string();
    let amz_date = amz_date_now();
    let payload_hash = sha256_hex(form_body.as_bytes());
    let mut headers = vec![
        ("host", host.as_str()),
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date.as_str()),
    ];
    if let Some(tok) = session_token {
        headers.push(("x-amz-security-token", tok));
    }
    let authz = auth_sign_v4(
        SigV4Credentials {
            access_key,
            secret_key,
            region: "us-east-1",
            service: "sts",
        },
        "POST",
        "/sts",
        "",
        &headers,
        &amz_date,
        &payload_hash,
    );
    let mut req = client
        .post(format!("http://{host}/sts"))
        .header("host", &host)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("authorization", authz)
        .body(form_body);
    if let Some(tok) = session_token {
        req = req.header("x-amz-security-token", tok);
    }
    req.send().await.unwrap()
}

fn pct_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[tokio::test]
async fn gw_s3_k8s_irsa_sts_chaining_and_managed_service_account_e2e() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (k8s_issuer, k8s_task) = start_mock_k8s_oidc().await;

    let user_obj = Arc::new(MemObjects::default());
    let parts_obj = Arc::new(MemObjects::default());
    let s3_state: Arc<dyn StateStore> = Arc::new(MemState::default());
    let id_state: Arc<dyn StateStore> = Arc::new(MemState::default());
    let shield_state: Arc<dyn StateStore> = Arc::new(MemState::default());
    let catalog = Arc::new(MemCatalog(Mutex::new(vec![
        Container {
            kind: ContainerKind::Bucket,
            name: "prod".into(),
            id: "prod".into(),
            dataset: 10,
            revision: 1,
            slot: 0,
            read_only: false,
        },
        Container {
            kind: ContainerKind::Bucket,
            name: "restricted".into(),
            id: "restricted".into(),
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
                .with_namespace("identity", Arc::clone(&id_state))
                .with_namespace("__gamja_shield", Arc::clone(&shield_state)),
        )
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let rbac_settings = rbac::Settings {
        scopes: vec![
            "groups".into(),
            "k8s_namespace".into(),
            "k8s_service_account".into(),
        ],
        default_role: None,
        policy_csv: "\
g, k8s_namespace:prod-apps, role:k8s-prod
g, groups:admins, role:admin
p, role:k8s-prod, buckets, *, *, allow
p, role:k8s-prod, objects, *, *, allow
p, role:k8s-prod, credentials, create, *, allow
p, role:admin, *, *, *, allow
"
        .into(),
    };

    let role_entry = "arn:aws:iam::123456789012:role/k8s-entry";
    let role_hop1 = "arn:aws:iam::123456789012:role/k8s-hop1";
    let role_hop2 = "arn:aws:iam::123456789012:role/k8s-hop2";
    let mut auth_cfg = Config::new("http://127.0.0.1:8080")?;
    auth_cfg.allow_insecure_loopback = true;
    auth_cfg.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("GwS3-Admin-Pass-1234!".into()));
    auth_cfg.rbac = Some(Arc::new(rbac::Policy::new(rbac_settings.clone())?));
    auth_cfg.workload_oidc = vec![WorkloadOidcConfig::new(
        "k8s-prod",
        &k8s_issuer,
        vec!["gamja-sts".into()],
    )];
    auth_cfg.initial_mappings = vec![
        Mapping {
            role_arn: role_entry.into(),
            issuer: k8s_issuer.clone(),
            subjects_any: vec!["system:serviceaccount:prod-apps:s3-worker".into()],
            groups_any: Vec::new(),
            roles_any: Vec::new(),
            allow_any_authenticated: false,
            console_admin: false,
            enabled: true,
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","sts:AssumeRole"],"Resource":"*"}]}"#.into(),
            trusted_principals: Vec::new(),
            external_id: None,
        },
        Mapping {
            role_arn: role_hop1.into(),
            issuer: k8s_issuer.clone(),
            subjects_any: Vec::new(),
            groups_any: Vec::new(),
            roles_any: Vec::new(),
            allow_any_authenticated: false,
            console_admin: false,
            enabled: true,
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","sts:AssumeRole"],"Resource":"arn:aws:s3:::prod/*"}]}"#.into(),
            trusted_principals: vec![role_entry.into()],
            external_id: None,
        },
        Mapping {
            role_arn: role_hop2.into(),
            issuer: k8s_issuer.clone(),
            subjects_any: Vec::new(),
            groups_any: Vec::new(),
            roles_any: Vec::new(),
            allow_any_authenticated: false,
            console_admin: false,
            enabled: true,
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}"#.into(),
            trusted_principals: vec![role_hop1.into()],
            external_id: None,
        },
    ];

    let sts_authority = Authority::new(Arc::clone(&id_state), auth_cfg).await?;
    let auth_server = Arc::clone(&sts_authority)
        .serve("127.0.0.1:0".parse().unwrap())
        .await?;
    let auth_addr = auth_server.local_addr();

    let mut gw_cfg = S3GatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: None,
        work_directory: dir.path().join("spool"),
        use_identity_authority: true,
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
    gw_cfg.auth.public_origin = "http://127.0.0.1:9000".into();
    gw_cfg.auth.allow_insecure_loopback = true;
    gw_cfg.auth.rbac = Some(rbac_settings);

    let gw = S3GatewayNode::start(gw_cfg).await?;
    let s3_addr = gw.s3_addr();
    let client = reqwest::Client::new();

    // 1. K8s Projected SA JWT -> STS AssumeRoleWithWebIdentity (+ narrowing Policy) -> GJAS... -> gw-s3.
    let now = now_secs();
    let k8s_jwt = rs256_test_helper::sign_rs256_jwt(
        &serde_json::json!({
            "iss": k8s_issuer,
            "sub": "system:serviceaccount:prod-apps:s3-worker",
            "aud": ["gamja-sts"],
            "iat": now.saturating_sub(5),
            "nbf": now.saturating_sub(5),
            "exp": now + 3600,
            "kubernetes.io": {
                "namespace": "prod-apps",
                "serviceaccount": { "name": "s3-worker", "uid": "sa-1" },
                "pod": { "name": "s3-worker-0", "uid": "pod-1" }
            }
        }),
        "k8s-sa-kid-1",
    );
    let session_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject","sts:AssumeRole"],"Resource":["arn:aws:s3:::prod/irsa/*","arn:aws:iam::123456789012:role/k8s-hop1"]}]}"#;
    let sts_form = [
        ("Action", "AssumeRoleWithWebIdentity"),
        ("Version", "2011-06-15"),
        ("RoleArn", role_entry),
        ("RoleSessionName", "k8s-s3-session"),
        ("DurationSeconds", "1800"),
        ("WebIdentityToken", &k8s_jwt),
        ("Policy", session_policy),
    ]
    .iter()
    .map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v)))
    .collect::<Vec<_>>()
    .join("&");
    let sts_resp = client
        .post(format!("http://{auth_addr}/sts"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(sts_form)
        .send()
        .await
        .unwrap();
    assert_eq!(sts_resp.status(), 200);
    let sts_xml = sts_resp.text().await.unwrap();
    let ak0 = xml_tag(&sts_xml, "AccessKeyId").to_owned();
    let sk0 = xml_tag(&sts_xml, "SecretAccessKey").to_owned();
    let tok0 = xml_tag(&sts_xml, "SessionToken").to_owned();
    assert!(ak0.starts_with("GJAS"));

    let put_ok = send_s3(
        &client,
        "PUT",
        s3_addr,
        "/prod/irsa/hello.txt",
        b"irsa-payload",
        &ak0,
        &sk0,
        Some(&tok0),
    )
    .await;
    assert_eq!(put_ok.status(), 200);

    let get_ok = send_s3(
        &client,
        "GET",
        s3_addr,
        "/prod/irsa/hello.txt",
        b"",
        &ak0,
        &sk0,
        Some(&tok0),
    )
    .await;
    assert_eq!(get_ok.status(), 200);
    assert_eq!(get_ok.bytes().await.unwrap().as_ref(), b"irsa-payload");

    // Session policy narrowed out /restricted/* and /prod/other/* -> must deny (403).
    let put_denied_prefix = send_s3(
        &client,
        "PUT",
        s3_addr,
        "/prod/other/nope.txt",
        b"x",
        &ak0,
        &sk0,
        Some(&tok0),
    )
    .await;
    assert_eq!(put_denied_prefix.status(), 403);

    // AssumeRole hop1 with further narrowed session policy (GetObject only on prod/irsa/*).
    let hop1_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::prod/irsa/*"}]}"#;
    let hop1_resp = signed_sts_post(
        &client,
        auth_addr,
        &ak0,
        &sk0,
        Some(&tok0),
        &[
            ("Action", "AssumeRole"),
            ("Version", "2011-06-15"),
            ("RoleArn", role_hop1),
            ("RoleSessionName", "hop1-ro"),
            ("DurationSeconds", "900"),
            ("Policy", hop1_policy),
        ],
    )
    .await;
    assert_eq!(hop1_resp.status(), 200);
    let hop1_xml = hop1_resp.text().await.unwrap();
    let ak1 = xml_tag(&hop1_xml, "AccessKeyId").to_owned();
    let sk1 = xml_tag(&hop1_xml, "SecretAccessKey").to_owned();
    let tok1 = xml_tag(&hop1_xml, "SessionToken").to_owned();

    let hop1_get = send_s3(
        &client,
        "GET",
        s3_addr,
        "/prod/irsa/hello.txt",
        b"",
        &ak1,
        &sk1,
        Some(&tok1),
    )
    .await;
    assert_eq!(hop1_get.status(), 200);

    // PutObject denied by hop1 session policy (even though role_hop1 mapping allows PutObject).
    let hop1_put_denied = send_s3(
        &client,
        "PUT",
        s3_addr,
        "/prod/irsa/blocked.txt",
        b"blocked",
        &ak1,
        &sk1,
        Some(&tok1),
    )
    .await;
    assert_eq!(hop1_put_denied.status(), 403);

    // AssumeRole chaining beyond chain_depth >= 1 must be rejected.
    let hop2_denied = signed_sts_post(
        &client,
        auth_addr,
        &ak1,
        &sk1,
        Some(&tok1),
        &[
            ("Action", "AssumeRole"),
            ("Version", "2011-06-15"),
            ("RoleArn", role_hop2),
            ("RoleSessionName", "hop2-denied"),
        ],
    )
    .await;
    assert_eq!(hop2_denied.status(), 403);

    // 2. Managed Service Account (GJSA...) -> SigV4 S3 + quarantine + PATCH/DELETE denial.
    let origin = "http://127.0.0.1:8080";
    let login = client
        .post(format!("http://{auth_addr}/auth/local/login"))
        .header("Origin", origin)
        .header("content-type", "application/json")
        .body(
            serde_json::to_vec(&serde_json::json!({
                "username": "admin",
                "password": "GwS3-Admin-Pass-1234!"
            }))
            .unwrap(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(login.status(), 200);
    let cookie = login.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let login_bytes = login.bytes().await.unwrap();
    let login_val: serde_json::Value = serde_json::from_slice(&login_bytes).unwrap();
    let csrf = login_val["csrf_token"].as_str().unwrap().to_owned();

    async fn create_managed_sa(
        client: &reqwest::Client,
        auth_addr: SocketAddr,
        origin: &str,
        cookie: &str,
        csrf: &str,
        name: &str,
    ) -> (String, String) {
        let resp = client
            .post(format!("http://{auth_addr}/auth/service-accounts"))
            .header("Cookie", cookie)
            .header("Origin", origin)
            .header("X-CSRF-Token", csrf)
            .header("content-type", "application/json")
            .body(
                serde_json::to_vec(&serde_json::json!({
                    "name": name,
                    "description": "gw-s3 e2e sa",
                    "policy_json": r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject"],"Resource":"arn:aws:s3:::prod/sa/*"}]}"#
                }))
                .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201);
        let body = resp.bytes().await.unwrap();
        let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
        (
            v["access_key"].as_str().unwrap().to_owned(),
            v["secret_access_key"].as_str().unwrap().to_owned(),
        )
    }
    let (sa_patch_ak, sa_patch_sk) =
        create_managed_sa(&client, auth_addr, origin, &cookie, &csrf, "s3-sa-patch").await;
    let (sa_del_ak, sa_del_sk) =
        create_managed_sa(&client, auth_addr, origin, &cookie, &csrf, "s3-sa-del").await;
    assert!(sa_patch_ak.starts_with("GJSA"));
    assert!(sa_del_ak.starts_with("GJSA"));

    for (ak, sk, key) in [
        (&sa_patch_ak, &sa_patch_sk, "/prod/sa/patch.txt"),
        (&sa_del_ak, &sa_del_sk, "/prod/sa/del.txt"),
    ] {
        let put_sa = send_s3(&client, "PUT", s3_addr, key, b"sa-body", ak, sk, None).await;
        assert_eq!(put_sa.status(), 200);
        let get_sa = send_s3(&client, "GET", s3_addr, key, b"", ak, sk, None).await;
        assert_eq!(get_sa.status(), 200);
    }

    // Out-of-policy bucket denied for GJSA.
    let sa_forbidden = send_s3(
        &client,
        "PUT",
        s3_addr,
        "/restricted/secret.txt",
        b"nope",
        &sa_patch_ak,
        &sa_patch_sk,
        None,
    )
    .await;
    assert_eq!(sa_forbidden.status(), 403);

    // Quarantine sa_patch_ak via __gamja_shield state -> sync_quarantine_from_agent blocks writes!
    let q_rec = vec![QuarantinedPrincipal {
        principal_id: sa_patch_ak.clone(),
        reason: "e2e quarantine".into(),
        incident_id: "inc-s3-1".into(),
        worm_lock_id: None,
        quarantined_at_ms: now * 1000,
        quarantined_by: "admin".into(),
    }];
    shield_state.save("quarantine_list", &serde_json::to_vec(&q_rec).unwrap())?;
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let sa_quar_put = send_s3(
        &client,
        "PUT",
        s3_addr,
        "/prod/sa/quar.txt",
        b"q",
        &sa_patch_ak,
        &sa_patch_sk,
        None,
    )
    .await;
    assert_eq!(sa_quar_put.status(), 403);

    // Clear quarantine -> writes succeed again.
    shield_state.save("quarantine_list", b"[]")?;
    tokio::time::sleep(Duration::from_millis(2300)).await;
    let sa_unquar_put = send_s3(
        &client,
        "PUT",
        s3_addr,
        "/prod/sa/unquar.txt",
        b"ok",
        &sa_patch_ak,
        &sa_patch_sk,
        None,
    )
    .await;
    assert_eq!(sa_unquar_put.status(), 200);

    // PATCH disable sa_patch_ak & DELETE sa_del_ak -> immediate rejection on Authority & after cache TTL on gw-s3.
    let patch_resp = client
        .patch(format!(
            "http://{auth_addr}/auth/service-accounts/{sa_patch_ak}"
        ))
        .header("Cookie", &cookie)
        .header("Origin", origin)
        .header("X-CSRF-Token", &csrf)
        .header("content-type", "application/json")
        .body(serde_json::to_vec(&serde_json::json!({ "disabled": true })).unwrap())
        .send()
        .await
        .unwrap();
    assert_eq!(patch_resp.status(), 200);
    assert!(sts_authority.signing_session(&sa_patch_ak).await?.is_none());

    let del_resp = client
        .delete(format!(
            "http://{auth_addr}/auth/service-accounts/{sa_del_ak}"
        ))
        .header("Cookie", &cookie)
        .header("Origin", origin)
        .header("X-CSRF-Token", &csrf)
        .send()
        .await
        .unwrap();
    assert_eq!(del_resp.status(), 204);
    assert!(sts_authority.signing_session(&sa_del_ak).await?.is_none());

    // Wait past S3GatewayNode's 5s STS session cache TTL -> gw-s3 rejects both revoked/disabled keys.
    tokio::time::sleep(Duration::from_millis(5200)).await;
    let sa_disabled = send_s3(
        &client,
        "GET",
        s3_addr,
        "/prod/sa/patch.txt",
        b"",
        &sa_patch_ak,
        &sa_patch_sk,
        None,
    )
    .await;
    assert_eq!(sa_disabled.status(), 403);

    let sa_deleted = send_s3(
        &client,
        "GET",
        s3_addr,
        "/prod/sa/del.txt",
        b"",
        &sa_del_ak,
        &sa_del_sk,
        None,
    )
    .await;
    assert_eq!(sa_deleted.status(), 403);

    k8s_task.abort();
    auth_server.shutdown().await?;
    sts_authority.quiesce(Duration::from_secs(2)).await?;
    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
