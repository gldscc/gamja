#![allow(clippy::unwrap_used, clippy::expect_used)]
use auth::{
    Authority, Config, Mapping, WorkloadOidcConfig, rbac,
    sigv4::{SigV4Credentials, sha256_hex, sign_v4 as auth_sign_v4},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use bytes::Bytes;
use contracts::{
    StateCondition, StateMutation, StatePage, StateStore, StateValue,
    security_shield::QuarantinedPrincipal,
    table::{
        AbortTransactReq, AttributeType, BatchGetReq, BatchGetResp, BatchWriteReq, BatchWriteResp,
        CommitTransactReq, CompactVectorsReq, CompactVectorsResp, DeleteItemReq, DeleteItemResp,
        DistanceMetric, GetItemReq, GetItemResp, Item, KeyAttribute, KeySchema,
        PartitionDirectorySnapshot, PartitionId, PartitionRange, PrepareTransactReq,
        PrepareTransactResp, ProvisionedThroughput, PutItemReq, PutItemResp, QuantizationKind,
        QueryReq, QueryResp, ScanReq, ScanResp, TableId, TableKey, TableMetricsSnapshot, TablePort,
        TableSchema, TransactWriteReq, TransactWriteResp, UpdateItemReq, UpdateItemResp,
        VectorIndexSpec, VectorQueryReq, VectorQueryResp, VectorSearchHit, VectorSearchPort,
    },
};
use gamja_gw_table::{
    TableGatewayConfig,
    admission::TableAdmissionController,
    auth_sigv4::SigV4Verifier,
    coordinator_2pc::PartitionExecutor,
    error::{DynamoError, DynamoErrorCode},
    gateway::{GatewayApp, serve_http},
    mapper::TableControlPlane,
    vector_http::VectorGatewayBackend,
};
use model::{Error, Result};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    cmp::Ordering,
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
use transport::{
    CreateTableReply, CreateTableRequest, DeleteTableReply, DescribeTableReply, ListTablesReply,
    ListTablesRequest,
};

#[derive(Default)]
struct MemState(Mutex<BTreeMap<String, Vec<u8>>>);

impl StateStore for MemState {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        Ok(self.0.lock().unwrap().get(key).cloned().map(Bytes::from))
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
        let g = self.0.lock().unwrap();
        let mut keys = Vec::new();
        for k in g.keys() {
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
        let mut g = self.0.lock().unwrap();
        for c in changes {
            match &c.condition {
                StateCondition::Missing if g.contains_key(&c.key) => {
                    return Err(Error::Conflict("exists".into()));
                }
                StateCondition::Revision(rev) => {
                    let cur = g.get(&c.key).ok_or(Error::Conflict("missing".into()))?;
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
                    g.insert(c.key.clone(), v.clone());
                }
                None => {
                    g.remove(&c.key);
                }
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct MockPartition {
    rows: Mutex<BTreeMap<(TableId, Vec<u8>), Item>>,
}

impl TablePort for MockPartition {
    fn put_item(&self, req: &PutItemReq) -> Result<PutItemResp> {
        let mut g = self.rows.lock().unwrap();
        let pk = req
            .item
            .get("pk")
            .unwrap()
            .as_key_scalar(AttributeType::String)?;
        let sk = req
            .item
            .get("sk")
            .map(|v| v.as_key_scalar(AttributeType::Number))
            .transpose()?;
        let kbytes = TableKey { pk, sk }.encode_composite_key()?;
        let old = g.insert((req.table_id, kbytes), req.item.clone());
        Ok(PutItemResp { attributes: old })
    }

    fn get_item(&self, req: &GetItemReq) -> Result<GetItemResp> {
        let g = self.rows.lock().unwrap();
        let kbytes = req.key.encode_composite_key()?;
        Ok(GetItemResp {
            item: g.get(&(req.table_id, kbytes)).cloned(),
        })
    }

    fn update_item(&self, _req: &UpdateItemReq) -> Result<UpdateItemResp> {
        Ok(UpdateItemResp { attributes: None })
    }

    fn delete_item(&self, req: &DeleteItemReq) -> Result<DeleteItemResp> {
        let mut g = self.rows.lock().unwrap();
        let kbytes = req.key.encode_composite_key()?;
        Ok(DeleteItemResp {
            attributes: g.remove(&(req.table_id, kbytes)),
        })
    }

    fn query(&self, _req: &QueryReq) -> Result<QueryResp> {
        Ok(QueryResp {
            items: Vec::new(),
            last_evaluated_key: None,
            scanned_count: 0,
        })
    }

    fn scan(&self, _req: &ScanReq) -> Result<ScanResp> {
        Ok(ScanResp {
            items: Vec::new(),
            last_evaluated_key: None,
            scanned_count: 0,
        })
    }

    fn batch_get(&self, _req: &BatchGetReq) -> Result<BatchGetResp> {
        Ok(BatchGetResp { tables: Vec::new() })
    }

    fn batch_write(&self, _req: &BatchWriteReq) -> Result<BatchWriteResp> {
        Ok(BatchWriteResp {
            unprocessed: Vec::new(),
        })
    }

    fn transact_write(&self, _req: &TransactWriteReq) -> Result<TransactWriteResp> {
        Ok(TransactWriteResp { committed_at_ms: 1 })
    }

    fn prepare_transact_item(&self, _req: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Ok(PrepareTransactResp { prepared: true })
    }

    fn commit_transact(&self, _req: &CommitTransactReq) -> Result<()> {
        Ok(())
    }

    fn abort_transact(&self, _req: &AbortTransactReq) -> Result<()> {
        Ok(())
    }

    fn table_metrics(&self, table_id: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot {
            table_id,
            ..Default::default()
        })
    }
}

impl VectorSearchPort for MockPartition {
    fn vector_query(&self, req: &VectorQueryReq) -> Result<VectorQueryResp> {
        let g = self.rows.lock().unwrap();
        let mut hits = Vec::new();
        for ((tid, _), item) in &*g {
            if *tid != req.table_id {
                continue;
            }
            let pk = item
                .get("pk")
                .unwrap()
                .as_key_scalar(AttributeType::String)?;
            let sk = item
                .get("sk")
                .map(|v| v.as_key_scalar(AttributeType::Number))
                .transpose()?;
            hits.push(VectorSearchHit {
                key: TableKey { pk, sk },
                item: Some(item.clone()),
                score: 0.99,
            });
            if hits.len() >= req.top_k {
                break;
            }
        }
        Ok(VectorQueryResp {
            hits,
            probed_lists: 1,
        })
    }

    fn compact_vectors(&self, _req: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }
}

struct MockTableCluster {
    schemas: Mutex<BTreeMap<String, TableSchema>>,
    dirs: Mutex<BTreeMap<TableId, PartitionDirectorySnapshot>>,
    port: Arc<MockPartition>,
}

impl MockTableCluster {
    fn with_tables(list: Vec<TableSchema>) -> Arc<Self> {
        let mut schemas = BTreeMap::new();
        let mut dirs = BTreeMap::new();
        for schema in list {
            let dir = PartitionDirectorySnapshot {
                table_id: schema.id,
                epoch: 1,
                partitions: vec![PartitionRange {
                    id: PartitionId(1),
                    table_id: schema.id,
                    start_key: Vec::new(),
                    end_key: None,
                    group_id: contracts::replication::ReplicaGroupId([1; 16]),
                    epoch: 1,
                }],
            };
            dirs.insert(schema.id, dir);
            schemas.insert(schema.name.clone(), schema);
        }
        Arc::new(Self {
            schemas: Mutex::new(schemas),
            dirs: Mutex::new(dirs),
            port: Arc::new(MockPartition::default()),
        })
    }
}

impl TableControlPlane for MockTableCluster {
    fn create_table(
        &self,
        _req: &CreateTableRequest,
    ) -> std::result::Result<CreateTableReply, DynamoError> {
        Err(DynamoError::validation("not used"))
    }

    fn describe_table(
        &self,
        table_name: &str,
    ) -> std::result::Result<DescribeTableReply, DynamoError> {
        let schema = self
            .schemas
            .lock()
            .unwrap()
            .get(table_name)
            .cloned()
            .ok_or_else(|| DynamoError::not_found("table not found"))?;
        let directory = self.dirs.lock().unwrap().get(&schema.id).cloned().unwrap();
        Ok(DescribeTableReply { schema, directory })
    }

    fn list_tables(
        &self,
        _req: &ListTablesRequest,
    ) -> std::result::Result<ListTablesReply, DynamoError> {
        Ok(ListTablesReply {
            tables: self.schemas.lock().unwrap().values().cloned().collect(),
            last_evaluated_table_name: None,
        })
    }

    fn delete_table(
        &self,
        _table_name: &str,
    ) -> std::result::Result<DeleteTableReply, DynamoError> {
        Err(DynamoError::validation("not used"))
    }
}

impl PartitionExecutor for MockTableCluster {
    fn resolve_schema(
        &self,
        table_name: &str,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        self.schemas
            .lock()
            .unwrap()
            .get(table_name)
            .cloned()
            .map(Arc::new)
            .ok_or_else(|| DynamoError::not_found("table not found"))
    }

    fn resolve_schema_by_id(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<TableSchema>, DynamoError> {
        self.schemas
            .lock()
            .unwrap()
            .values()
            .find(|s| s.id == table_id)
            .cloned()
            .map(Arc::new)
            .ok_or_else(|| DynamoError::not_found("table not found"))
    }

    fn directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.dirs
            .lock()
            .unwrap()
            .get(&table_id)
            .cloned()
            .map(Arc::new)
            .ok_or_else(|| DynamoError::not_found("dir not found"))
    }

    fn refresh_directory(
        &self,
        table_id: TableId,
    ) -> std::result::Result<Arc<PartitionDirectorySnapshot>, DynamoError> {
        self.directory(table_id)
    }

    fn route_key(
        &self,
        table_id: TableId,
        _pk_bytes: &[u8],
    ) -> std::result::Result<PartitionRange, DynamoError> {
        Ok(self.directory(table_id)?.partitions[0].clone())
    }

    fn port_for_partition(
        &self,
        _table_id: TableId,
        _partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        Ok(self.port.clone())
    }

    fn primary_port(&self) -> std::result::Result<Arc<dyn TablePort>, DynamoError> {
        Ok(self.port.clone())
    }
}

impl VectorGatewayBackend for MockTableCluster {
    fn vector_port_for_partition(
        &self,
        _table_id: TableId,
        _partition_id: PartitionId,
    ) -> std::result::Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Ok(self.port.clone())
    }

    fn primary_vector_port(&self) -> std::result::Result<Arc<dyn VectorSearchPort>, DynamoError> {
        Ok(self.port.clone())
    }

    fn compact_vectors_cluster(
        &self,
        _req: &CompactVectorsReq,
    ) -> std::result::Result<CompactVectorsResp, DynamoError> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }
}

mod rs256_test_helper {
    use super::*;

    pub const N_B64: &str = "0gfAvmldUuMyvPgbEDPy3LWyy25cXUdBvkJubekItQDjXO0uEjPvxlyyNmF_NadprBCFMWYpJBiTW2zzgX6VzRNG6JfJNJC2vzGlIqU1YUSCuulAku7T9LeXFmRsBVQRwl309hE14PzfOwZgbDun0FD8g0UUTRFQWYxhwD7gVniMr0uwpSY3XtFp1IUvWGErlwf7Mgj0sxcWYsotQxVH05k3AGkJMLdRsrujsBjPXd61TX8GSX4IYIOoQA-5G3AiyLo5msJ_iBH1qa3MstpVQ9PM3-9Hf1sP2cXMUf5fsDwitH2QVMlEr_MQOrRLXUMUp5595gW7MrCsEKVYH8nWWQ";
    pub const E_B64: &str = "AQAB";
    const N_HEX: &str = "d207c0be695d52e332bcf81b1033f2dcb5b2cb6e5c5d4741be426e6de908b500e35ced2e1233efc65cb236617f35a769ac10853166292418935b6cf3817e95cd1346e897c93490b6bf31a522a535614482bae94092eed3f4b79716646c055411c25df4f61135e0fcdf3b06606c3ba7d050fc8345144d1150598c61c03ee056788caf4bb0a526375ed169d4852f58612b9707fb3208f4b3171662ca2d431547d3993700690930b751b2bba3b018cf5ddeb54d7f06497e086083a8400fb91b7022c8ba399ac27f8811f5a9adccb2da5543d3ccdfef477f5b0fd9c5cc51fe5fb03c22b47d9054c944aff3103ab44b5d4314a79e7de605bb32b0ac10a5581fc9d659";
    const D_HEX: &str = "3fe165c94448c336212f8292d0a9cc3b3ef463956c785e7ceb7e4f1214e7b60dd0196a7631c9242b83f41c40292dcb7e837bfed6d888b8d6d4b2e0ff6b2a722b8eaa6982090b78dc6c68901e6a7b42db509bc2e80608a7e4ed960194879a53489782764805520add3e94384b498017796fb86dc0abfd08c0148c730ac2d4fed75c099d8dcbb549abe4e2b9f0c1262c0de3b00dcbad70ad0a9a21e615eb4db84932582b52b63e186bd41141635e4e11197433d9c9b9753c29e1ff9f41563c833241de8b099ca1bdf473e2e999db4ba0b427b62b6000234e344abd394d59e83b4106fc8fa5f9d4983fe1029c254fc3290fdbf06ec295b121bb0d3d4a115c92acd5";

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

    pub fn sign_rs256_jwt(claims: &Value, kid: &str) -> String {
        let header = json!({ "alg": "RS256", "typ": "JWT", "kid": kid });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string().as_bytes()),
            URL_SAFE_NO_PAD.encode(claims.to_string().as_bytes()),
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
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig))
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

fn xml_tag<'a>(xml: &'a str, tag: &str) -> &'a str {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = xml.find(&open).unwrap() + open.len();
    let end = xml[start..].find(&close).unwrap() + start;
    &xml[start..end]
}

async fn send_raw_http(addr: SocketAddr, req_bytes: &[u8]) -> (u16, Vec<(String, String)>, String) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(req_bytes).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, body) = text.split_once("\r\n\r\n").unwrap();
    let mut lines = head.lines();
    let status: u16 = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .filter_map(|line| {
            let (k, v) = line.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        })
        .collect();
    (status, headers, body.to_owned())
}

async fn post_http_json(
    addr: SocketAddr,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, Vec<(String, String)>, String) {
    let host = addr.to_string();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut bytes = req.into_bytes();
    bytes.extend_from_slice(body);
    send_raw_http(addr, &bytes).await
}

#[allow(clippy::too_many_arguments)]
async fn signed_table_post(
    addr: SocketAddr,
    path: &str,
    target: Option<&str>,
    service: &str,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    json_body: &Value,
) -> (u16, Value) {
    let body = serde_json::to_vec(json_body).unwrap();
    let host = addr.to_string();
    let amz_date = amz_date_now();
    let payload_hash = sha256_hex(&body);
    let mut headers = vec![
        ("host", host.as_str()),
        ("x-amz-content-sha256", payload_hash.as_str()),
        ("x-amz-date", amz_date.as_str()),
    ];
    if let Some(tok) = session_token {
        headers.push(("x-amz-security-token", tok));
    }
    if let Some(t) = target {
        headers.push(("x-amz-target", t));
    }
    headers.sort_by(|a, b| a.0.cmp(b.0));

    let authz = auth_sign_v4(
        SigV4Credentials {
            access_key,
            secret_key,
            region: "us-east-1",
            service,
        },
        "POST",
        path,
        "",
        &headers,
        &amz_date,
        &payload_hash,
    );
    let mut req_txt = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\nX-Amz-Date: {amz_date}\r\nX-Amz-Content-Sha256: {payload_hash}\r\nAuthorization: {authz}\r\n",
        body.len()
    );
    if let Some(t) = target {
        req_txt.push_str(&format!("X-Amz-Target: {t}\r\n"));
    }
    if let Some(tok) = session_token {
        req_txt.push_str(&format!("X-Amz-Security-Token: {tok}\r\n"));
    }
    req_txt.push_str("\r\n");
    let mut raw = req_txt.into_bytes();
    raw.extend_from_slice(&body);
    let (status, _, resp_body) = send_raw_http(addr, &raw).await;
    let parsed: Value = serde_json::from_str(&resp_body).unwrap_or(Value::Null);
    (status, parsed)
}

async fn signed_sts_post(
    addr: SocketAddr,
    access_key: &str,
    secret_key: &str,
    session_token: Option<&str>,
    params: &[(&str, &str)],
) -> (u16, String) {
    let form_body = params
        .iter()
        .map(|(k, v)| format!("{}={}", pct_encode(k), pct_encode(v)))
        .collect::<Vec<_>>()
        .join("&");
    let host = addr.to_string();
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
    let mut req_txt = format!(
        "POST /sts HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nX-Amz-Date: {amz_date}\r\nX-Amz-Content-Sha256: {payload_hash}\r\nAuthorization: {authz}\r\n",
        form_body.len()
    );
    if let Some(tok) = session_token {
        req_txt.push_str(&format!("X-Amz-Security-Token: {tok}\r\n"));
    }
    req_txt.push_str("\r\n");
    let mut raw = req_txt.into_bytes();
    raw.extend_from_slice(form_body.as_bytes());
    let (status, _, body) = send_raw_http(addr, &raw).await;
    (status, body)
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
                        json!({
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
                        json!({
                            "keys": [{
                                "kty": "RSA",
                                "kid": "k8s-table-kid-1",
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

fn sample_vector_table(name: &str, id: u64) -> TableSchema {
    TableSchema {
        id: TableId(id),
        name: name.to_owned(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: Some(KeyAttribute {
                name: "sk".into(),
                kind: AttributeType::Number,
            }),
        },
        lsis: Vec::new(),
        gsis: Vec::new(),
        vector_indexes: vec![VectorIndexSpec {
            name: "emb_idx".into(),
            vector_attr: "emb".into(),
            dimension: 2,
            metric: DistanceMetric::Cosine,
            quantization: QuantizationKind::Float32,
            nlist: 4,
        }],
        sparse_indexes: Vec::new(),
        payload_indexes: Vec::new(),
        multi_vector_indexes: Vec::new(),
        ttl: None,
        throughput: ProvisionedThroughput {
            read_capacity_units: 0,
            write_capacity_units: 0,
        },
        created_at_ms: 1_700_000_000_000,
    }
}

#[tokio::test]
async fn gw_table_k8s_irsa_sts_chaining_and_managed_service_account_e2e() -> Result<()> {
    let (k8s_issuer, k8s_task) = start_mock_k8s_oidc().await;
    let id_state = Arc::new(MemState::default());

    let rbac_settings = rbac::Settings {
        scopes: vec![
            "groups".into(),
            "k8s_namespace".into(),
            "k8s_service_account".into(),
        ],
        default_role: None,
        policy_csv: "\
g, k8s_namespace:prod-apps, role:k8s-table
g, groups:admins, role:admin
p, role:k8s-table, tables, *, orders*, allow
p, role:k8s-table, vectors, *, orders*, allow
p, role:k8s-table, credentials, create, *, allow
p, role:admin, *, *, *, allow
"
        .into(),
    };

    let role_entry = "arn:aws:iam::123456789012:role/k8s-table-entry";
    let role_hop1 = "arn:aws:iam::123456789012:role/k8s-table-hop1";
    let role_hop2 = "arn:aws:iam::123456789012:role/k8s-table-hop2";

    let mut auth_cfg = Config::new("http://127.0.0.1:8080")?;
    auth_cfg.allow_insecure_loopback = true;
    auth_cfg.bootstrap_admin_password =
        Some(zeroize::Zeroizing::new("GwTable-Admin-Pass-1234!".into()));
    auth_cfg.rbac = Some(Arc::new(rbac::Policy::new(rbac_settings)?));
    auth_cfg.workload_oidc = vec![WorkloadOidcConfig::new(
        "k8s-table",
        &k8s_issuer,
        vec!["gamja-sts".into()],
    )];
    auth_cfg.initial_mappings = vec![
        Mapping {
            role_arn: role_entry.into(),
            issuer: k8s_issuer.clone(),
            subjects_any: vec!["system:serviceaccount:prod-apps:table-worker".into()],
            groups_any: Vec::new(),
            roles_any: Vec::new(),
            allow_any_authenticated: false,
            console_admin: false,
            enabled: true,
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*","sts:AssumeRole"],"Resource":"*"}]}"#.into(),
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
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:GetItem","dynamodb:PutItem","gamjavector:QueryVectors","sts:AssumeRole"],"Resource":"arn:aws:dynamodb:us-east-1:000000000000:table/orders"}]}"#.into(),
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
            policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:*","Resource":"*"}]}"#.into(),
            trusted_principals: vec![role_hop1.into()],
            external_id: None,
        },
    ];

    let authority = Authority::new(id_state, auth_cfg).await?;
    let auth_server = Arc::clone(&authority)
        .serve("127.0.0.1:0".parse().unwrap())
        .await?;
    let auth_addr = auth_server.local_addr();

    let cluster = MockTableCluster::with_tables(vec![
        sample_vector_table("orders", 20),
        sample_vector_table("secret_tbl", 21),
    ]);
    let adm = Arc::new(TableAdmissionController::new(32, 4 * 1024 * 1024, 0, 0, 5)?);
    let verifier = Arc::new(SigV4Verifier::new(
        "us-east-1",
        true,
        300,
        &[],
        &BTreeMap::new(),
        Some(Arc::clone(&authority)),
    )?);
    let app = GatewayApp::new(
        cluster.clone(),
        cluster.clone(),
        cluster,
        adm,
        verifier,
        4 * 1024 * 1024,
        Duration::from_secs(10),
    );
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let table_addr = listener.local_addr()?;
    let (stop_tx, stop_rx) = watch::channel(false);
    let table_task = tokio::spawn(async move {
        serve_http(listener, app, 32, Duration::from_secs(5), stop_rx)
            .await
            .unwrap();
    });

    // 1. K8s Projected SA JWT -> STS AssumeRoleWithWebIdentity (+ narrowing Policy) -> GJAS... -> gw-table.
    let now = now_secs();
    let k8s_jwt = rs256_test_helper::sign_rs256_jwt(
        &json!({
            "iss": k8s_issuer,
            "sub": "system:serviceaccount:prod-apps:table-worker",
            "aud": ["gamja-sts"],
            "iat": now.saturating_sub(5),
            "nbf": now.saturating_sub(5),
            "exp": now + 3600,
            "kubernetes.io": {
                "namespace": "prod-apps",
                "serviceaccount": { "name": "table-worker", "uid": "sa-tbl-1" },
                "pod": { "name": "table-worker-0", "uid": "pod-tbl-1" }
            }
        }),
        "k8s-table-kid-1",
    );
    let session_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:PutItem","dynamodb:GetItem","gamjavector:QueryVectors","sts:AssumeRole"],"Resource":["arn:aws:dynamodb:us-east-1:000000000000:table/orders","arn:aws:iam::123456789012:role/k8s-table-hop1"]}]}"#;
    let form_body = format!(
        "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleArn={}&RoleSessionName=k8s-tbl&DurationSeconds=1800&WebIdentityToken={}&Policy={}",
        pct_encode(role_entry),
        pct_encode(&k8s_jwt),
        pct_encode(session_policy),
    );
    let (sts_status, _, sts_xml) = post_http_json(
        auth_addr,
        "POST",
        "/sts",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        form_body.as_bytes(),
    )
    .await;
    assert_eq!(sts_status, 200);
    let ak0 = xml_tag(&sts_xml, "AccessKeyId").to_owned();
    let sk0 = xml_tag(&sts_xml, "SecretAccessKey").to_owned();
    let tok0 = xml_tag(&sts_xml, "SessionToken").to_owned();
    assert!(ak0.starts_with("GJAS"));

    let put_body = json!({
        "TableName": "orders",
        "Item": { "pk": {"S": "ord-1"}, "sk": {"N": "1"}, "emb": {"V": [1.0, 0.0]} }
    });
    let (st, _) = signed_table_post(
        table_addr,
        "/",
        Some("DynamoDB_20120810.PutItem"),
        "dynamodb",
        &ak0,
        &sk0,
        Some(&tok0),
        &put_body,
    )
    .await;
    assert_eq!(st, 200);

    let get_body = json!({
        "TableName": "orders",
        "Key": { "pk": {"S": "ord-1"}, "sk": {"N": "1"} }
    });
    let (st, resp) = signed_table_post(
        table_addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        "dynamodb",
        &ak0,
        &sk0,
        Some(&tok0),
        &get_body,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(resp["Item"]["pk"]["S"], "ord-1");

    let vec_body = json!({
        "index_name": "emb_idx",
        "vector": [1.0, 0.0],
        "top_k": 3
    });
    let (st, vresp) = signed_table_post(
        table_addr,
        "/v1/tables/orders/vectors/query",
        None,
        "gamjavector",
        &ak0,
        &sk0,
        Some(&tok0),
        &vec_body,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(vresp["hits"].as_array().unwrap().len(), 1);

    // DeleteItem outside session Policy must fail with AccessDeniedException.
    let (st, derr) = signed_table_post(
        table_addr,
        "/",
        Some("DynamoDB_20120810.DeleteItem"),
        "dynamodb",
        &ak0,
        &sk0,
        Some(&tok0),
        &get_body,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(
        derr["__type"],
        DynamoErrorCode::AccessDeniedException.wire_type()
    );

    // Missing security token for GJAS temporary credential must be rejected.
    let (st, merr) = signed_table_post(
        table_addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        "dynamodb",
        &ak0,
        &sk0,
        None,
        &get_body,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(
        merr["__type"],
        DynamoErrorCode::UnrecognizedClientException.wire_type()
    );

    // AssumeRole hop1 with further narrowed session Policy (GetItem only) + hop2 chaining denial.
    let hop1_policy = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:GetItem","Resource":"arn:aws:dynamodb:us-east-1:000000000000:table/orders"}]}"#;
    let (hop1_status, hop1_xml) = signed_sts_post(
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
    assert_eq!(hop1_status, 200);
    let ak1 = xml_tag(&hop1_xml, "AccessKeyId").to_owned();
    let sk1 = xml_tag(&hop1_xml, "SecretAccessKey").to_owned();
    let tok1 = xml_tag(&hop1_xml, "SessionToken").to_owned();

    let (st, _) = signed_table_post(
        table_addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        "dynamodb",
        &ak1,
        &sk1,
        Some(&tok1),
        &get_body,
    )
    .await;
    assert_eq!(st, 200);

    let (st, perr) = signed_table_post(
        table_addr,
        "/",
        Some("DynamoDB_20120810.PutItem"),
        "dynamodb",
        &ak1,
        &sk1,
        Some(&tok1),
        &put_body,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(
        perr["__type"],
        DynamoErrorCode::AccessDeniedException.wire_type()
    );

    // Chaining depth >= 1 must be rejected.
    let (hop2_status, _) = signed_sts_post(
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
    assert_eq!(hop2_status, 403);

    // 2. Managed Service Account (GJSA...) -> SigV4 DynamoDB/Vector + quarantine + PATCH/DELETE immediate denial.
    let origin = "http://127.0.0.1:8080";
    let login_body = json!({
        "username": "admin",
        "password": "GwTable-Admin-Pass-1234!"
    })
    .to_string();
    let (login_st, login_hdrs, login_resp_body) = post_http_json(
        auth_addr,
        "POST",
        "/auth/local/login",
        &[("Content-Type", "application/json"), ("Origin", origin)],
        login_body.as_bytes(),
    )
    .await;
    assert_eq!(login_st, 200);
    let cookie = login_hdrs
        .iter()
        .find(|(k, _)| k == "set-cookie")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let csrf = serde_json::from_str::<Value>(&login_resp_body).unwrap()["csrf_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let create_sa = |name: &str| {
        let cookie = cookie.clone();
        let csrf = csrf.clone();
        let name = name.to_owned();
        async move {
            let body = json!({
                "name": name,
                "description": "gw-table e2e sa",
                "policy_json": r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:PutItem","dynamodb:GetItem","gamjavector:QueryVectors"],"Resource":"arn:aws:dynamodb:us-east-1:000000000000:table/orders"}]}"#
            })
            .to_string();
            let (st, _, resp) = post_http_json(
                auth_addr,
                "POST",
                "/auth/service-accounts",
                &[
                    ("Content-Type", "application/json"),
                    ("Cookie", &cookie),
                    ("Origin", origin),
                    ("X-CSRF-Token", &csrf),
                ],
                body.as_bytes(),
            )
            .await;
            assert_eq!(st, 201);
            let v: Value = serde_json::from_str(&resp).unwrap();
            (
                v["access_key"].as_str().unwrap().to_owned(),
                v["secret_access_key"].as_str().unwrap().to_owned(),
            )
        }
    };
    let (sa_patch_ak, sa_patch_sk) = create_sa("tbl-sa-patch").await;
    let (sa_del_ak, sa_del_sk) = create_sa("tbl-sa-del").await;
    assert!(sa_patch_ak.starts_with("GJSA"));
    assert!(sa_del_ak.starts_with("GJSA"));

    for (ak, sk) in [(&sa_patch_ak, &sa_patch_sk), (&sa_del_ak, &sa_del_sk)] {
        let (st, _) = signed_table_post(
            table_addr,
            "/",
            Some("DynamoDB_20120810.PutItem"),
            "dynamodb",
            ak,
            sk,
            None,
            &put_body,
        )
        .await;
        assert_eq!(st, 200);
        let (st, _) = signed_table_post(
            table_addr,
            "/v1/tables/orders/vectors/query",
            None,
            "gamjavector",
            ak,
            sk,
            None,
            &vec_body,
        )
        .await;
        assert_eq!(st, 200);
    }

    // Out-of-policy table rejected for GJSA.
    let secret_get = json!({
        "TableName": "secret_tbl",
        "Key": { "pk": {"S": "k"}, "sk": {"N": "1"} }
    });
    let (st, serr) = signed_table_post(
        table_addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        "dynamodb",
        &sa_patch_ak,
        &sa_patch_sk,
        None,
        &secret_get,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(
        serr["__type"],
        DynamoErrorCode::AccessDeniedException.wire_type()
    );

    // Quarantine GJSA principal -> immediate denial without waiting for cache expiry.
    authority.replace_quarantine_list(vec![QuarantinedPrincipal {
        principal_id: sa_patch_ak.clone(),
        reason: "gw-table e2e quarantine".into(),
        incident_id: "inc-tbl-1".into(),
        worm_lock_id: None,
        quarantined_at_ms: now * 1000,
        quarantined_by: "admin".into(),
    }])?;
    let (st, qerr) = signed_table_post(
        table_addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        "dynamodb",
        &sa_patch_ak,
        &sa_patch_sk,
        None,
        &get_body,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(
        qerr["__type"],
        DynamoErrorCode::AccessDeniedException.wire_type()
    );
    authority.replace_quarantine_list(Vec::new())?;

    // PATCH disable -> immediate denial on next request.
    let patch_disable = json!({ "disabled": true }).to_string();
    let (st, _, _) = post_http_json(
        auth_addr,
        "PATCH",
        &format!("/auth/service-accounts/{sa_patch_ak}"),
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &cookie),
            ("Origin", origin),
            ("X-CSRF-Token", &csrf),
        ],
        patch_disable.as_bytes(),
    )
    .await;
    assert_eq!(st, 200);
    let (st, uerr) = signed_table_post(
        table_addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        "dynamodb",
        &sa_patch_ak,
        &sa_patch_sk,
        None,
        &get_body,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(
        uerr["__type"],
        DynamoErrorCode::UnrecognizedClientException.wire_type()
    );

    // PATCH re-enable with narrowed policy (GetItem only) -> GetItem passes, PutItem denied.
    let patch_narrow = json!({
        "disabled": false,
        "policy_json": r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"dynamodb:GetItem","Resource":"arn:aws:dynamodb:us-east-1:000000000000:table/orders"}]}"#
    })
    .to_string();
    let (st, _, _) = post_http_json(
        auth_addr,
        "PATCH",
        &format!("/auth/service-accounts/{sa_patch_ak}"),
        &[
            ("Content-Type", "application/json"),
            ("Cookie", &cookie),
            ("Origin", origin),
            ("X-CSRF-Token", &csrf),
        ],
        patch_narrow.as_bytes(),
    )
    .await;
    assert_eq!(st, 200);
    let (st, _) = signed_table_post(
        table_addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        "dynamodb",
        &sa_patch_ak,
        &sa_patch_sk,
        None,
        &get_body,
    )
    .await;
    assert_eq!(st, 200);
    let (st, nerr) = signed_table_post(
        table_addr,
        "/",
        Some("DynamoDB_20120810.PutItem"),
        "dynamodb",
        &sa_patch_ak,
        &sa_patch_sk,
        None,
        &put_body,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(
        nerr["__type"],
        DynamoErrorCode::AccessDeniedException.wire_type()
    );

    // DELETE sa_del_ak -> immediate denial.
    let (st, _, _) = post_http_json(
        auth_addr,
        "DELETE",
        &format!("/auth/service-accounts/{sa_del_ak}"),
        &[
            ("Cookie", &cookie),
            ("Origin", origin),
            ("X-CSRF-Token", &csrf),
        ],
        b"",
    )
    .await;
    assert_eq!(st, 204);
    let (st, del_err) = signed_table_post(
        table_addr,
        "/",
        Some("DynamoDB_20120810.GetItem"),
        "dynamodb",
        &sa_del_ak,
        &sa_del_sk,
        None,
        &get_body,
    )
    .await;
    assert_eq!(st, 400);
    assert_eq!(
        del_err["__type"],
        DynamoErrorCode::UnrecognizedClientException.wire_type()
    );

    // 3. Verify TableGatewayConfig parses [[auth.workload_oidc_issuers]] from TOML.
    let toml_cfg = r#"
use_identity_authority = true

[auth]
public_origin = "https://table.example.com"
trusted_proxy_cidrs = ["10.0.0.0/8"]

[[auth.workload_oidc_issuers]]
name = "k8s-prod"
issuer_url = "https://kubernetes.default.svc.cluster.local"
audiences = ["gamja-sts"]
allowed_algorithms = ["RS256", "ES256", "EdDSA"]
enabled = true
"#;
    let parsed: TableGatewayConfig = toml::from_str(toml_cfg).unwrap();
    parsed.validate()?;
    assert_eq!(parsed.auth.workload_oidc_issuers.len(), 1);

    let _ = stop_tx.send(true);
    table_task.await.unwrap();
    auth_server.shutdown().await?;
    authority.quiesce(Duration::from_secs(2)).await?;
    k8s_task.abort();
    Ok(())
}
