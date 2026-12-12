//! Bidirectional rolling-upgrade wire compatibility tests for `:7000` Table RPCs.
//!
//! Verifies both mixed-version deployment directions over the real `GJRPC01` binary transport:
//! 1. **Old client (v1) -> New server (v2)**: requests without `x-gamja-table-wire-version`
//!    receive v1 response tags (`TableSchema = 13`, `TableList = 20`) decodable by a strict
//!    pre-upgrade v1 decoder, while v2 clients (`x-gamja-table-wire-version: 2`) receive v2
//!    response tags (`TableSchemaV2 = 21`, `TableListV2 = 22`) preserving `incarnation`.
//! 2. **New client (v2) -> Old server (v1)**: unfenced `CreateTable` transparently downgrades
//!    from tag `28` to tag `23` when an old server rejects unknown tag `28`, `DescribeTable` /
//!    `ListTables` decode v1 responses with `incarnation = 0`, and fenced execution (`Fenced`
//!    tag `27`, e.g. `LeadingKeys` authz pinning) **fails closed** without retrying unfenced.

use crate::{
    ClientConfig, MultiplexServices, ServerConfig, TableClient, TableServices,
    client::Connection,
    rpc::{
        RpcClient, RpcRequestBody,
        frame::{
            FLAG_FIN, FLAG_RESPONSE, FrameHeader, HEADER_BYTES, QosTier, RequestHead, ResponseHead,
        },
    },
    start_multiplex, wire,
};
use contracts::{headers::TABLE_WIRE_VERSION, table::*};
use hyper::header::{AUTHORIZATION, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use model::{Error, ErrorKind, Result};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

const TEST_TOKEN: &str = "rolling-upgrade-compat-token-1234";

fn sample_schema(id: TableId, name: &str, incarnation: u64) -> TableSchema {
    TableSchema {
        id,
        name: name.into(),
        ownership: TableOwnership::default(),
        key_schema: KeySchema {
            partition_key: KeyAttribute {
                name: "pk".into(),
                kind: AttributeType::String,
            },
            sort_key: None,
        },
        lsis: vec![],
        gsis: vec![],
        vector_indexes: vec![],
        sparse_indexes: vec![],
        payload_indexes: vec![],
        multi_vector_indexes: vec![],
        ttl: None,
        throughput: ProvisionedThroughput::default(),
        created_at_ms: 1_700_000_000_000,
        incarnation,
        stream_specification: None,
        schema_version: 0,
    }
}

/// Strict pre-upgrade v1 response decoder: rejects v2 tags `21` (`TableSchemaV2`) and
/// `22` (`TableListV2`) just like an un-upgraded client decoder.
fn decode_strict_v1_response(bytes: &[u8]) -> Result<TableRpcResponse> {
    if bytes.len() < 8 || &bytes[..6] != TABLE_WIRE_MAGIC || bytes[6] != 6 {
        return Err(Error::corruption("invalid v1 table RPC response frame"));
    }
    match bytes[7] {
        21 | 22 => Err(Error::corruption("unknown table RPC response tag")),
        _ => decode_rpc_response(bytes),
    }
}

struct InMemoryTableBackend {
    schemas: Mutex<BTreeMap<TableId, TableSchema>>,
}

impl InMemoryTableBackend {
    fn new(initial: Vec<TableSchema>) -> Self {
        let mut map = BTreeMap::new();
        for s in initial {
            map.insert(s.id, s);
        }
        Self {
            schemas: Mutex::new(map),
        }
    }
}

impl TablePort for InMemoryTableBackend {
    fn put_item(&self, _: &PutItemReq) -> Result<PutItemResp> {
        Ok(PutItemResp { attributes: None })
    }
    fn get_item(&self, _: &GetItemReq) -> Result<GetItemResp> {
        Ok(GetItemResp { item: None })
    }
    fn update_item(&self, _: &UpdateItemReq) -> Result<UpdateItemResp> {
        Ok(UpdateItemResp { attributes: None })
    }
    fn delete_item(&self, _: &DeleteItemReq) -> Result<DeleteItemResp> {
        Ok(DeleteItemResp { attributes: None })
    }
    fn query(&self, _: &QueryReq) -> Result<QueryResp> {
        Ok(QueryResp {
            items: vec![],
            last_evaluated_key: None,
            scanned_count: 0,
        })
    }
    fn batch_get(&self, _: &BatchGetReq) -> Result<BatchGetResp> {
        Ok(BatchGetResp { tables: vec![] })
    }
    fn batch_write(&self, _: &BatchWriteReq) -> Result<BatchWriteResp> {
        Ok(BatchWriteResp {
            unprocessed: vec![],
        })
    }
    fn transact_write(&self, _: &TransactWriteReq) -> Result<TransactWriteResp> {
        Ok(TransactWriteResp { committed_at_ms: 0 })
    }
    fn prepare_transact_item(&self, _: &PrepareTransactReq) -> Result<PrepareTransactResp> {
        Ok(PrepareTransactResp { prepared: true })
    }
    fn commit_transact(&self, _: &CommitTransactReq) -> Result<()> {
        Ok(())
    }
    fn abort_transact(&self, _: &AbortTransactReq) -> Result<()> {
        Ok(())
    }
    fn table_metrics(&self, _: TableId) -> Result<TableMetricsSnapshot> {
        Ok(TableMetricsSnapshot::default())
    }
}

impl VectorSearchPort for InMemoryTableBackend {
    fn vector_query(&self, _: &VectorQueryReq) -> Result<VectorQueryResp> {
        Ok(VectorQueryResp {
            hits: vec![],
            probed_lists: 0,
        })
    }
    fn compact_vectors(&self, _: &CompactVectorsReq) -> Result<CompactVectorsResp> {
        Ok(CompactVectorsResp {
            compacted_vectors: 0,
            segment_bytes: 0,
        })
    }
}

impl StreamConsumerPort for InMemoryTableBackend {
    fn poll_cdc(&self, req: &PollCdcReq) -> Result<PollCdcResp> {
        Ok(PollCdcResp {
            records: vec![],
            high_watermark: 0,
            stream_generations: self
                .get_table_schema(req.table_id)?
                .stream_specification
                .filter(|spec| spec.enabled)
                .and_then(|spec| {
                    Some(StreamGeneration {
                        label_ms: spec.label_ms,
                        view_type: spec.view_type?,
                        enabled: true,
                        activation_seq: 1,
                        closure_seq: None,
                    })
                })
                .into_iter()
                .collect(),
        })
    }
}

impl PartitionDirectoryPort for InMemoryTableBackend {
    fn get_table_schema(&self, table_id: TableId) -> Result<TableSchema> {
        self.schemas
            .lock()
            .unwrap()
            .get(&table_id)
            .cloned()
            .ok_or(Error::NotFound)
    }
    fn get_table_schema_by_name(&self, name: &TableName) -> Result<TableSchema> {
        self.schemas
            .lock()
            .unwrap()
            .values()
            .find(|s| s.name == name.as_str())
            .cloned()
            .ok_or(Error::NotFound)
    }
    fn get_directory(&self, table_id: TableId) -> Result<PartitionDirectorySnapshot> {
        Ok(PartitionDirectorySnapshot {
            table_id,
            epoch: 1,
            partitions: vec![],
        })
    }
    fn route_key(&self, _: TableId, _: &[u8]) -> Result<PartitionRange> {
        Err(Error::NotFound)
    }
}

impl TableDdlPort for InMemoryTableBackend {
    fn update_table_schema(
        &self,
        _: TableId,
        _: u64,
        _: &contracts::table::TableSchemaUpdate,
    ) -> model::Result<TableSchema> {
        Err(model::Error::InvalidArgument(
            "unexpected test schema update".into(),
        ))
    }

    fn create_table(&self, spec: &TableSpec) -> Result<TableSchema> {
        let mut schemas = self.schemas.lock().unwrap();
        let max_assigned = schemas.keys().next_back().map_or(0, |id| id.get());
        let schema = spec
            .clone()
            .into_schema(TableIdCatalog::next_id(0, max_assigned)?);
        schemas.insert(schema.id, schema.clone());
        Ok(schema)
    }
    fn list_tables(&self) -> Result<Vec<TableSchema>> {
        Ok(self.schemas.lock().unwrap().values().cloned().collect())
    }
    fn delete_table(&self, table_id: TableId) -> Result<()> {
        self.schemas
            .lock()
            .unwrap()
            .remove(&table_id)
            .map(|_| ())
            .ok_or(Error::NotFound)
    }
}

fn send_raw_rpc_with_version_headers(
    addr: SocketAddr,
    body: &[u8],
    version_headers: &[&str],
) -> u16 {
    let rpc = RpcClient::new(addr, "127.0.0.1".into(), None, Duration::from_secs(5));
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/x-gamja-rpc"),
    );
    hdrs.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {TEST_TOKEN}")).unwrap(),
    );
    let name = HeaderName::from_static(TABLE_WIRE_VERSION);
    for val in version_headers {
        hdrs.append(name.clone(), HeaderValue::from_str(val).unwrap());
    }
    rpc.send(
        wire::table::PATH_OP,
        &hdrs,
        RpcRequestBody::Bytes(body),
        Some(body.len() as u64),
    )
    .unwrap()
    .status
}

#[test]
fn v3_cdc_client_receives_legacy_payload_from_v4_server() -> Result<()> {
    let mut schema = sample_schema(TableId(11), "stream_orders", 1);
    let label_ms = 1_700_000_000_000;
    schema.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::KeysOnly),
        label_ms,
    });
    let without_stream = sample_schema(TableId(12), "plain_orders", 1);
    let backend = Arc::new(InMemoryTableBackend::new(vec![schema, without_stream]));
    let server = start_multiplex(
        ServerConfig::loopback(0, TEST_TOKEN),
        MultiplexServices::default().with_table(
            TableServices::from_ports(backend.clone(), backend.clone(), backend.clone())
                .with_directory(backend),
        ),
    )?;
    let config = ClientConfig::new(server.address(), TEST_TOKEN);
    let req = PollCdcReq {
        table_id: TableId(11),
        partition_id: PartitionId(1),
        after_sequence: 0,
        limit: 1,
    };
    let v3 = Connection::peer(config.clone(), None)?.with_table_wire_version(TableWireVersion::V3);
    let request =
        encode_rpc_request_versioned(&TableRpcRequest::PollCdc(req), TableWireVersion::V3)?;
    let bytes = v3.raw_binary(wire::table::PATH_OP, request, MAX_WIRE_FRAME_BYTES)?;
    // Frame kind 6, legacy PollCdc tag 16, zero records, and a zero high watermark.
    // The V3 decoder rejects a new tag and trailing bytes.
    let mut expected = TABLE_WIRE_MAGIC.to_vec();
    expected.extend([6, 16]);
    expected.extend(0u32.to_be_bytes());
    expected.extend(0u64.to_be_bytes());
    assert_eq!(bytes, expected);

    let client = TableClient::with_config(config)?;
    let v4 = client.poll_cdc(&req)?;
    assert_eq!(
        v4.stream_generations,
        vec![StreamGeneration {
            label_ms,
            view_type: StreamViewType::KeysOnly,
            enabled: true,
            activation_seq: 1,
            closure_seq: None,
        }]
    );
    let empty = client.poll_cdc(&PollCdcReq {
        table_id: TableId(12),
        ..req
    })?;
    assert!(empty.stream_generations.is_empty());
    server.shutdown()?;
    Ok(())
}

#[test]
fn old_client_v1_to_new_server_negotiates_v1_responses_and_new_client_gets_v3() -> Result<()> {
    let initial = sample_schema(TableId(10), "existing_orders", 0x1122_3344_5566_7788);
    let backend = Arc::new(InMemoryTableBackend::new(vec![initial.clone()]));
    let cfg = ServerConfig::loopback(0, TEST_TOKEN);
    let server = start_multiplex(
        cfg,
        MultiplexServices::default().with_table(
            TableServices::from_ports(backend.clone(), backend.clone(), backend.clone())
                .with_directory(backend.clone())
                .with_ddl(backend),
        ),
    )?;
    let addr = server.address();

    // Old v1 client connection: does NOT attach `x-gamja-table-wire-version`.
    let old_conn = Connection::peer(ClientConfig::new(addr, TEST_TOKEN), None)?;

    // 1. Hard cut (#889): the id-carrying CreateTable tag 23 is rejected, and the id-less spec
    //    (tag 29) gets its id from the server-side table catalog, never from the caller.
    let spec = TableSpec::from(sample_schema(TableId(1), "legacy_created", 0));
    let mut create_req = encode_rpc_request_versioned(
        &TableRpcRequest::CreateTable(Box::new(spec)),
        TableWireVersion::V1,
    )?;
    assert_eq!(create_req[7], 29);
    let mut legacy_req = create_req.clone();
    legacy_req[7] = 23;
    assert!(
        old_conn
            .raw_binary(wire::table::PATH_OP, legacy_req, MAX_WIRE_FRAME_BYTES)
            .is_err()
    );
    let raw = old_conn.raw_binary(
        wire::table::PATH_OP,
        create_req.split_off(0),
        MAX_WIRE_FRAME_BYTES,
    )?;
    let TableRpcResponse::TableSchema(created) = decode_strict_v1_response(&raw)? else {
        panic!("CreateTable must reply with the catalog-assigned schema");
    };
    assert_eq!(created.id, TableId(11));

    // 2. Old v1 client sends GetTableSchema (tag 14) -> new server emits v1 tag 13.
    let get_req = encode_rpc_request_versioned(
        &TableRpcRequest::GetTableSchema(TableId(10)),
        TableWireVersion::V1,
    )?;
    let raw = old_conn.raw_binary(wire::table::PATH_OP, get_req, MAX_WIRE_FRAME_BYTES)?;
    assert_eq!(raw[7], 13, "old client must receive v1 TableSchema tag 13");
    let mut expected_v1 = initial.clone();
    expected_v1.incarnation = 0;
    assert_eq!(
        decode_strict_v1_response(&raw)?,
        TableRpcResponse::TableSchema(Box::new(expected_v1.clone()))
    );

    // 3. Old v1 client sends GetTableSchemaByName (tag 15) -> new server emits v1 tag 13.
    let get_by_name = encode_rpc_request_versioned(
        &TableRpcRequest::GetTableSchemaByName(TableName::parse("existing_orders")?),
        TableWireVersion::V1,
    )?;
    let raw = old_conn.raw_binary(wire::table::PATH_OP, get_by_name, MAX_WIRE_FRAME_BYTES)?;
    assert_eq!(raw[7], 13);
    assert_eq!(
        decode_strict_v1_response(&raw)?,
        TableRpcResponse::TableSchema(Box::new(expected_v1.clone()))
    );

    // 4. Old v1 client sends ListTables (tag 24) -> new server emits v1 tag 20.
    let list_req =
        encode_rpc_request_versioned(&TableRpcRequest::ListTables, TableWireVersion::V1)?;
    let raw = old_conn.raw_binary(wire::table::PATH_OP, list_req, MAX_WIRE_FRAME_BYTES)?;
    assert_eq!(raw[7], 20, "old client must receive v1 TableList tag 20");
    assert_eq!(
        decode_strict_v1_response(&raw)?,
        TableRpcResponse::TableList(vec![expected_v1, *created])
    );

    // 5. Malformed or duplicate x-gamja-table-wire-version headers fail closed with 400.
    let probe = encode_rpc_request_versioned(&TableRpcRequest::ListTables, TableWireVersion::V1)?;
    assert_eq!(send_raw_rpc_with_version_headers(addr, &probe, &["0"]), 400);
    assert_eq!(
        send_raw_rpc_with_version_headers(addr, &probe, &["bad"]),
        400
    );
    assert_eq!(
        send_raw_rpc_with_version_headers(addr, &probe, &["1", "2"]),
        400
    );

    // 6. Upgraded v2 TableClient negotiates v2 and preserves full incarnation.
    let v2_client = TableClient::with_config(ClientConfig::new(addr, TEST_TOKEN))?;
    assert_eq!(
        v2_client.get_table_schema(TableId(10))?.incarnation,
        initial.incarnation
    );
    assert_eq!(
        v2_client
            .get_table_schema_by_name(&TableName::parse("existing_orders")?)?
            .incarnation,
        initial.incarnation
    );
    let listed = v2_client.list_tables()?;
    assert_eq!(
        listed
            .iter()
            .find(|s| s.id == TableId(10))
            .unwrap()
            .incarnation,
        initial.incarnation
    );

    drop(server);
    Ok(())
}

fn send_mux_frame(
    w: &mut impl Write,
    qos: QosTier,
    flags: u8,
    opcode: u8,
    stream_id: u32,
    payload: &[u8],
) {
    let hdr = FrameHeader::new(qos, flags, opcode, stream_id, payload.len() as u32, 1024).unwrap();
    let _ = w.write_all(&hdr.encode());
    if !payload.is_empty() {
        let _ = w.write_all(payload);
    }
    let _ = w.flush();
}

struct MockLegacyTableServer {
    addr: SocketAddr,
    seen_tags: Arc<Mutex<Vec<u8>>>,
    schemas: Arc<Mutex<BTreeMap<TableId, TableSchema>>>,
    stop: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
}

/// Spawns a mock pre-upgrade v1 `GJRPC01` TCP mux server that:
/// - ignores unknown headers (including `x-gamja-table-wire-version`),
/// - rejects request tags it predates, `27` (`Fenced`) and `29` (id-less `CreateTable`), with the
///   exact pre-upgrade `Error::Corruption("unknown table RPC request tag")`,
/// - handles `GetTableSchema` (14), `GetTableSchemaByName` (15), `ListTables` (24), and
///   `GetItem` (1) over the `schemas` seeded by the test, replying with v1 tags `13` / `20`.
///
/// In V3 mode the schema exposes enabled streams, and `PollCdc` returns only records
/// and the high watermark. The base node negotiates requests for V3 or later down to V3.
fn spawn_mock_legacy_mux_server(version: TableWireVersion) -> MockLegacyTableServer {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let seen_tags: Arc<Mutex<Vec<u8>>> = Arc::new(Mutex::new(Vec::new()));
    let schemas: Arc<Mutex<BTreeMap<TableId, TableSchema>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let (seen_c, schemas_c, stop_c) = (
        Arc::clone(&seen_tags),
        Arc::clone(&schemas),
        Arc::clone(&stop),
    );

    let handle = thread::spawn(move || {
        while !stop_c.load(Ordering::Acquire) {
            let Ok((stream, _)) = listener.accept() else {
                thread::sleep(Duration::from_millis(5));
                continue;
            };
            stream.set_nonblocking(false).unwrap();
            let (mut r, mut w) = (stream.try_clone().unwrap(), stream);
            let (seen_conn, schemas_conn, stop_conn) = (
                Arc::clone(&seen_c),
                Arc::clone(&schemas_c),
                Arc::clone(&stop_c),
            );
            thread::spawn(move || {
                let mut pending: BTreeMap<u32, (RequestHead, u8, Vec<u8>)> = BTreeMap::new();
                while !stop_conn.load(Ordering::Acquire) {
                    let mut rh = [0u8; HEADER_BYTES];
                    if r.read_exact(&mut rh).is_err() {
                        break;
                    }
                    let Ok(hdr) = FrameHeader::decode(&rh) else {
                        break;
                    };
                    let mut payload = vec![0u8; hdr.payload_len as usize];
                    if !payload.is_empty() && r.read_exact(&mut payload).is_err() {
                        break;
                    }
                    if hdr.is_credit() || hdr.is_error() {
                        continue;
                    }
                    if let Some(e) = pending.get_mut(&hdr.stream_id) {
                        e.2.extend_from_slice(&payload);
                    } else {
                        let Ok((rq, body_offset)) = RequestHead::decode(&payload) else {
                            break;
                        };
                        let mut body = Vec::new();
                        body.extend_from_slice(&payload[body_offset..]);
                        pending
                            .entry(hdr.stream_id)
                            .or_insert((rq, hdr.opcode, body));
                    }
                    if hdr.flags & FLAG_FIN == 0 {
                        continue;
                    }
                    let (head, opcode, body) = pending.remove(&hdr.stream_id).unwrap();
                    let is_platform = head.path == wire::table::PATH_PLATFORM_RPC;
                    let req_tag = body.get(7).copied().unwrap_or(255);
                    seen_conn.lock().unwrap().push(req_tag);

                    let (status, resp_body) = if version == TableWireVersion::V1
                        && matches!(req_tag, 27 | 29..=31)
                    {
                        let err = Error::corruption("unknown table RPC request tag");
                        (err.kind().rpc_status(), wire::error_response(&err))
                    } else {
                        let decoded = if is_platform {
                            decode_platform_rpc_request(&body).unwrap()
                        } else {
                            decode_rpc_request(&body).unwrap()
                        };
                        let resp = match decoded {
                            TableRpcRequest::GetTableSchema(id) => {
                                let s = schemas_conn.lock().unwrap().get(&id).cloned().unwrap();
                                TableRpcResponse::TableSchema(Box::new(s))
                            }
                            TableRpcRequest::GetTableSchemaByName(name) => {
                                let s = schemas_conn
                                    .lock()
                                    .unwrap()
                                    .values()
                                    .find(|s| s.name == name.as_str())
                                    .cloned()
                                    .unwrap();
                                TableRpcResponse::TableSchema(Box::new(s))
                            }
                            TableRpcRequest::ListTables => {
                                let list = schemas_conn.lock().unwrap().values().cloned().collect();
                                TableRpcResponse::TableList(list)
                            }
                            TableRpcRequest::GetItem(_) => {
                                TableRpcResponse::GetItem(GetItemResp { item: None })
                            }
                            TableRpcRequest::PollCdc(req) if version == TableWireVersion::V3 => {
                                assert!(head.headers.iter().any(|(name, value)| {
                                    name == TABLE_WIRE_VERSION && value == b"4"
                                }));
                                assert!(
                                    schemas_conn.lock().unwrap()[&req.table_id]
                                        .stream_specification
                                        .as_ref()
                                        .is_some_and(|spec| spec.enabled)
                                );
                                TableRpcResponse::PollCdc(PollCdcResp {
                                    records: vec![],
                                    high_watermark: 0,
                                    stream_generations: vec![],
                                })
                            }
                            other => panic!("unexpected legacy fixture request: {other:?}"),
                        };
                        let encoded = if is_platform {
                            encode_platform_rpc_response_versioned(&resp, version).unwrap()
                        } else {
                            encode_rpc_response_versioned(&resp, version).unwrap()
                        };
                        (200, encoded)
                    };

                    let mut out = ResponseHead {
                        status,
                        headers: vec![("content-type".into(), "application/x-gamja-rpc".into())],
                    }
                    .encode()
                    .unwrap();
                    out.extend_from_slice(&resp_body);
                    send_mux_frame(
                        &mut w,
                        QosTier::P0,
                        FLAG_RESPONSE | FLAG_FIN,
                        opcode,
                        hdr.stream_id,
                        &out,
                    );
                }
            });
        }
    });

    MockLegacyTableServer {
        addr,
        seen_tags,
        schemas,
        stop,
        handle,
    }
}

#[test]
fn v4_gateway_client_rejects_legacy_cdc_from_base_v3_node() -> Result<()> {
    let MockLegacyTableServer {
        addr,
        schemas,
        stop,
        handle,
        ..
    } = spawn_mock_legacy_mux_server(TableWireVersion::V3);
    let mut schema = sample_schema(TableId(11), "stream_orders", 1);
    schema.stream_specification = Some(StreamSpecification {
        enabled: true,
        view_type: Some(StreamViewType::KeysOnly),
        label_ms: 1_700_000_000_000,
    });
    schemas.lock().unwrap().insert(schema.id, schema.clone());

    let mut config = ClientConfig::new(addr, TEST_TOKEN);
    config.timeout = Duration::from_secs(3);
    let client = TableClient::with_config(config)?;
    let schema_result = client.get_table_schema(schema.id);
    let request = PollCdcReq {
        table_id: schema.id,
        partition_id: PartitionId(1),
        after_sequence: u64::MAX,
        limit: 1,
    };
    let regular_result = client.poll_cdc(&request);
    let platform_result = client.with_platform().poll_cdc(&request);
    stop.store(true, Ordering::Release);
    handle.join().unwrap();

    assert_eq!(schema_result?, schema);
    for result in [regular_result, platform_result] {
        let err = result.expect_err("a base-node poll must fail closed");
        assert_eq!(err.kind(), ErrorKind::Backend);
        assert!(
            err.to_string()
                .contains("CDC generation metadata unavailable")
        );
    }
    Ok(())
}

#[test]
fn new_client_to_old_server_fails_closed_on_create_and_fenced_ops() -> Result<()> {
    let MockLegacyTableServer {
        addr,
        seen_tags,
        schemas,
        stop,
        handle: server_thread,
    } = spawn_mock_legacy_mux_server(TableWireVersion::V1);
    let mut cfg = ClientConfig::new(addr, TEST_TOKEN);
    cfg.timeout = Duration::from_secs(3);
    let client = TableClient::with_config(cfg.clone())?;

    // 1. Hard cut (#889): an id-less CreateTable (tag 30) against a server that predates it fails
    //    closed; there is no downgrade to the id-carrying tag 23.
    let schema = sample_schema(TableId(77), "rolling_table", 0);
    let err = client
        .create_table(&TableSpec::from(schema.clone()))
        .expect_err("id-less CreateTable against an old server must fail closed");
    assert_eq!(err.kind(), ErrorKind::Corruption);
    assert_eq!(seen_tags.lock().unwrap().as_slice(), &[30]);
    schemas.lock().unwrap().insert(schema.id, schema);

    // 2. DescribeTable / ListTables decode old server's v1 tags 13 & 20 with incarnation == 0.
    let by_id = client.get_table_schema(TableId(77))?;
    assert_eq!(by_id.id, TableId(77));
    assert_eq!(by_id.incarnation, 0);
    assert_ne!(by_id.incarnation_fingerprint(), 0);

    let by_name = client.get_table_schema_by_name(&TableName::parse("rolling_table")?)?;
    assert_eq!(by_name.id, TableId(77));
    assert_eq!(by_name.incarnation, 0);

    let listed = client.list_tables()?;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].id, TableId(77));
    assert_eq!(listed[0].incarnation, 0);

    // 3. Unfenced data-plane read succeeds against old server.
    let get_req = GetItemReq {
        table_id: TableId(77),
        key: TableKey {
            pk: KeyScalar::String("k1".into()),
            sk: None,
        },
        consistent_read: false,
        projection_expr: None,
        expr_attr_names: BTreeMap::new(),
    };
    assert!(client.get_item(&get_req)?.item.is_none());

    // 4. Fenced execution (e.g. LeadingKeys authz-to-execution pin) MUST FAIL CLOSED when the
    //    old server rejects Fenced tag 27 — never silently strip fences and retry unfenced.
    seen_tags.lock().unwrap().clear();
    let fenced_port =
        TablePort::with_schema_fences(&client, &[(TableId(77), by_id.incarnation_fingerprint())])
            .expect("TableClient supports schema fences");
    let err = fenced_port
        .get_item(&get_req)
        .expect_err("fenced op against old v1 server must fail closed");
    assert_eq!(err.kind(), ErrorKind::Corruption);
    assert_eq!(
        seen_tags.lock().unwrap().as_slice(),
        &[27],
        "fenced op must not retry unfenced after old server rejects tag 27"
    );

    // 5. Platform TableClient (/v1/platform-table/rpc) fails closed on both as well.
    seen_tags.lock().unwrap().clear();
    let plat_client = TableClient::platform_with_config(cfg)?;
    let plat_schema = sample_schema(TableId(78), "rolling_plat", 0);
    assert!(
        plat_client
            .create_table(&TableSpec::from(plat_schema.clone()))
            .is_err()
    );
    assert_eq!(seen_tags.lock().unwrap().as_slice(), &[30]);
    schemas
        .lock()
        .unwrap()
        .insert(plat_schema.id, plat_schema.clone());

    seen_tags.lock().unwrap().clear();
    let fenced_plat = TablePort::with_schema_fences(
        &plat_client,
        &[(TableId(78), plat_schema.incarnation_fingerprint())],
    )
    .expect("platform TableClient supports schema fences");
    let plat_err = fenced_plat
        .get_item(&GetItemReq {
            table_id: TableId(78),
            ..get_req
        })
        .expect_err("fenced platform op against old v1 server must fail closed");
    assert_eq!(plat_err.kind(), ErrorKind::Corruption);
    assert_eq!(seen_tags.lock().unwrap().as_slice(), &[27]);

    drop((fenced_plat, plat_client, fenced_port, client));
    stop.store(true, Ordering::Release);
    let _ = server_thread.join();
    Ok(())
}
