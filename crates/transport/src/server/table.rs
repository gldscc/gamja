//! Server handlers for `/v1/table/op`, `/v1/table/admin`, and `/v1/table/split`
//! using strict `GJTB01` / `GJTBS1` binary framing bounded by `MemoryReserve`.

use super::{ResponseBody, ServerState, dispatch::RpcRequest, work};
use crate::{metrics::TableRpcMetrics, pki::PeerRole, wire::table as table_wire};
use contracts::table::{
    AbortTransactReq, AckCdcReq, BatchGetReq, BatchWriteReq, CommitTransactReq, CompactVectorsReq,
    DeleteItemReq, GetItemReq, HybridQueryReq, MAX_WIRE_FRAME_BYTES, MultiVectorQueryReq,
    PartitionDirectoryPort, PollCdcReq, PrepareTransactReq, PutItemReq, QueryReq, ScanReq,
    StreamConsumerPort, TableId, TableName, TablePort, TableRpcRequest, TableRpcResponse,
    TableSchema, TransactWriteReq, UpdateItemReq, VectorQueryReq, VectorSearchPort,
    decode_rpc_request, encode_rpc_response,
};
use hyper::Response;
use model::{Error, Result, io::Class};
use std::{sync::Arc, time::Instant};

/// Partition-split and schema-sync maintenance callback port served under `/v1/table/split`.
pub trait TableSplitPort: Send + Sync {
    fn find_median_split_key(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Option<Vec<u8>>>;

    fn export_range_snapshot(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<Vec<u8>>;

    fn import_range_snapshot(&self, bytes: &[u8]) -> Result<usize>;

    fn seal_split_range(
        &self,
        table_id: TableId,
        start_pk: &[u8],
        end_pk: Option<&[u8]>,
    ) -> Result<u64>;

    fn sync_table_schema(&self, schema: &TableSchema) -> Result<()>;

    fn drop_table_schema(&self, table_id: TableId) -> Result<()>;
}

/// Table, hybrid vector search, CDC stream, directory, and partition-split services
/// mounted on the `:7000` mTLS multiplex listener (`/v1/table/*`).
#[derive(Clone)]
pub struct TableServices {
    pub table: Arc<dyn TablePort>,
    pub vector: Option<Arc<dyn VectorSearchPort>>,
    pub stream: Option<Arc<dyn StreamConsumerPort>>,
    pub directory: Option<Arc<dyn PartitionDirectoryPort>>,
    pub split: Option<Arc<dyn TableSplitPort>>,
}

impl TableServices {
    pub fn new(table: Arc<dyn TablePort>) -> Self {
        Self {
            table,
            vector: None,
            stream: None,
            directory: None,
            split: None,
        }
    }

    pub fn from_ports(
        table: Arc<dyn TablePort>,
        vector: Arc<dyn VectorSearchPort>,
        stream: Arc<dyn StreamConsumerPort>,
    ) -> Self {
        Self {
            table,
            vector: Some(vector),
            stream: Some(stream),
            directory: None,
            split: None,
        }
    }

    pub fn with_vector(mut self, vector: Arc<dyn VectorSearchPort>) -> Self {
        self.vector = Some(vector);
        self
    }

    pub fn with_stream(mut self, stream: Arc<dyn StreamConsumerPort>) -> Self {
        self.stream = Some(stream);
        self
    }

    pub fn with_directory(mut self, directory: Arc<dyn PartitionDirectoryPort>) -> Self {
        self.directory = Some(directory);
        self
    }

    pub fn with_split(mut self, split: Arc<dyn TableSplitPort>) -> Self {
        self.split = Some(split);
        self
    }
}

pub(super) async fn op(
    request: RpcRequest,
    role: Option<PeerRole>,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    let (prepared, bytes) = match work::prepare_message_bounded(
        request.into_body(),
        state,
        Class::S3,
        MAX_WIRE_FRAME_BYTES,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => return super::reply_error(error),
    };
    let state_c = Arc::clone(state);
    work::run_message(prepared, move || {
        let Some(services) = &state_c.services.table else {
            return Err(Error::InvalidArgument("unknown RPC service path"));
        };
        dispatch_op(services, role, &bytes, &state_c.rpc_metrics)
    })
    .await
}

pub(super) async fn admin(request: RpcRequest, state: &Arc<ServerState>) -> Response<ResponseBody> {
    let (prepared, bytes) = match work::prepare_message_bounded(
        request.into_body(),
        state,
        Class::Background,
        MAX_WIRE_FRAME_BYTES,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => return super::reply_error(error),
    };
    let state_c = Arc::clone(state);
    work::run_message(prepared, move || {
        let Some(services) = &state_c.services.table else {
            return Err(Error::InvalidArgument("unknown RPC service path"));
        };
        dispatch_admin(services, &bytes, &state_c.rpc_metrics)
    })
    .await
}

pub(super) async fn split(request: RpcRequest, state: &Arc<ServerState>) -> Response<ResponseBody> {
    let max_bytes =
        (state.config.max_stream_bytes).min(table_wire::MAX_SPLIT_FRAME_BYTES as u64) as usize;
    let (prepared, bytes) = match work::prepare_message_bounded(
        request.into_body(),
        state,
        Class::Background,
        max_bytes,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => return super::reply_error(error),
    };
    let state_c = Arc::clone(state);
    work::run_message(prepared, move || {
        let Some(services) = &state_c.services.table else {
            return Err(Error::InvalidArgument("unknown RPC service path"));
        };
        dispatch_split(services, &bytes, &state_c.rpc_metrics)
    })
    .await
}

fn elapsed_ns_since(start: Instant) -> u64 {
    start.elapsed().as_nanos().min(u64::MAX as u128) as u64
}

fn require_vector(services: &TableServices) -> Result<&dyn VectorSearchPort> {
    services.vector.as_deref().ok_or(Error::InvalidArgument(
        "vector search service is not mounted",
    ))
}

fn require_directory(services: &TableServices) -> Result<&dyn PartitionDirectoryPort> {
    services.directory.as_deref().ok_or(Error::InvalidArgument(
        "partition directory service is not mounted",
    ))
}

fn require_stream(services: &TableServices) -> Result<&dyn StreamConsumerPort> {
    services
        .stream
        .as_deref()
        .ok_or(Error::InvalidArgument("CDC stream service is not mounted"))
}

enum CrudOp {
    GetItem(GetItemReq),
    Query(QueryReq),
    Scan(ScanReq),
    GetMetrics(TableId),
    PutItem(PutItemReq),
    UpdateItem(UpdateItemReq),
    DeleteItem(DeleteItemReq),
    GetTableSchema(TableId),
    GetTableSchemaByName(TableName),
    GetDirectory(TableId),
    RouteKey {
        table_id: TableId,
        pk_bytes: Vec<u8>,
    },
}

enum BatchTxOp {
    BatchGet(BatchGetReq),
    BatchWrite(BatchWriteReq),
    TransactWrite(TransactWriteReq),
    PrepareTransact(PrepareTransactReq),
    CommitTransact(CommitTransactReq),
    AbortTransact(AbortTransactReq),
}

enum VectorCdcOp {
    VectorQuery(VectorQueryReq),
    HybridQuery(HybridQueryReq),
    MultiVectorQuery(MultiVectorQueryReq),
    CompactVectors(CompactVectorsReq),
    PollCdc(PollCdcReq),
    AckCdc(AckCdcReq),
}

fn record_standard_op(
    kind: OpKind,
    resp: Result<TableRpcResponse>,
    start: Instant,
    table_metrics: &TableRpcMetrics,
) -> Result<Vec<u8>> {
    let elapsed_ns = elapsed_ns_since(start);
    match kind {
        OpKind::Read => table_metrics.record_read(resp.is_ok(), elapsed_ns),
        OpKind::Write => table_metrics.record_write(resp.is_ok(), elapsed_ns),
    }
    encode_rpc_response(&resp?)
}

fn dispatch_op(
    services: &TableServices,
    role: Option<PeerRole>,
    bytes: &[u8],
    metrics: &crate::metrics::RpcMetrics,
) -> Result<Vec<u8>> {
    let req = decode_rpc_request(bytes)?;
    let start = Instant::now();
    let table_metrics = metrics.table();

    match req {
        TableRpcRequest::GetItem(r) => {
            dispatch_crud(services, CrudOp::GetItem(r), start, table_metrics)
        }
        TableRpcRequest::Query(r) => {
            dispatch_crud(services, CrudOp::Query(r), start, table_metrics)
        }
        TableRpcRequest::Scan(r) => dispatch_crud(services, CrudOp::Scan(r), start, table_metrics),
        TableRpcRequest::GetMetrics(id) => {
            dispatch_crud(services, CrudOp::GetMetrics(id), start, table_metrics)
        }
        TableRpcRequest::PutItem(r) => {
            dispatch_crud(services, CrudOp::PutItem(r), start, table_metrics)
        }
        TableRpcRequest::UpdateItem(r) => {
            dispatch_crud(services, CrudOp::UpdateItem(r), start, table_metrics)
        }
        TableRpcRequest::DeleteItem(r) => {
            dispatch_crud(services, CrudOp::DeleteItem(r), start, table_metrics)
        }
        TableRpcRequest::GetTableSchema(id) => {
            dispatch_crud(services, CrudOp::GetTableSchema(id), start, table_metrics)
        }
        TableRpcRequest::GetTableSchemaByName(name) => dispatch_crud(
            services,
            CrudOp::GetTableSchemaByName(name),
            start,
            table_metrics,
        ),
        TableRpcRequest::GetDirectory(id) => {
            dispatch_crud(services, CrudOp::GetDirectory(id), start, table_metrics)
        }
        TableRpcRequest::RouteKey { table_id, pk_bytes } => dispatch_crud(
            services,
            CrudOp::RouteKey { table_id, pk_bytes },
            start,
            table_metrics,
        ),
        TableRpcRequest::BatchGet(r) => {
            dispatch_batch_tx(services, BatchTxOp::BatchGet(r), start, table_metrics)
        }
        TableRpcRequest::BatchWrite(r) => {
            dispatch_batch_tx(services, BatchTxOp::BatchWrite(r), start, table_metrics)
        }
        TableRpcRequest::TransactWrite(r) => {
            dispatch_batch_tx(services, BatchTxOp::TransactWrite(r), start, table_metrics)
        }
        TableRpcRequest::PrepareTransact(r) => dispatch_batch_tx(
            services,
            BatchTxOp::PrepareTransact(r),
            start,
            table_metrics,
        ),
        TableRpcRequest::CommitTransact(r) => {
            dispatch_batch_tx(services, BatchTxOp::CommitTransact(r), start, table_metrics)
        }
        TableRpcRequest::AbortTransact(r) => {
            dispatch_batch_tx(services, BatchTxOp::AbortTransact(r), start, table_metrics)
        }
        TableRpcRequest::VectorQuery(r) => dispatch_vector_cdc(
            services,
            role,
            VectorCdcOp::VectorQuery(r),
            start,
            table_metrics,
        ),
        TableRpcRequest::HybridQuery(r) => dispatch_vector_cdc(
            services,
            role,
            VectorCdcOp::HybridQuery(r),
            start,
            table_metrics,
        ),
        TableRpcRequest::MultiVectorQuery(r) => dispatch_vector_cdc(
            services,
            role,
            VectorCdcOp::MultiVectorQuery(r),
            start,
            table_metrics,
        ),
        TableRpcRequest::CompactVectors(r) => dispatch_vector_cdc(
            services,
            role,
            VectorCdcOp::CompactVectors(r),
            start,
            table_metrics,
        ),
        TableRpcRequest::PollCdc(r) => dispatch_vector_cdc(
            services,
            role,
            VectorCdcOp::PollCdc(r),
            start,
            table_metrics,
        ),
        TableRpcRequest::AckCdc(r) => {
            dispatch_vector_cdc(services, role, VectorCdcOp::AckCdc(r), start, table_metrics)
        }
    }
}

fn dispatch_crud(
    services: &TableServices,
    op: CrudOp,
    start: Instant,
    table_metrics: &TableRpcMetrics,
) -> Result<Vec<u8>> {
    let (kind, resp) = match op {
        CrudOp::GetItem(r) => (
            OpKind::Read,
            services.table.get_item(&r).map(TableRpcResponse::GetItem),
        ),
        CrudOp::Query(r) => (
            OpKind::Read,
            services.table.query(&r).map(TableRpcResponse::Query),
        ),
        CrudOp::Scan(r) => (
            OpKind::Read,
            services.table.scan(&r).map(TableRpcResponse::Scan),
        ),
        CrudOp::GetMetrics(id) => (
            OpKind::Read,
            services
                .table
                .table_metrics(id)
                .map(TableRpcResponse::Metrics),
        ),
        CrudOp::PutItem(r) => (
            OpKind::Write,
            services.table.put_item(&r).map(TableRpcResponse::PutItem),
        ),
        CrudOp::UpdateItem(r) => (
            OpKind::Write,
            services
                .table
                .update_item(&r)
                .map(TableRpcResponse::UpdateItem),
        ),
        CrudOp::DeleteItem(r) => (
            OpKind::Write,
            services
                .table
                .delete_item(&r)
                .map(TableRpcResponse::DeleteItem),
        ),
        CrudOp::GetTableSchema(id) => (
            OpKind::Read,
            require_directory(services)
                .and_then(|d| d.get_table_schema(id))
                .map(TableRpcResponse::TableSchema),
        ),
        CrudOp::GetTableSchemaByName(name) => (
            OpKind::Read,
            require_directory(services)
                .and_then(|d| d.get_table_schema_by_name(&name))
                .map(TableRpcResponse::TableSchema),
        ),
        CrudOp::GetDirectory(id) => (
            OpKind::Read,
            require_directory(services)
                .and_then(|d| d.get_directory(id))
                .map(TableRpcResponse::DirectorySnapshot),
        ),
        CrudOp::RouteKey { table_id, pk_bytes } => (
            OpKind::Read,
            require_directory(services)
                .and_then(|d| d.route_key(table_id, &pk_bytes))
                .map(TableRpcResponse::PartitionRange),
        ),
    };
    record_standard_op(kind, resp, start, table_metrics)
}

fn dispatch_batch_tx(
    services: &TableServices,
    op: BatchTxOp,
    start: Instant,
    table_metrics: &TableRpcMetrics,
) -> Result<Vec<u8>> {
    let (kind, resp) = match op {
        BatchTxOp::BatchGet(r) => (
            OpKind::Read,
            services.table.batch_get(&r).map(TableRpcResponse::BatchGet),
        ),
        BatchTxOp::BatchWrite(r) => (
            OpKind::Write,
            services
                .table
                .batch_write(&r)
                .map(TableRpcResponse::BatchWrite),
        ),
        BatchTxOp::TransactWrite(r) => (
            OpKind::Write,
            services
                .table
                .transact_write(&r)
                .map(TableRpcResponse::TransactWrite),
        ),
        BatchTxOp::PrepareTransact(r) => (
            OpKind::Write,
            services
                .table
                .prepare_transact_item(&r)
                .map(TableRpcResponse::PrepareTransact),
        ),
        BatchTxOp::CommitTransact(r) => (
            OpKind::Write,
            services
                .table
                .commit_transact(&r)
                .map(|()| TableRpcResponse::Ack),
        ),
        BatchTxOp::AbortTransact(r) => (
            OpKind::Write,
            services
                .table
                .abort_transact(&r)
                .map(|()| TableRpcResponse::Ack),
        ),
    };
    record_standard_op(kind, resp, start, table_metrics)
}

fn dispatch_vector_cdc(
    services: &TableServices,
    role: Option<PeerRole>,
    op: VectorCdcOp,
    start: Instant,
    table_metrics: &TableRpcMetrics,
) -> Result<Vec<u8>> {
    match op {
        VectorCdcOp::VectorQuery(r) => {
            let res = require_vector(services)
                .and_then(|v| v.vector_query(&r))
                .map(TableRpcResponse::VectorQuery);
            table_metrics.record_vector_query(
                res.is_ok(),
                elapsed_ns_since(start),
                r.nprobe,
                r.oversample,
            );
            encode_rpc_response(&res?)
        }
        VectorCdcOp::HybridQuery(r) => {
            let res = require_vector(services)
                .and_then(|v| v.hybrid_query(&r))
                .map(TableRpcResponse::HybridQuery);
            table_metrics.record_vector_query(res.is_ok(), elapsed_ns_since(start), r.nprobe, None);
            encode_rpc_response(&res?)
        }
        VectorCdcOp::MultiVectorQuery(r) => {
            let res = require_vector(services)
                .and_then(|v| v.multi_vector_query(&r))
                .map(TableRpcResponse::MultiVectorQuery);
            table_metrics.record_vector_query(res.is_ok(), elapsed_ns_since(start), None, None);
            encode_rpc_response(&res?)
        }
        VectorCdcOp::CompactVectors(r) => {
            if let Some(peer_role) = role
                && !matches!(
                    peer_role,
                    PeerRole::Controller | PeerRole::Agent | PeerRole::Console | PeerRole::CliAdmin
                )
            {
                return Err(Error::Unauthorized);
            }
            model::io::with_class(Class::Background, || {
                run_compact_vectors(services, &r, start, table_metrics)
            })
        }
        VectorCdcOp::PollCdc(r) => record_standard_op(
            OpKind::Read,
            require_stream(services)
                .and_then(|s| s.poll_cdc(&r))
                .map(TableRpcResponse::PollCdc),
            start,
            table_metrics,
        ),
        VectorCdcOp::AckCdc(r) => record_standard_op(
            OpKind::Write,
            require_stream(services)
                .and_then(|s| s.ack_cdc(&r))
                .map(|()| TableRpcResponse::Ack),
            start,
            table_metrics,
        ),
    }
}

fn run_compact_vectors(
    services: &TableServices,
    req: &CompactVectorsReq,
    start: Instant,
    table_metrics: &TableRpcMetrics,
) -> Result<Vec<u8>> {
    let res = require_vector(services).and_then(|v| v.compact_vectors(req));
    let elapsed_ns = elapsed_ns_since(start);
    match &res {
        Ok(c) => {
            table_metrics.record_compaction(true, elapsed_ns, c.compacted_vectors, c.segment_bytes)
        }
        Err(_) => table_metrics.record_compaction(false, elapsed_ns, 0, 0),
    }
    encode_rpc_response(&TableRpcResponse::CompactVectors(res?))
}

fn dispatch_admin(
    services: &TableServices,
    bytes: &[u8],
    metrics: &crate::metrics::RpcMetrics,
) -> Result<Vec<u8>> {
    let req = decode_rpc_request(bytes)?;
    let start = Instant::now();
    let table_metrics = metrics.table();
    match req {
        TableRpcRequest::CompactVectors(r) => {
            run_compact_vectors(services, &r, start, table_metrics)
        }
        _ => Err(Error::InvalidArgument(
            "unsupported command on /v1/table/admin",
        )),
    }
}

fn dispatch_split(
    services: &TableServices,
    bytes: &[u8],
    metrics: &crate::metrics::RpcMetrics,
) -> Result<Vec<u8>> {
    let split = services
        .split
        .as_ref()
        .ok_or(Error::InvalidArgument("table split service is not mounted"))?;
    let req = table_wire::decode_split_request(bytes)?;
    let start = Instant::now();
    let (is_seal, res) = match req {
        table_wire::TableSplitRequest::FindMedianSplitKey {
            table_id,
            start_pk,
            end_pk,
        } => (
            false,
            split
                .find_median_split_key(table_id, &start_pk, end_pk.as_deref())
                .map(table_wire::TableSplitResponse::MedianSplitKey),
        ),
        table_wire::TableSplitRequest::ExportRangeSnapshot {
            table_id,
            start_pk,
            end_pk,
        } => (
            false,
            split
                .export_range_snapshot(table_id, &start_pk, end_pk.as_deref())
                .map(table_wire::TableSplitResponse::RangeSnapshot),
        ),
        table_wire::TableSplitRequest::ImportRangeSnapshot { bytes } => (
            false,
            split
                .import_range_snapshot(&bytes)
                .map(|rows| table_wire::TableSplitResponse::ImportedRows(rows as u64)),
        ),
        table_wire::TableSplitRequest::SealSplitRange {
            table_id,
            start_pk,
            end_pk,
        } => (
            true,
            split
                .seal_split_range(table_id, &start_pk, end_pk.as_deref())
                .map(table_wire::TableSplitResponse::SealedEpoch),
        ),
        table_wire::TableSplitRequest::SyncTableSchema { schema } => (
            false,
            model::io::with_class(Class::Control, || split.sync_table_schema(&schema))
                .map(|()| table_wire::TableSplitResponse::Ack),
        ),
        table_wire::TableSplitRequest::DropTableSchema { table_id } => (
            false,
            model::io::with_class(Class::Control, || split.drop_table_schema(table_id))
                .map(|()| table_wire::TableSplitResponse::Ack),
        ),
    };
    let elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    metrics
        .table()
        .record_split(res.is_ok(), is_seal, elapsed_ns);
    table_wire::encode_split_response(&res?)
}

enum OpKind {
    Read,
    Write,
}
