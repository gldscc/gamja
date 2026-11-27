//! Server handlers for `/v1/table/op`, `/v1/table/admin`, and `/v1/table/split`
//! using strict `GJTB01` / `GJTBS1` binary framing bounded by `MemoryReserve`.

use super::{ResponseBody, ServerState, dispatch::RpcRequest, work};
use crate::{pki::PeerRole, wire::table as table_wire};
use contracts::table::{
    MAX_WIRE_FRAME_BYTES, PartitionDirectoryPort, StreamConsumerPort, TableId, TablePort,
    TableRpcRequest, TableRpcResponse, TableSchema, VectorSearchPort, decode_rpc_request,
    encode_rpc_response,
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

fn dispatch_op(
    services: &TableServices,
    role: Option<PeerRole>,
    bytes: &[u8],
    metrics: &crate::metrics::RpcMetrics,
) -> Result<Vec<u8>> {
    let req = decode_rpc_request(bytes)?;
    let start = Instant::now();
    let table_metrics = metrics.table();

    let (kind, resp) = match req {
        TableRpcRequest::GetItem(r) => (
            OpKind::Read,
            services.table.get_item(&r).map(TableRpcResponse::GetItem),
        ),
        TableRpcRequest::Query(r) => (
            OpKind::Read,
            services.table.query(&r).map(TableRpcResponse::Query),
        ),
        TableRpcRequest::Scan(r) => (
            OpKind::Read,
            services.table.scan(&r).map(TableRpcResponse::Scan),
        ),
        TableRpcRequest::BatchGet(r) => (
            OpKind::Read,
            services.table.batch_get(&r).map(TableRpcResponse::BatchGet),
        ),
        TableRpcRequest::GetMetrics(id) => (
            OpKind::Read,
            services
                .table
                .table_metrics(id)
                .map(TableRpcResponse::Metrics),
        ),
        TableRpcRequest::PutItem(r) => (
            OpKind::Write,
            services.table.put_item(&r).map(TableRpcResponse::PutItem),
        ),
        TableRpcRequest::UpdateItem(r) => (
            OpKind::Write,
            services
                .table
                .update_item(&r)
                .map(TableRpcResponse::UpdateItem),
        ),
        TableRpcRequest::DeleteItem(r) => (
            OpKind::Write,
            services
                .table
                .delete_item(&r)
                .map(TableRpcResponse::DeleteItem),
        ),
        TableRpcRequest::BatchWrite(r) => (
            OpKind::Write,
            services
                .table
                .batch_write(&r)
                .map(TableRpcResponse::BatchWrite),
        ),
        TableRpcRequest::TransactWrite(r) => (
            OpKind::Write,
            services
                .table
                .transact_write(&r)
                .map(TableRpcResponse::TransactWrite),
        ),
        TableRpcRequest::PrepareTransact(r) => (
            OpKind::Write,
            services
                .table
                .prepare_transact_item(&r)
                .map(TableRpcResponse::PrepareTransact),
        ),
        TableRpcRequest::CommitTransact(r) => (
            OpKind::Write,
            services
                .table
                .commit_transact(&r)
                .map(|()| TableRpcResponse::Ack),
        ),
        TableRpcRequest::AbortTransact(r) => (
            OpKind::Write,
            services
                .table
                .abort_transact(&r)
                .map(|()| TableRpcResponse::Ack),
        ),
        TableRpcRequest::VectorQuery(r) => {
            let nprobe = r.nprobe;
            let oversample = r.oversample;
            let res = services
                .vector
                .as_ref()
                .ok_or(Error::InvalidArgument(
                    "vector search service is not mounted",
                ))
                .and_then(|v| v.vector_query(&r))
                .map(TableRpcResponse::VectorQuery);
            let elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            table_metrics.record_vector_query(res.is_ok(), elapsed_ns, nprobe, oversample);
            return encode_rpc_response(&res?);
        }
        TableRpcRequest::HybridQuery(r) => {
            let nprobe = r.nprobe;
            let res = services
                .vector
                .as_ref()
                .ok_or(Error::InvalidArgument(
                    "vector search service is not mounted",
                ))
                .and_then(|v| v.hybrid_query(&r))
                .map(TableRpcResponse::HybridQuery);
            let elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            table_metrics.record_vector_query(res.is_ok(), elapsed_ns, nprobe, None);
            return encode_rpc_response(&res?);
        }
        TableRpcRequest::MultiVectorQuery(r) => {
            let res = services
                .vector
                .as_ref()
                .ok_or(Error::InvalidArgument(
                    "vector search service is not mounted",
                ))
                .and_then(|v| v.multi_vector_query(&r))
                .map(TableRpcResponse::MultiVectorQuery);
            let elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            table_metrics.record_vector_query(res.is_ok(), elapsed_ns, None, None);
            return encode_rpc_response(&res?);
        }
        TableRpcRequest::CompactVectors(r) => {
            if let Some(peer_role) = role
                && !matches!(
                    peer_role,
                    PeerRole::Controller | PeerRole::Agent | PeerRole::Console | PeerRole::CliAdmin
                )
            {
                return Err(Error::Unauthorized);
            }
            let res = model::io::with_class(Class::Background, || {
                services
                    .vector
                    .as_ref()
                    .ok_or(Error::InvalidArgument(
                        "vector search service is not mounted",
                    ))
                    .and_then(|v| v.compact_vectors(&r))
            });
            let elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            match &res {
                Ok(c) => table_metrics.record_compaction(
                    true,
                    elapsed_ns,
                    c.compacted_vectors,
                    c.segment_bytes,
                ),
                Err(_) => table_metrics.record_compaction(false, elapsed_ns, 0, 0),
            }
            return encode_rpc_response(&TableRpcResponse::CompactVectors(res?));
        }
        TableRpcRequest::GetTableSchema(id) => (
            OpKind::Read,
            services
                .directory
                .as_ref()
                .ok_or(Error::InvalidArgument(
                    "partition directory service is not mounted",
                ))
                .and_then(|d| d.get_table_schema(id))
                .map(TableRpcResponse::TableSchema),
        ),
        TableRpcRequest::GetTableSchemaByName(name) => (
            OpKind::Read,
            services
                .directory
                .as_ref()
                .ok_or(Error::InvalidArgument(
                    "partition directory service is not mounted",
                ))
                .and_then(|d| d.get_table_schema_by_name(&name))
                .map(TableRpcResponse::TableSchema),
        ),
        TableRpcRequest::GetDirectory(id) => (
            OpKind::Read,
            services
                .directory
                .as_ref()
                .ok_or(Error::InvalidArgument(
                    "partition directory service is not mounted",
                ))
                .and_then(|d| d.get_directory(id))
                .map(TableRpcResponse::DirectorySnapshot),
        ),
        TableRpcRequest::RouteKey { table_id, pk_bytes } => (
            OpKind::Read,
            services
                .directory
                .as_ref()
                .ok_or(Error::InvalidArgument(
                    "partition directory service is not mounted",
                ))
                .and_then(|d| d.route_key(table_id, &pk_bytes))
                .map(TableRpcResponse::PartitionRange),
        ),
        TableRpcRequest::PollCdc(r) => (
            OpKind::Read,
            services
                .stream
                .as_ref()
                .ok_or(Error::InvalidArgument("CDC stream service is not mounted"))
                .and_then(|s| s.poll_cdc(&r))
                .map(TableRpcResponse::PollCdc),
        ),
        TableRpcRequest::AckCdc(r) => (
            OpKind::Write,
            services
                .stream
                .as_ref()
                .ok_or(Error::InvalidArgument("CDC stream service is not mounted"))
                .and_then(|s| s.ack_cdc(&r))
                .map(|()| TableRpcResponse::Ack),
        ),
    };

    let elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    match kind {
        OpKind::Read => table_metrics.record_read(resp.is_ok(), elapsed_ns),
        OpKind::Write => table_metrics.record_write(resp.is_ok(), elapsed_ns),
    }
    encode_rpc_response(&resp?)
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
            let res = services
                .vector
                .as_ref()
                .ok_or(Error::InvalidArgument(
                    "vector search service is not mounted",
                ))
                .and_then(|v| v.compact_vectors(&r));
            let elapsed_ns = start.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            match &res {
                Ok(c) => table_metrics.record_compaction(
                    true,
                    elapsed_ns,
                    c.compacted_vectors,
                    c.segment_bytes,
                ),
                Err(_) => table_metrics.record_compaction(false, elapsed_ns, 0, 0),
            }
            encode_rpc_response(&TableRpcResponse::CompactVectors(res?))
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
