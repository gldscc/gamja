use super::{TableServices, elapsed_ns_since, require_vector};
use crate::{
    metrics::{RpcMetrics, TableRpcMetrics},
    server::{ResponseBody, ServerState, dispatch::RpcRequest, reply_error, work},
};
use contracts::table::{
    CompactVectorsReq, MAX_WIRE_FRAME_BYTES, TableRpcRequest, TableRpcResponse, decode_rpc_request,
    encode_rpc_response,
};
use hyper::Response;
use model::{Error, Result, io::Class};
use std::{sync::Arc, time::Instant};

pub(in crate::server) async fn admin(
    request: RpcRequest,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    let (prepared, bytes) = match work::prepare_message_bounded(
        request.into_body(),
        state,
        Class::Background,
        MAX_WIRE_FRAME_BYTES,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => return reply_error(error),
    };
    let state_c = Arc::clone(state);
    work::run_message(prepared, move || {
        let Some(services) = &state_c.services.data.table else {
            return Err(Error::InvalidArgument("unknown RPC service path".into()));
        };
        dispatch_admin(services, &bytes, &state_c.rpc_metrics)
    })
    .await
}

pub(super) fn run_compact_vectors(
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

fn dispatch_admin(services: &TableServices, bytes: &[u8], metrics: &RpcMetrics) -> Result<Vec<u8>> {
    let req = decode_rpc_request(bytes)?;
    let start = Instant::now();
    let table_metrics = metrics.table();
    match req {
        TableRpcRequest::CompactVectors(r) => {
            run_compact_vectors(services, &r, start, table_metrics)
        }
        _ => Err(Error::InvalidArgument(
            "unsupported command on /v1/table/admin".into(),
        )),
    }
}
