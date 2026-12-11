use super::{
    TableServices,
    op::{collect_request_targets, exec_rpc_request, negotiate_table_wire_version},
    require_directory, require_platform_ensure,
};
use crate::{
    metrics::RpcMetrics,
    server::{ResponseBody, ServerState, dispatch::RpcRequest, rbac, reply_error, work},
};
use contracts::table::{
    MAX_PLATFORM_WIRE_FRAME_BYTES, TableRpcRequest, TableRpcResponse, TableWireVersion,
    decode_ensure_platform_tables_request, decode_platform_rpc_request,
    encode_ensure_platform_tables_reply, encode_platform_rpc_response_versioned,
};
use hyper::Response;
use model::{Error, Result, io::Class};
use pki::PeerRole;
use std::sync::Arc;

pub(in crate::server) async fn platform_op(
    request: RpcRequest,
    role: Option<PeerRole>,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    let wire_version = negotiate_table_wire_version(request.headers());
    let (prepared, bytes) = match work::prepare_message_bounded(
        request.into_body(),
        state,
        Class::Control,
        MAX_PLATFORM_WIRE_FRAME_BYTES,
    )
    .await
    {
        Ok(prepared) => prepared,
        Err(error) => return reply_error(error),
    };
    let wire_version = match wire_version {
        Ok(version) => version,
        Err(error) => return reply_error(error),
    };
    let state_c = Arc::clone(state);
    work::run_message(prepared, move || {
        let Some(services) = &state_c.services.data.table else {
            return Err(Error::InvalidArgument("unknown RPC service path".into()));
        };
        dispatch_platform_op(services, role, &bytes, &state_c.rpc_metrics, wire_version)
    })
    .await
}

pub(in crate::server) async fn platform_ensure(
    request: RpcRequest,
    role: Option<PeerRole>,
    state: &Arc<ServerState>,
) -> Response<ResponseBody> {
    let (prepared, bytes) = match work::prepare_message_bounded(
        request.into_body(),
        state,
        Class::Control,
        MAX_PLATFORM_WIRE_FRAME_BYTES,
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
        dispatch_platform_ensure(services, role, &bytes)
    })
    .await
}

fn encode_platform_rpc_response_v1(resp: &TableRpcResponse) -> Result<Vec<u8>> {
    encode_platform_rpc_response_versioned(resp, TableWireVersion::V1)
}

fn encode_platform_rpc_response_v3(resp: &TableRpcResponse) -> Result<Vec<u8>> {
    encode_platform_rpc_response_versioned(resp, TableWireVersion::V3)
}

fn encode_platform_rpc_response_v2(resp: &TableRpcResponse) -> Result<Vec<u8>> {
    encode_platform_rpc_response_versioned(resp, TableWireVersion::V2)
}

fn dispatch_platform_op(
    services: &TableServices,
    role: Option<PeerRole>,
    bytes: &[u8],
    metrics: &RpcMetrics,
    wire_version: TableWireVersion,
) -> Result<Vec<u8>> {
    let req = decode_platform_rpc_request(bytes)?;
    authorize_platform_request(services, role, &req)?;
    let encode_resp = match wire_version {
        TableWireVersion::V1 => encode_platform_rpc_response_v1,
        TableWireVersion::V2 => encode_platform_rpc_response_v2,
        TableWireVersion::V3 => encode_platform_rpc_response_v3,
    };
    model::io::with_class(Class::Control, || {
        exec_rpc_request(services, role, req, metrics, true, encode_resp)
    })
}

fn dispatch_platform_ensure(
    services: &TableServices,
    role: Option<PeerRole>,
    bytes: &[u8],
) -> Result<Vec<u8>> {
    let req = decode_ensure_platform_tables_request(bytes)?;
    req.validate()?;
    for spec in &req.tables {
        if let Some(peer_role) = role {
            rbac::authorize_platform_table_peer(peer_role, spec.service, &spec.name, true)?;
        }
    }
    let ensure = require_platform_ensure(services)?;
    let reply = model::io::with_class(Class::Control, || ensure.ensure_platform_tables(&req))?;
    encode_ensure_platform_tables_reply(&reply)
}

fn authorize_platform_request(
    services: &TableServices,
    role: Option<PeerRole>,
    req: &TableRpcRequest,
) -> Result<()> {
    let req = req.unwrap_fenced();
    let dir = require_directory(services)?;
    if let TableRpcRequest::GetTableSchemaByName(name) = req {
        let schema = dir.get_table_schema_by_name(name)?;
        let Some(service) = schema.platform_service() else {
            return Err(Error::Unauthorized);
        };
        if let Some(peer_role) = role {
            rbac::authorize_platform_table_peer(peer_role, service, &schema.name, false)?;
        }
        return Ok(());
    }
    if matches!(
        req,
        TableRpcRequest::Scan(_)
            | TableRpcRequest::CreateTable(_)
            | TableRpcRequest::UpdateTableSchema { .. }
            | TableRpcRequest::ListTables
            | TableRpcRequest::DeleteTable(_)
    ) {
        return Err(Error::Unauthorized);
    }
    for (table_id, is_write) in collect_request_targets(req) {
        let schema = dir.get_table_schema(table_id)?;
        let Some(service) = schema.platform_service() else {
            return Err(Error::Unauthorized);
        };
        if let Some(peer_role) = role {
            rbac::authorize_platform_table_peer(peer_role, service, &schema.name, is_write)?;
        }
    }
    Ok(())
}
