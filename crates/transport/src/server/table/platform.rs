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
    MAX_PLATFORM_WIRE_FRAME_BYTES, PlatformService, ReturnValues, TableRpcRequest,
    TableRpcResponse, TableWireVersion, decode_ensure_platform_tables_request,
    decode_platform_rpc_request, encode_ensure_platform_tables_reply,
    encode_platform_rpc_response_versioned,
    platform_specs::{AUTH_DENIALS_TABLE, auth_denials_insert_condition, auth_denials_spec},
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
        if role == Some(PeerRole::GatewayS3) && *spec == auth_denials_spec() {
            continue;
        }
        if let Some(peer_role) = role {
            rbac::authorize_platform_table_peer(peer_role, spec.service, &spec.name, true)?;
        }
    }
    let ensure = require_platform_ensure(services)?;
    let reply = model::io::with_class(Class::Control, || ensure.ensure_platform_tables(&req))?;
    encode_ensure_platform_tables_reply(&reply)
}

// The pooled client needs schema and directory metadata to route the insert to its shard.
fn permits_denial_ingestion(req: &TableRpcRequest) -> bool {
    match req {
        TableRpcRequest::GetTableSchema(_) | TableRpcRequest::GetDirectory(_) => true,
        TableRpcRequest::PutItem(put) => {
            put.return_values == ReturnValues::None
                && put.condition.as_ref() == Some(&auth_denials_insert_condition())
        }
        _ => false,
    }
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
            if service == PlatformService::Auth && schema.name == AUTH_DENIALS_TABLE {
                match peer_role {
                    PeerRole::GatewayS3 if permits_denial_ingestion(req) => continue,
                    PeerRole::Agent
                    | PeerRole::Controller
                    | PeerRole::Console
                    | PeerRole::IdVault => {}
                    _ => return Err(Error::Unauthorized),
                }
            }
            rbac::authorize_platform_table_peer(peer_role, service, &schema.name, is_write)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use contracts::{
        table::{
            EnsurePlatformTablesRequest, GetItemReq, KeyScalar, PlatformTableEnsurePort,
            PutItemReq, TableKey,
        },
        test_support::MemTable,
    };

    #[test]
    fn s3_denial_grant_permits_only_insert_and_routing_metadata() -> Result<()> {
        let tables = Arc::new(MemTable::new());
        let ensured = tables.ensure_platform_tables(&EnsurePlatformTablesRequest {
            tables: vec![auth_denials_spec()],
        })?;
        let table_id = ensured.tables[0].table_id;
        let mut services = TableServices::new(tables.clone());
        services.directory = Some(tables);
        let authorize =
            |req| authorize_platform_request(&services, Some(PeerRole::GatewayS3), &req);
        let mut insert = PutItemReq {
            table_id,
            item: Default::default(),
            condition: Some(auth_denials_insert_condition()),
            return_values: ReturnValues::None,
        };
        authorize(TableRpcRequest::GetTableSchema(table_id))?;
        authorize(TableRpcRequest::GetDirectory(table_id))?;
        authorize(TableRpcRequest::PutItem(insert.clone()))?;
        insert.return_values = ReturnValues::AllOld;
        assert!(matches!(
            authorize(TableRpcRequest::PutItem(insert.clone())),
            Err(Error::Unauthorized)
        ));
        insert.return_values = ReturnValues::None;
        insert.condition = None;
        assert!(matches!(
            authorize(TableRpcRequest::PutItem(insert)),
            Err(Error::Unauthorized)
        ));
        let get = TableRpcRequest::GetItem(GetItemReq {
            table_id,
            key: TableKey {
                pk: KeyScalar::String("root".into()),
                sk: Some(KeyScalar::String("request".into())),
            },
            projection_expr: None,
            expr_attr_names: Default::default(),
            consistent_read: false,
        });
        assert!(matches!(
            authorize_platform_request(&services, Some(PeerRole::GatewayS3), &get),
            Err(Error::Unauthorized)
        ));
        authorize_platform_request(&services, Some(PeerRole::Console), &get)?;
        Ok(())
    }
}
