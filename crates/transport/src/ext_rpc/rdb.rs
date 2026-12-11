//! `:7000` `/v1/rdb/*` `RpcServiceExtension` mounting any `Arc<dyn contracts::rdb::RdbPort>`
//! on `MultiplexRouter` with zero storage-engine dependencies in `crates/transport`.

use crate::{
    rpc::frame::QosTier,
    server::{
        CustomRouteFuture, CustomRouteHandler, ExtensionContext, ExtensionRbacPolicy,
        ExtensionRoute, MultiplexRouter, RpcServiceExtension,
    },
    wire::MAX_MESSAGE,
};
use bytes::Bytes;
use contracts::rdb::{
    PATH_RDB_BATCH, PATH_RDB_BEGIN, PATH_RDB_COMMIT, PATH_RDB_COPY_IN, PATH_RDB_COPY_OUT,
    PATH_RDB_EXECUTE, PATH_RDB_ROLE_INFO, PATH_RDB_ROLLBACK, RdbPort, RdbRequest, RdbResponse,
    RdbResult, decode_rdb_request, encode_rdb_response,
};
use model::{Result, io::Class};
use pki::PeerRole;
use std::sync::Arc;

/// Allowed SPIFFE peer roles for internal `:7000` `/v1/rdb/*` RPC endpoints.
const RDB_RPC_ALLOWED_ROLES: [PeerRole; 4] = [
    PeerRole::GatewayRdb,
    PeerRole::Agent,
    PeerRole::Controller,
    PeerRole::Console,
];

const RDB_ROUTE_TABLE: &[(&str, QosTier, Class)] = &[
    (PATH_RDB_EXECUTE, QosTier::P1, Class::Other),
    (PATH_RDB_BATCH, QosTier::P1, Class::Other),
    (PATH_RDB_BEGIN, QosTier::P0, Class::Control),
    (PATH_RDB_COMMIT, QosTier::P0, Class::Other),
    (PATH_RDB_ROLLBACK, QosTier::P0, Class::Control),
    (PATH_RDB_COPY_IN, QosTier::P1, Class::Other),
    (PATH_RDB_COPY_OUT, QosTier::P1, Class::Other),
    (PATH_RDB_ROLE_INFO, QosTier::P0, Class::Control),
];

/// `:7000` `RpcServiceExtension` exposing `/v1/rdb/*` backed by [`RdbPort`].
#[derive(Clone)]
pub struct RdbRpcExtension {
    engine: Arc<dyn RdbPort>,
}

impl RdbRpcExtension {
    pub fn new(engine: Arc<dyn RdbPort>) -> Self {
        Self { engine }
    }
}

impl RpcServiceExtension for RdbRpcExtension {
    fn name(&self) -> &str {
        "gamja-rdb-v1"
    }

    fn register(&self, router: &mut MultiplexRouter) -> Result<()> {
        let handler: Arc<dyn CustomRouteHandler> = Arc::new(RdbRouteHandler {
            engine: Arc::clone(&self.engine),
        });
        let rbac = ExtensionRbacPolicy::roles(RDB_RPC_ALLOWED_ROLES);
        for (path, qos, io_class) in RDB_ROUTE_TABLE {
            router.register(
                ExtensionRoute::new(*path, rbac.clone(), Arc::clone(&handler))
                    .with_qos(*qos)
                    .with_io_class(*io_class)
                    .with_max_body_bytes(MAX_MESSAGE),
            )?;
        }
        Ok(())
    }
}

struct RdbRouteHandler {
    engine: Arc<dyn RdbPort>,
}

impl CustomRouteHandler for RdbRouteHandler {
    fn handle(&self, ctx: ExtensionContext) -> CustomRouteFuture {
        let engine = Arc::clone(&self.engine);
        Box::pin(async move {
            let req = decode_rdb_request(&ctx.body)?;
            let resp = dispatch_rdb_request(engine.as_ref(), req).await;
            let encoded = encode_rdb_response(&resp)?;
            Ok(Bytes::from(encoded))
        })
    }
}

fn map_res<T>(res: RdbResult<T>, ok: impl FnOnce(T) -> RdbResponse) -> RdbResponse {
    match res {
        Ok(v) => ok(v),
        Err(e) => RdbResponse::RdbErr(e),
    }
}

async fn dispatch_rdb_request(engine: &dyn RdbPort, req: RdbRequest) -> RdbResponse {
    match req {
        RdbRequest::ExecuteStatement {
            session,
            sql,
            params,
            result_cap,
        } => map_res(
            engine
                .execute_statement_capped(&session, &sql, &params, result_cap)
                .await,
            RdbResponse::Query,
        ),
        RdbRequest::BatchExecute {
            session,
            sql,
            param_sets,
        } => map_res(
            engine.batch_execute(&session, &sql, &param_sets).await,
            RdbResponse::Batch,
        ),
        RdbRequest::BeginTx {
            session,
            isolation,
            read_only,
        } => map_res(
            engine.begin_tx(&session, isolation, read_only).await,
            RdbResponse::BeginTx,
        ),
        RdbRequest::CommitTx { session, tx_id } => {
            map_res(engine.commit_tx(&session, tx_id).await, |()| {
                RdbResponse::Ack
            })
        }
        RdbRequest::RollbackTx { session, tx_id } => {
            map_res(engine.rollback_tx(&session, tx_id).await, |()| {
                RdbResponse::Ack
            })
        }
        RdbRequest::CopyIn {
            session,
            sql,
            payload,
        } => map_res(
            engine.copy_in(&session, &sql, &payload).await,
            RdbResponse::Query,
        ),
        RdbRequest::CopyOut { session, sql } => {
            map_res(engine.copy_out(&session, &sql).await, RdbResponse::CopyOut)
        }
        RdbRequest::GetRoleAuthInfo { cluster, role_name } => map_res(
            engine.get_role_auth_info(&cluster, &role_name).await,
            RdbResponse::RoleAuthInfo,
        ),
    }
}
