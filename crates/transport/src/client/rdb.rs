//! Binary `:7000` `/v1/rdb/*` keep-alive RPC client over `Connection` / `DirectPeerPool` / `AgentPool`.

use super::{ClientConfig, Connection};
use contracts::rdb::{
    MAX_RDB_WIRE_FRAME_BYTES, PATH_RDB_BATCH, PATH_RDB_BEGIN, PATH_RDB_COMMIT, PATH_RDB_COPY_IN,
    PATH_RDB_COPY_OUT, PATH_RDB_EXECUTE, PATH_RDB_ROLE_INFO, PATH_RDB_ROLLBACK,
    RdbBatchExecuteResp, RdbBeginTxResp, RdbCopyOutResp, RdbError, RdbFuture, RdbIsolationLevel,
    RdbPort, RdbQueryResult, RdbRequest, RdbResponse, RdbResult, RdbResultCap, RdbRoleAuthInfo,
    RdbSessionContext, RdbTxId, RdbValue, decode_rdb_response, encode_rdb_request,
};
use model::{Result, cache::ShardedCache};
use pki::tls::ClientTlsConfig;
use std::{net::SocketAddr, sync::Arc};

const TX_AFFINITY_CACHE_CAPACITY: usize = 4096;

#[derive(Clone)]
enum RdbRpcTarget {
    Direct(Connection),
    Pooled {
        pool: crate::AgentPool,
        tx_affinity: Arc<ShardedCache<RdbTxId, SocketAddr>>,
    },
}

/// Keep-alive `:7000` `/v1/rdb/*` RPC client implementing [`RdbPort`].
///
/// Pooled handles deterministically route `(cluster, database)` operations across healthy
/// `ReplicaGroup` leaders via BLAKE3 rendezvous hashing while preserving transaction affinity
/// across `BeginTx`/`Execute`/`CommitTx`/`RollbackTx`.
#[derive(Clone)]
pub struct RdbPeerClient {
    target: RdbRpcTarget,
}

impl RdbPeerClient {
    pub fn with_config(config: ClientConfig) -> Result<Self> {
        Self::with_tls_config(config, None)
    }

    pub(crate) fn with_tls_config(
        config: ClientConfig,
        tls: Option<ClientTlsConfig>,
    ) -> Result<Self> {
        Ok(Self::from_connection(Connection::peer(config, tls)?))
    }

    pub(crate) fn from_connection(connection: Connection) -> Self {
        Self {
            target: RdbRpcTarget::Direct(connection),
        }
    }

    pub(crate) fn from_pool(pool: crate::AgentPool) -> Self {
        Self {
            target: RdbRpcTarget::Pooled {
                pool,
                tx_affinity: Arc::new(ShardedCache::new(TX_AFFINITY_CACHE_CAPACITY)),
            },
        }
    }

    fn connection(&self) -> Result<Connection> {
        match &self.target {
            RdbRpcTarget::Direct(conn) => Ok(conn.clone()),
            RdbRpcTarget::Pooled { pool, .. } => pool.primary_connection(),
        }
    }

    fn route_request(&self, req: &RdbRequest) -> Result<(Option<SocketAddr>, Connection)> {
        let RdbRpcTarget::Pooled { pool, tx_affinity } = &self.target else {
            return Ok((None, self.connection()?));
        };
        if let Some(tx_id) = request_tx_id(req)
            && let Some(addr) = tx_affinity.get(&tx_id)
        {
            return Ok((Some(addr), pool.peer_connection(addr)?));
        }
        let key = rdb_shard_key(req);
        let (addr, conn) = pool.connection_and_addr_for_key(&key)?;
        Ok((Some(addr), conn))
    }

    /// Returns `true` when `self` and `other` share the same underlying keep-alive transport.
    pub fn shares_connection(&self, other: &Self) -> bool {
        match (self.connection(), other.connection()) {
            (Ok(a), Ok(b)) => a.shares_transport(&b),
            _ => false,
        }
    }

    async fn call_raw(&self, path: &str, req: &RdbRequest) -> RdbResult<RdbResponse> {
        let payload = encode_rdb_request(req).map_err(RdbError::from_model_error)?;
        let (target_addr, connection) = self
            .route_request(req)
            .map_err(RdbError::from_model_error)?;
        let raw = connection
            .raw_binary_async(path, payload, MAX_RDB_WIRE_FRAME_BYTES)
            .await
            .map_err(RdbError::from_model_error)?;
        let resp = decode_rdb_response(&raw).map_err(RdbError::from_model_error)?;
        if let RdbRpcTarget::Pooled { tx_affinity, .. } = &self.target {
            match (req, &resp) {
                (RdbRequest::BeginTx { .. }, RdbResponse::BeginTx(beg)) => {
                    if let Some(addr) = target_addr {
                        tx_affinity.insert(beg.tx_id, addr);
                    }
                }
                (RdbRequest::CommitTx { tx_id, .. } | RdbRequest::RollbackTx { tx_id, .. }, _) => {
                    tx_affinity.remove(tx_id);
                }
                _ => {}
            }
        }
        if let RdbResponse::RdbErr(err) = resp {
            return Err(err);
        }
        Ok(resp)
    }
}

fn request_tx_id(req: &RdbRequest) -> Option<RdbTxId> {
    match req {
        RdbRequest::ExecuteStatement { session, .. }
        | RdbRequest::BatchExecute { session, .. }
        | RdbRequest::CopyIn { session, .. }
        | RdbRequest::CopyOut { session, .. } => session.tx_id,
        RdbRequest::CommitTx { tx_id, .. } | RdbRequest::RollbackTx { tx_id, .. } => Some(*tx_id),
        RdbRequest::BeginTx { .. } | RdbRequest::GetRoleAuthInfo { .. } => None,
    }
}

fn rdb_shard_key(req: &RdbRequest) -> Vec<u8> {
    let (cluster, database) = match req {
        RdbRequest::ExecuteStatement { session, .. }
        | RdbRequest::BatchExecute { session, .. }
        | RdbRequest::BeginTx { session, .. }
        | RdbRequest::CommitTx { session, .. }
        | RdbRequest::RollbackTx { session, .. }
        | RdbRequest::CopyIn { session, .. }
        | RdbRequest::CopyOut { session, .. } => {
            (session.cluster.as_str(), session.database.as_str())
        }
        RdbRequest::GetRoleAuthInfo { cluster, .. } => (cluster.as_str(), "postgres"),
    };
    let cluster = if cluster.is_empty() {
        "default"
    } else {
        cluster
    };
    let database = if database.is_empty() {
        "postgres"
    } else {
        database
    };
    let mut key = Vec::with_capacity(6 + cluster.len() + database.len());
    key.extend_from_slice(b"rdb\0");
    key.extend_from_slice(cluster.as_bytes());
    key.push(0);
    key.extend_from_slice(database.as_bytes());
    key
}

fn unexpected_resp() -> RdbError {
    RdbError::internal("unexpected RDB RPC response variant")
}

impl RdbPort for RdbPeerClient {
    fn execute_statement_capped<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
        result_cap: Option<RdbResultCap>,
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_RDB_EXECUTE,
                    &RdbRequest::ExecuteStatement {
                        session: session.clone(),
                        sql: sql.to_owned(),
                        params: params.to_vec(),
                        result_cap,
                    },
                )
                .await?
            {
                RdbResponse::Query(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn batch_execute<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_RDB_BATCH,
                    &RdbRequest::BatchExecute {
                        session: session.clone(),
                        sql: sql.to_owned(),
                        param_sets: param_sets.to_vec(),
                    },
                )
                .await?
            {
                RdbResponse::Batch(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn begin_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        isolation: RdbIsolationLevel,
        read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_RDB_BEGIN,
                    &RdbRequest::BeginTx {
                        session: session.clone(),
                        isolation,
                        read_only,
                    },
                )
                .await?
            {
                RdbResponse::BeginTx(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn commit_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_RDB_COMMIT,
                    &RdbRequest::CommitTx {
                        session: session.clone(),
                        tx_id,
                    },
                )
                .await?
            {
                RdbResponse::Ack => Ok(()),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn rollback_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_RDB_ROLLBACK,
                    &RdbRequest::RollbackTx {
                        session: session.clone(),
                        tx_id,
                    },
                )
                .await?
            {
                RdbResponse::Ack => Ok(()),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn copy_in<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_RDB_COPY_IN,
                    &RdbRequest::CopyIn {
                        session: session.clone(),
                        sql: sql.to_owned(),
                        payload: payload.to_vec(),
                    },
                )
                .await?
            {
                RdbResponse::Query(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn copy_out<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_RDB_COPY_OUT,
                    &RdbRequest::CopyOut {
                        session: session.clone(),
                        sql: sql.to_owned(),
                    },
                )
                .await?
            {
                RdbResponse::CopyOut(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        Box::pin(async move {
            match self
                .call_raw(
                    PATH_RDB_ROLE_INFO,
                    &RdbRequest::GetRoleAuthInfo {
                        cluster: cluster.to_owned(),
                        role_name: role_name.to_owned(),
                    },
                )
                .await?
            {
                RdbResponse::RoleAuthInfo(r) => Ok(r),
                _ => Err(unexpected_resp()),
            }
        })
    }
}
