//! Hexagonal asynchronous `RdbPort` trait bridging stateless gateways (`apps/gw-rdb`)
//! and the storage-side `crates/rdb` engine over `:7000` `/v1/rdb/*`.

use super::{
    error::RdbResult,
    types::{
        RdbBatchExecuteResp, RdbBeginTxResp, RdbCopyOutResp, RdbIsolationLevel, RdbQueryResult,
        RdbRoleAuthInfo, RdbSessionContext, RdbTxId, RdbValue,
    },
};
use std::{future::Future, pin::Pin};

/// Boxed async future returned by [`RdbPort`] methods.
pub type RdbFuture<'a, T> = Pin<Box<dyn Future<Output = RdbResult<T>> + Send + 'a>>;

/// Asynchronous RDB service port implemented by `crates/rdb::RdbEngine` and `transport::RdbPeerClient`.
pub trait RdbPort: Send + Sync {
    fn execute_statement<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        params: &'a [RdbValue],
    ) -> RdbFuture<'a, RdbQueryResult>;

    fn batch_execute<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp>;

    fn begin_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        isolation: RdbIsolationLevel,
        read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp>;

    fn commit_tx<'a>(&'a self, session: &'a RdbSessionContext, tx_id: RdbTxId)
    -> RdbFuture<'a, ()>;

    fn rollback_tx<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()>;

    fn copy_in<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
        payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult>;

    fn copy_out<'a>(
        &'a self,
        session: &'a RdbSessionContext,
        sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp>;

    fn get_role_auth_info<'a>(
        &'a self,
        cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo>;
}
