//! Multi-partition Two-Phase Commit (2PC) coordinator adapter for `TransactWriteItems`,
//! delegating all 2PC orchestration to the canonical [`transport::table_2pc::Table2pcCoordinator`] SSOT.

mod executor;
mod phases;

pub use executor::PartitionExecutor;

use crate::error::DynamoError;
use contracts::table::{TransactWriteReq, TransactWriteResp};
use executor::GatewayTx2pcResolver;
use phases::map_tx2pc_error;
use std::sync::Arc;
use transport::table_2pc::Table2pcCoordinator;

/// Stateless 2PC coordinator adapter mapping canonical [`Table2pcCoordinator`] outcomes into
/// DynamoDB JSON 1.0 [`DynamoError`] responses.
pub struct TransactCoordinator {
    executor: Arc<dyn PartitionExecutor>,
}

impl TransactCoordinator {
    pub fn new(executor: Arc<dyn PartitionExecutor>) -> Self {
        Self { executor }
    }

    pub fn execute(
        &self,
        req: &TransactWriteReq,
    ) -> std::result::Result<TransactWriteResp, DynamoError> {
        let resolver = GatewayTx2pcResolver::new(self.executor.as_ref());
        Table2pcCoordinator::execute(&resolver, req)
            .map_err(|err| map_tx2pc_error(err, resolver.take_error(), req))
    }
}

#[cfg(test)]
mod tests;
