#![forbid(unsafe_code)]
//! Typed `:7000` `ProjectionRpcHandler` exposing `pool::projection::ProjectionStore` over
//! `/v1/projection/{read,write}`.

use contracts::projection_rpc::{ProjectionRpcReq, ProjectionRpcResp};
use model::{Error, Result};
use pool::projection::ProjectionStore;
use transport::ProjectionRpcHandler;

/// Typed `:7000` handler replacing `__gamja_projection` `StateStore` tunnel.
pub struct AgentProjectionRpc {
    projections: ProjectionStore,
}

impl AgentProjectionRpc {
    pub fn new(projections: ProjectionStore) -> Self {
        Self { projections }
    }
}

impl ProjectionRpcHandler for AgentProjectionRpc {
    fn handle(&self, req: ProjectionRpcReq) -> Result<ProjectionRpcResp> {
        match req {
            ProjectionRpcReq::List => Ok(ProjectionRpcResp::List(
                self.projections.list_projections()?,
            )),
            ProjectionRpcReq::Get(id) => match self.projections.get_projection(&id) {
                Ok(proj) => Ok(ProjectionRpcResp::Get(Some(proj))),
                Err(Error::NotFound) => Ok(ProjectionRpcResp::Get(None)),
                Err(err) => Err(err),
            },
            ProjectionRpcReq::Create(req) => Ok(ProjectionRpcResp::Create(
                self.projections.create_projection(&req)?,
            )),
            ProjectionRpcReq::Delete(req) => {
                self.projections.delete_projection(&req)?;
                Ok(ProjectionRpcResp::Unit)
            }
        }
    }
}
