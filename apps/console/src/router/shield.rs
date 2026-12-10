use super::{
    AdminRouteCtx, AdminRouteMethod, AdminRouterState,
    codec::{parse_json, to_val},
};
use contracts::security_shield::ShieldPolicy;
use model::{Error, Result};
use transport::{QuarantineRequest, RestoreWormRequest, SealWormRequest, UnquarantineRequest};

impl AdminRouterState {
    pub(super) async fn handle_admin_shield(
        &self,
        ctx: AdminRouteCtx<'_>,
    ) -> Result<serde_json::Value> {
        match (ctx.method, ctx.path) {
            (AdminRouteMethod::Get, "/console/api/admin/shield/status") => {
                to_val(self.shield.status().await?)
            }
            (
                AdminRouteMethod::Post | AdminRouteMethod::Put,
                "/console/api/admin/shield/policy",
            ) => {
                let policy: ShieldPolicy = parse_json(ctx.body_bytes)?;
                to_val(self.shield.update_policy(policy).await?)
            }
            (AdminRouteMethod::Post, "/console/api/admin/shield/worm/seal") => {
                let req: SealWormRequest = parse_json(ctx.body_bytes)?;
                to_val(self.shield.seal_worm(req, ctx.principal).await?)
            }
            (AdminRouteMethod::Post, "/console/api/admin/shield/worm/restore") => {
                let req: RestoreWormRequest = parse_json(ctx.body_bytes)?;
                to_val(self.shield.restore_worm(req).await?)
            }
            (AdminRouteMethod::Post, "/console/api/admin/shield/quarantine") => {
                let req: QuarantineRequest = parse_json(ctx.body_bytes)?;
                to_val(self.shield.quarantine(req, ctx.principal).await?)
            }
            (AdminRouteMethod::Post, "/console/api/admin/shield/unquarantine") => {
                let req: UnquarantineRequest = parse_json(ctx.body_bytes)?;
                to_val(self.shield.unquarantine(req).await?)
            }
            _ => Err(Error::NotFound),
        }
    }
}
