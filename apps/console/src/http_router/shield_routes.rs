use super::{
    RouterState,
    codec::{parse_json, to_val},
};
use contracts::security_shield::ShieldPolicy;
use model::{Error, Result};
use transport::{QuarantineRequest, RestoreWormRequest, SealWormRequest, UnquarantineRequest};

impl RouterState {
    pub(super) async fn handle_admin_shield(
        &self,
        is_get: bool,
        is_post: bool,
        is_put: bool,
        path: &str,
        body_bytes: &[u8],
        principal: &str,
    ) -> Result<serde_json::Value> {
        match (is_get, is_post, is_put, path) {
            (true, false, false, "/console/api/admin/shield/status") => {
                to_val(self.shield.status().await?)
            }
            (false, true, false, "/console/api/admin/shield/policy")
            | (false, false, true, "/console/api/admin/shield/policy") => {
                let policy: ShieldPolicy = parse_json(body_bytes)?;
                to_val(self.shield.update_policy(policy).await?)
            }
            (false, true, false, "/console/api/admin/shield/worm/seal") => {
                let req: SealWormRequest = parse_json(body_bytes)?;
                to_val(self.shield.seal_worm(req, principal).await?)
            }
            (false, true, false, "/console/api/admin/shield/worm/restore") => {
                let req: RestoreWormRequest = parse_json(body_bytes)?;
                to_val(self.shield.restore_worm(req).await?)
            }
            (false, true, false, "/console/api/admin/shield/quarantine") => {
                let req: QuarantineRequest = parse_json(body_bytes)?;
                to_val(self.shield.quarantine(req, principal).await?)
            }
            (false, true, false, "/console/api/admin/shield/unquarantine") => {
                let req: UnquarantineRequest = parse_json(body_bytes)?;
                to_val(self.shield.unquarantine(req).await?)
            }
            _ => Err(Error::NotFound),
        }
    }
}
