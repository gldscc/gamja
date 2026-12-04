//! Short-lived scoped STS credential issuance for User Space callers.
//!
//! Delegates strictly to `auth::Authority::issue_user_sts(...)` so all User Space `GJAS...`
//! credentials are persisted under the single STS authority and validated identically in
//! `Authority::signing_session()`, `Authority::authorize()`, `Authority::revoke()`, and live
//! `QuarantineSet` checks.

use super::{ApiResult, UserApiError, UserOpsService};
use crate::{router::user::UserHttpAuth, user_tables_ops::eval_effective_rules};
use auth::sts::{IssueUserStsRequest, UserStsScope};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StsCredentialsRequest {
    pub duration_secs: u64,
    pub scope: String,
    #[serde(default)]
    pub role_session_name: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct StsCredentialsResponse {
    pub access_key_id: String,
    #[serde(serialize_with = "contracts::secret::serialize_exposed")]
    pub secret_access_key: contracts::SecretString,
    pub session_token: String,
    pub expiration: u64,
    pub scope: String,
    pub arn: Option<String>,
}

impl UserOpsService {
    pub async fn issue_sts_credentials(
        &self,
        auth: &UserHttpAuth,
        req: StsCredentialsRequest,
    ) -> ApiResult<StsCredentialsResponse> {
        let scope = UserStsScope::parse(&req.scope)?;
        if self.is_rbac_configured().await?
            && !auth.is_admin
            && auth
                .effective_rules()
                .iter()
                .any(|r| r.effect == "deny" && r.resource == "credentials")
            && !eval_effective_rules(auth.effective_rules(), "credentials", "create", "*")
        {
            return Err(UserApiError::Forbidden("STS issuance denied by RBAC"));
        }

        let issued = self
            .authority
            .issue_user_sts(IssueUserStsRequest {
                cookie: &auth.cookie,
                csrf: &auth.csrf_token,
                duration_seconds: req.duration_secs,
                scope,
                role_session_name: req.role_session_name.as_deref(),
            })
            .await?;

        Ok(StsCredentialsResponse {
            access_key_id: issued.credentials.access_key_id,
            secret_access_key: issued.credentials.secret_access_key,
            session_token: issued.credentials.session_token,
            expiration: issued.credentials.expiration,
            scope: issued.scope,
            arn: Some(issued.arn),
        })
    }
}
