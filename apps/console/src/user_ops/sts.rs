//! Short-lived scoped STS credential issuance for User Space callers.

use super::{ApiResult, UserApiError, UserOpsService, now_secs};
use crate::{
    encode_hex, http_router::user_routes::UserHttpAuth, user_tables_ops::eval_effective_rules,
};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use model::Error;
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
    pub secret_access_key: String,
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
        if !(900..=43_200).contains(&req.duration_secs) {
            return Err(
                Error::InvalidArgument("STS duration_secs must be within 900..=43200").into(),
            );
        }
        let scope = req.scope.trim().to_ascii_lowercase();
        if !matches!(scope.as_str(), "all" | "s3" | "dynamodb") {
            return Err(Error::InvalidArgument("STS scope must be all, s3, or dynamodb").into());
        }
        let session_name = match req
            .role_session_name
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(name) => {
                if !(2..=64).contains(&name.len())
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_+=,.@-".contains(&b))
                {
                    return Err(Error::InvalidArgument("invalid STS role_session_name").into());
                }
                name.to_owned()
            }
            None => auth
                .principal
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || "_+=,.@-".contains(*c))
                .take(64)
                .collect::<String>(),
        };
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

        let mut rnd = [0u8; 16];
        getrandom::fill(&mut rnd).map_err(|e| Error::Backend(Box::new(e)))?;
        let access_key_id = format!("GJAS{}", encode_hex(&rnd).to_ascii_uppercase());
        let expiration = now_secs().saturating_add(req.duration_secs);
        let secret_access_key = STANDARD.encode(self.hmac_sign(
            b"gamja-user-sts-secret-v1",
            format!("{access_key_id}:{}:{scope}:{expiration}", auth.principal).as_bytes(),
        )?);
        let claims = format!(
            "v1.{}.{scope}.{expiration}.{access_key_id}.{session_name}",
            auth.principal
        );
        let sig =
            URL_SAFE_NO_PAD.encode(self.hmac_sign(b"gamja-user-sts-token-v1", claims.as_bytes())?);
        let session_token = format!("{}.{sig}", URL_SAFE_NO_PAD.encode(claims.as_bytes()));
        let role_label = if session_name.is_empty() {
            "user"
        } else {
            &session_name
        };
        let arn = Some(format!(
            "arn:aws:sts::000000000000:assumed-role/gamja-user-{scope}/{role_label}"
        ));
        Ok(StsCredentialsResponse {
            access_key_id,
            secret_access_key,
            session_token,
            expiration,
            scope,
            arn,
        })
    }
}
