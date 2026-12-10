//! Lossless mapping between the id-vault peer RPC wire DTOs (`transport::id_vault_rpc`) and the
//! `Authority` STS service-session types, so id-vault serves and `gw-function` consumes the exact
//! credential [`crate::Authority::assume_role_as_service`] persists in `_gamja.auth.sessions`.

use super::{
    TemporaryCredentials,
    assume::{AssumeRoleRequest, AssumedRoleCredentials},
};
use transport::id_vault_rpc::{AssumeRoleAsServiceRequest, ServiceStsCredentials};

impl<'a> From<&'a AssumeRoleAsServiceRequest> for AssumeRoleRequest<'a> {
    fn from(request: &'a AssumeRoleAsServiceRequest) -> Self {
        Self {
            role_arn: &request.role_arn,
            role_session_name: &request.role_session_name,
            duration_seconds: Some(request.duration_seconds),
            policy_json: request.policy.as_deref(),
            tags: &request.tags,
            ..Default::default()
        }
    }
}

impl From<AssumedRoleCredentials> for ServiceStsCredentials {
    fn from(assumed: AssumedRoleCredentials) -> Self {
        let TemporaryCredentials {
            access_key_id,
            secret_access_key,
            session_token,
            expiration,
            principal,
        } = assumed.credentials;
        Self {
            access_key_id,
            secret_access_key,
            session_token: session_token.into(),
            expiration,
            principal,
            assumed_role_id: assumed.assumed_role_id,
            assumed_role_arn: assumed.assumed_role_arn,
        }
    }
}

impl From<ServiceStsCredentials> for AssumedRoleCredentials {
    fn from(wire: ServiceStsCredentials) -> Self {
        Self {
            credentials: TemporaryCredentials {
                access_key_id: wire.access_key_id,
                secret_access_key: wire.secret_access_key,
                session_token: wire.session_token.expose_secret().to_owned(),
                expiration: wire.expiration,
                principal: wire.principal,
            },
            assumed_role_id: wire.assumed_role_id,
            assumed_role_arn: wire.assumed_role_arn,
        }
    }
}
