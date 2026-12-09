//! Token & IAM policy simulation (`POST /v1/idp/simulate-token`).

use crate::{
    authz_bridge::{IamBridge, RoleTrustCheck, VerifiedCaller, account_for_ns},
    idp::{
        domain::is_email_allowed,
        jwks::{ClaimsInput, build_claims_struct},
        oauth::OidcIdp,
        types::{SimulateTokenReq, SimulateTokenResp, UserStatus},
    },
};
use auth::authz::pure_eval::mint_principal;
use contracts::{
    authz::{AuthMethod, AuthenticatedPrincipalSpec, PrincipalKind},
    iam_actions::sts,
};
use model::{Error, Result, time::now_secs};
use std::collections::BTreeMap;

pub fn simulate_token(
    idp: &OidcIdp,
    iam: &IamBridge,
    req: &SimulateTokenReq,
) -> Result<SimulateTokenResp> {
    let user = idp
        .dir
        .get_user(&req.tenant, &req.user_id)?
        .ok_or(Error::NotFound)?;
    let tenant = idp.dir.get_or_default_tenant(&req.tenant)?;
    let email_allowed = is_email_allowed(&user.email, &tenant.email_policy.allowed_email_domains)?;
    let (groups, mut tags) = idp
        .dir
        .effective_groups_and_tags(&req.tenant, &req.user_id)?;
    for (k, v) in &user.principal_tags {
        tags.insert(k.clone(), v.clone());
    }
    let scope = if req.scopes.is_empty() {
        "openid profile email".to_owned()
    } else {
        req.scopes.join(" ")
    };
    let claims = build_claims_struct(&ClaimsInput {
        issuer: &idp.issuer,
        tenant: &req.tenant,
        sub: &user.user_id,
        aud: req.client_id.as_deref().unwrap_or("simulator"),
        token_use: crate::idp::jwks::TOKEN_USE_ACCESS,
        token_purpose: crate::idp::jwks::TOKEN_PURPOSE_INTERACTIVE,
        auth_time: Some(model::time::now_secs()),
        source_aud: None,
        vault_role: None,
        email: Some(user.email.clone()),
        email_verified: Some(user.email_verified),
        groups: groups.clone(),
        scope: Some(scope),
        nonce: None,
        tags: &tags,
        session_tags: &req.session_tags,
        transitive_tag_keys: &user.transitive_tag_keys,
    })?;

    let mut role_trust_allowed = None;
    let mut action_allowed = None;
    if let Some(role_arn) = &req.role_arn {
        if let Some(role) = iam.get_role_by_arn(role_arn)? {
            let mut claim_map = BTreeMap::new();
            claim_map.insert("groups".to_owned(), groups.clone());
            claim_map.insert(
                "email_verified".to_owned(),
                vec![user.email_verified.to_string()],
            );
            let principal = mint_principal(AuthenticatedPrincipalSpec {
                kind: PrincipalKind::RoleSession,
                arn: format!("arn:gamja:sts::000000000000:assumed-role/{}/sim", role.name),
                namespace: role.namespace.clone(),
                userid: user.user_id.clone(),
                role_name: Some(role.name.clone()),
                role_session_name: Some("sim".to_owned()),
                source_identity: None,
                issuer: Some(idp.issuer.clone()),
                sub: Some(user.user_id.clone()),
                aud: vec![
                    req.client_id
                        .clone()
                        .unwrap_or_else(|| "simulator".to_owned()),
                ],
                tags: tags.clone(),
                transitive_tag_keys: user.transitive_tag_keys.clone(),
                claims: claim_map,
                auth_method: AuthMethod::OidcBearer,
                expires_at: Some(now_secs() + 3600),
                revocation_epoch: None,
                scim_active: user.status == UserStatus::Active,
                access_key_id: None,
                service_account_id: None,
                peer_node_id: None,
            })?;
            let trust_ok = iam
                .check_role_trust(RoleTrustCheck {
                    role: &role,
                    trust_principal: &principal,
                    action: sts::ASSUME_ROLE_WITH_WEB_IDENTITY,
                    role_arn,
                    req_tags: &req.session_tags,
                    external_id: None,
                    email_verified: Some(user.email_verified),
                    require_tag_session: !req.session_tags.is_empty(),
                })
                .is_ok();
            role_trust_allowed = Some(trust_ok);
            if let (Some(action), Some(resource)) = (&req.action, &req.resource) {
                let caller = VerifiedCaller {
                    principal,
                    account_id: account_for_ns(&role.namespace),
                    role_arn: Some(role_arn.clone()),
                    inline_policy_json: None,
                    session_policy_json: None,
                    email_verified: Some(user.email_verified),
                    chain_depth: 0,
                    expires_at_sec: None,
                    access_key_id: None,
                    signing_session: None,
                    source_ip: None,
                    secure_transport: None,
                };
                action_allowed = Some(
                    iam.authorize_caller(&caller, action, resource, &req.session_tags)
                        .is_ok(),
                );
            }
        } else {
            role_trust_allowed = Some(false);
        }
    }
    Ok(SimulateTokenResp {
        claims: serde_json::to_value(claims).map_err(Error::backend)?,
        groups,
        email_allowed,
        role_trust_allowed,
        action_allowed,
    })
}
