//! AWS STS Query XML, Secrets Manager (`secretsmanager.*`), KMS (`TrentService.*`),
//! Vault/ESO (`/v1/secret/data/*`, `/v1/auth/{kubernetes,jwt}/login`), and PKI/SSH routes.

use super::{
    amz_json_resp, bearer_or_vault_token, json_error_response, json_resp, parse_form_urlencoded,
    parse_json, status_for_error,
};
use crate::{
    IdVaultService,
    authz_bridge::{VerifiedCaller, account_for_ns},
    pki_ssh::{IssueCertRequest, SignSshRequest},
    secrets::SecretRequestOpts,
    sts::format_sts_error_xml,
};
use auth::{authz::pure_eval::mint_principal, sigv4::SigV4Request};
use bytes::Bytes;
use contracts::authz::{AuthMethod, AuthenticatedPrincipalSpec, PrincipalKind};
use http::{HeaderMap, Method, Response, StatusCode, header};
use http_body_util::Full;
use model::{Error, Result, time::now_secs};
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::IpAddr};

pub async fn handle_aws_and_vault_route(
    svc: &IdVaultService,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    remote_ip: Option<IpAddr>,
) -> Response<Full<Bytes>> {
    // 1. AWS JSON 1.1 Targets (`X-Amz-Target: secretsmanager.*` | `TrentService.*`)
    if method == Method::POST
        && let Some(target) = headers.get("x-amz-target").and_then(|v| v.to_str().ok())
    {
        if let Some(op) = target.strip_prefix("secretsmanager.") {
            let ctx = HttpReqCtx {
                method,
                path,
                query,
                headers,
                body,
                remote_ip,
            };
            let caller = match verify_sigv4(svc, ctx, &["secretsmanager"]).await {
                Ok(c) => c,
                Err(e) => return amz_error_resp(&e),
            };
            let json_body = match parse_json(body) {
                Ok(v) => v,
                Err(e) => return amz_error_resp(&e),
            };
            let opts = extract_secret_opts(headers);
            return match svc.secrets.handle_target(op, &json_body, &caller, &opts) {
                Ok(v) => amz_json_resp(StatusCode::OK, &v),
                Err(e) => amz_error_resp(&e),
            };
        }
        if let Some(op) = target.strip_prefix("TrentService.") {
            let ctx = HttpReqCtx {
                method,
                path,
                query,
                headers,
                body,
                remote_ip,
            };
            let caller = match verify_sigv4(svc, ctx, &["kms"]).await {
                Ok(c) => c,
                Err(e) => return amz_error_resp(&e),
            };
            let json_body = match parse_json(body) {
                Ok(v) => v,
                Err(e) => return amz_error_resp(&e),
            };
            return match svc.kms.handle_target(op, &json_body, &caller) {
                Ok(v) => amz_json_resp(StatusCode::OK, &v),
                Err(e) => amz_error_resp(&e),
            };
        }
    }

    // 2. AWS STS Query XML (`POST /` or `POST /sts`)
    if method == Method::POST && (path == "/" || path == "/sts") {
        let mut params = parse_form_urlencoded(query.as_bytes());
        params.extend(parse_form_urlencoded(body));
        let action = params.get("Action").map(String::as_str).unwrap_or("");
        let caller = if action == "AssumeRoleWithWebIdentity" {
            None
        } else {
            let ctx = HttpReqCtx {
                method,
                path,
                query,
                headers,
                body,
                remote_ip,
            };
            match verify_sigv4(svc, ctx, &["sts"]).await {
                Ok(c) => Some(c),
                Err(e) => return xml_error_resp(&e),
            }
        };
        return match svc.sts.handle_query(&params, caller.as_ref()).await {
            Ok(xml) => xml_resp(StatusCode::OK, xml),
            Err(e) => xml_error_resp(&e),
        };
    }

    // 3. Vault/ESO KV v2 (`/v1/secret/data/<path>`)
    if let Some(secret_path) = path.strip_prefix("/v1/secret/data/") {
        let ctx = HttpReqCtx {
            method,
            path,
            query,
            headers,
            body,
            remote_ip,
        };
        let caller = match authenticate_sigv4_or_bearer(svc, ctx, &["secretsmanager"]).await {
            Ok(c) => c,
            Err(e) => return json_error_response(&e),
        };
        let opts = extract_secret_opts(headers);
        let res = match *method {
            Method::GET => svc.secrets.vault_kv_get(secret_path, &caller, &opts),
            Method::POST | Method::PUT => match parse_json(body) {
                Ok(v) => svc.secrets.vault_kv_put(secret_path, &v, &caller, &opts),
                Err(e) => Err(e),
            },
            Method::DELETE => svc.secrets.vault_kv_delete(secret_path, &caller, &opts),
            _ => Err(Error::InvalidArgument(
                "unsupported method on /v1/secret/data".into(),
            )),
        };
        return match res {
            Ok(v) => json_resp(StatusCode::OK, &v),
            Err(e) => json_error_response(&e),
        };
    }

    // 4. Vault/ESO Kubernetes / JWT Auth Login (`/v1/auth/{kubernetes,jwt}/login`)
    if method == Method::POST
        && (path == "/v1/auth/kubernetes/login" || path == "/v1/auth/jwt/login")
    {
        return match handle_vault_jwt_login(svc, body) {
            Ok(v) => json_resp(StatusCode::OK, &v),
            Err(e) => json_error_response(&e),
        };
    }

    // 5. Dynamic PKI (`POST /v1/pki/issue/<role>`)
    if method == Method::POST
        && let Some(role) = path.strip_prefix("/v1/pki/issue/")
    {
        let ctx = HttpReqCtx {
            method,
            path,
            query,
            headers,
            body,
            remote_ip,
        };
        let caller = match authenticate_sigv4_or_bearer(svc, ctx, &["pki"]).await {
            Ok(c) => c,
            Err(e) => return json_error_response(&e),
        };
        return match serde_json::from_slice::<IssueCertRequest>(body) {
            Ok(req) => match svc.pki_ssh.issue_certificate(role, &req, &caller) {
                Ok(r) => json_resp(StatusCode::OK, &r),
                Err(e) => json_error_response(&e),
            },
            Err(_) => {
                json_error_response(&Error::InvalidArgument("invalid IssueCertRequest".into()))
            }
        };
    }

    // 6. Dynamic SSH CA (`POST /v1/ssh/sign/<role>`)
    if method == Method::POST
        && let Some(role) = path.strip_prefix("/v1/ssh/sign/")
    {
        let ctx = HttpReqCtx {
            method,
            path,
            query,
            headers,
            body,
            remote_ip,
        };
        let caller = match authenticate_sigv4_or_bearer(svc, ctx, &["ssh"]).await {
            Ok(c) => c,
            Err(e) => return json_error_response(&e),
        };
        return match serde_json::from_slice::<SignSshRequest>(body) {
            Ok(req) => match svc.pki_ssh.sign_ssh_key(role, &req, &caller) {
                Ok(r) => json_resp(StatusCode::OK, &r),
                Err(e) => json_error_response(&e),
            },
            Err(_) => json_error_response(&Error::InvalidArgument("invalid SignSshRequest".into())),
        };
    }

    json_error_response(&Error::NotFound)
}

fn handle_vault_jwt_login(svc: &IdVaultService, body: &Bytes) -> Result<Value> {
    let v = parse_json(body)?;
    let jwt = v
        .get("jwt")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::InvalidArgument("missing jwt".into()))?;
    let role_name = v
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::InvalidArgument("missing role".into()))?;
    let claims = svc.idp.verify_access_token(jwt)?;
    if let Some(req_tenant) = v.get("tenant").and_then(Value::as_str)
        && req_tenant != claims.tenant
    {
        return Err(Error::Unauthorized);
    }
    let resp = svc
        .idp
        .mint_vault_role_token(&svc.iam, jwt, role_name, "openid profile email")?;
    Ok(json!({
        "auth": {
            "client_token": resp.access_token,
            "lease_duration": resp.expires_in,
            "renewable": false,
            "metadata": { "role": role_name, "tenant": claims.tenant, "sub": claims.sub }
        }
    }))
}

struct HttpReqCtx<'a> {
    method: &'a Method,
    path: &'a str,
    query: &'a str,
    headers: &'a HeaderMap,
    body: &'a Bytes,
    remote_ip: Option<IpAddr>,
}

async fn verify_sigv4(
    svc: &IdVaultService,
    ctx: HttpReqCtx<'_>,
    services: &[&str],
) -> Result<VerifiedCaller> {
    svc.iam
        .verify_sigv4_with_peer(
            SigV4Request {
                method: ctx.method.as_str(),
                path: ctx.path,
                query: ctx.query,
                headers: ctx.headers,
                body: ctx.body.as_ref(),
            },
            services,
            ctx.remote_ip,
        )
        .await
}

async fn authenticate_sigv4_or_bearer(
    svc: &IdVaultService,
    ctx: HttpReqCtx<'_>,
    services: &[&str],
) -> Result<VerifiedCaller> {
    if ctx.headers.contains_key(header::AUTHORIZATION)
        && ctx
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|s| s.starts_with("AWS4-HMAC-SHA256"))
    {
        return verify_sigv4(svc, ctx, services).await;
    }
    let tok = bearer_or_vault_token(ctx.headers).ok_or(Error::Unauthorized)?;
    let claims = svc.idp.verify_vault_bearer_token(tok)?;
    let role_name = claims
        .vault_role
        .as_deref()
        .filter(|r| !r.is_empty())
        .ok_or(Error::Unauthorized)?;
    let user = svc
        .dir
        .get_user(&claims.tenant, &claims.sub)?
        .ok_or(Error::Unauthorized)?;
    if user.status != crate::idp::UserStatus::Active {
        return Err(Error::Unauthorized);
    }
    let role_arn =
        crate::idp::vault_token::evaluate_vault_role_trust(&svc.iam, &claims, role_name)?;
    let (tags, trans) = crate::idp::vault_token::extract_effective_tags(&claims);
    let source_aud = claims.source_aud.clone().ok_or(Error::Unauthorized)?;
    let session_name = format!("vault-jwt-{}", claims.sub);
    let principal = mint_principal(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: format!(
            "arn:gamja:sts::{}:assumed-role/{role_name}/{session_name}",
            claims.tenant
        ),
        namespace: claims.tenant.clone(),
        userid: claims.sub.clone(),
        role_name: Some(role_name.to_owned()),
        role_session_name: Some(session_name),
        source_identity: None,
        issuer: Some(claims.iss),
        sub: Some(claims.sub),
        aud: vec![source_aud],
        tags,
        transitive_tag_keys: trans,
        claims: BTreeMap::new(),
        auth_method: AuthMethod::OidcBearer,
        expires_at: Some(claims.exp.max(now_secs() + 1)),
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })?;
    let transport = svc.iam.resolve_transport(ctx.remote_ip, ctx.headers, false);
    Ok(VerifiedCaller {
        account_id: account_for_ns(&claims.tenant),
        principal,
        role_arn: Some(role_arn),
        inline_policy_json: None,
        session_policy_json: None,
        email_verified: claims.email_verified,
        chain_depth: 0,
        expires_at_sec: Some(claims.exp),
        access_key_id: None,
        signing_session: None,
        source_ip: transport.source_ip,
        secure_transport: transport.secure_transport,
    })
}

fn extract_secret_opts(headers: &HeaderMap) -> SecretRequestOpts {
    let branch = headers
        .get("x-gamja-branch")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let as_of_ms = headers
        .get("x-gamja-as-of")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok());
    SecretRequestOpts { branch, as_of_ms }
}

fn aws_status_for_error(err: &Error) -> StatusCode {
    match err {
        Error::Unauthorized => StatusCode::FORBIDDEN,
        _ => status_for_error(err),
    }
}

fn amz_error_resp(err: &Error) -> Response<Full<Bytes>> {
    let code = match err {
        Error::Unauthorized => "AccessDeniedException",
        Error::NotFound => "ResourceNotFoundException",
        Error::Conflict(_) => "ResourceExistsException",
        Error::InvalidArgument(_) => "InvalidParameterException",
        _ => "InternalServiceError",
    };
    amz_json_resp(
        aws_status_for_error(err),
        &json!({ "__type": code, "message": err.to_string(), "Message": err.to_string() }),
    )
}

fn xml_resp(status: StatusCode, xml: String) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/xml")
        .body(Full::new(Bytes::from(xml)))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new())))
}

fn xml_error_resp(err: &Error) -> Response<Full<Bytes>> {
    let code = match err {
        Error::Unauthorized => "AccessDenied",
        Error::InvalidArgument(_) => "InvalidParameterValue",
        _ => "InternalFailure",
    };
    xml_resp(
        aws_status_for_error(err),
        format_sts_error_xml(code, &err.to_string()),
    )
}
