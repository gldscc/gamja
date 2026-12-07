//! OIDC 1.0 / OAuth 2.1, Directory, Mail Settings, Email Verification, and Simulator HTTP routes.

use super::{
    json_error_response, json_resp, parse_form_urlencoded, parse_json, parse_json_or_empty, req_str,
};
use crate::{
    IdVaultService,
    idp::{
        crypto_auth::{
            PasskeyAssertion, verify_passkey_assertion, verify_password, verify_totp_code,
        },
        directory::CreateUserReq,
        mail::{PutEmailSettingsReq, load_email_settings, redact_settings, save_email_settings},
        oauth::IssueAuthCodeReq,
        types::{EmailDomainPolicy, OAuthClientRecord, SimulateTokenReq},
        verify_email::{SendVerificationReq, VerifyEmailReq},
    },
};
use bytes::Bytes;
use http::{HeaderMap, Method, Response, StatusCode, header};
use http_body_util::Full;
use model::{Error, Result};
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::IpAddr};

pub async fn handle_idp_route(
    svc: &IdVaultService,
    method: &Method,
    path: &str,
    query: &str,
    headers: &HeaderMap,
    body: &Bytes,
    remote_ip: Option<IpAddr>,
) -> Option<Response<Full<Bytes>>> {
    match (method.clone(), path) {
        (Method::GET, "/.well-known/openid-configuration") => {
            Some(json_resp(StatusCode::OK, &svc.idp.discovery_document()))
        }
        (Method::GET, "/.well-known/jwks.json") => Some(match svc.idp.jwks_document() {
            Ok(doc) => json_resp(StatusCode::OK, &doc),
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/v1/idp/jwks/rotate") => Some(match svc.idp.rotate_signing_key() {
            Ok((kid, _)) => json_resp(StatusCode::OK, &json!({ "kid": kid })),
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/v1/idp/tenants") => Some(match parse_json(body) {
            Ok(v) => match handle_upsert_tenant(svc, &v) {
                Ok(rec) => json_resp(StatusCode::OK, &rec),
                Err(e) => json_error_response(&e),
            },
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/v1/idp/users") => {
            Some(match serde_json::from_slice::<CreateUserReq>(body) {
                Ok(req) => match svc.dir.create_user(&req) {
                    Ok(u) => json_resp(StatusCode::OK, &u),
                    Err(e) => json_error_response(&e),
                },
                Err(_) => {
                    json_error_response(&Error::InvalidArgument("invalid CreateUserReq".into()))
                }
            })
        }
        (Method::POST, "/v1/idp/groups") => Some(match parse_json(body) {
            Ok(v) => match handle_create_group(svc, &v) {
                Ok(g) => json_resp(StatusCode::OK, &g),
                Err(e) => json_error_response(&e),
            },
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/v1/idp/groups/members") => Some(match parse_json(body) {
            Ok(v) => match handle_add_member(svc, &v) {
                Ok(m) => json_resp(StatusCode::OK, &m),
                Err(e) => json_error_response(&e),
            },
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/v1/idp/clients") => Some(match parse_json(body) {
            Ok(v) => match handle_upsert_client(svc, &v) {
                Ok(c) => json_resp(StatusCode::OK, &c),
                Err(e) => json_error_response(&e),
            },
            Err(e) => json_error_response(&e),
        }),
        (Method::GET, "/v1/idp/settings/email") => {
            let tenant = query_param(query, "tenant").unwrap_or_else(|| "default".to_owned());
            Some(match handle_get_email_settings(svc, &tenant) {
                Ok(v) => json_resp(StatusCode::OK, &v),
                Err(e) => json_error_response(&e),
            })
        }
        (Method::PUT, "/v1/idp/settings/email") => {
            let tenant = query_param(query, "tenant").unwrap_or_else(|| "default".to_owned());
            Some(match serde_json::from_slice::<PutEmailSettingsReq>(body) {
                Ok(req) => match save_email_settings(&svc.store, &svc.keys, &tenant, &req) {
                    Ok(redacted) => json_resp(StatusCode::OK, &redacted),
                    Err(e) => json_error_response(&e),
                },
                Err(_) => json_error_response(&Error::InvalidArgument(
                    "invalid PutEmailSettingsReq".into(),
                )),
            })
        }
        (Method::POST, "/v1/idp/settings/email/test") => {
            let tenant = query_param(query, "tenant").unwrap_or_else(|| "default".to_owned());
            Some(match parse_json(body) {
                Ok(v) => match handle_test_email(svc, &tenant, &v).await {
                    Ok(()) => json_resp(StatusCode::OK, &json!({ "sent": true })),
                    Err(e) => json_error_response(&e),
                },
                Err(e) => json_error_response(&e),
            })
        }
        (Method::POST, "/v1/idp/email/send-verification") => {
            Some(match serde_json::from_slice::<SendVerificationReq>(body) {
                Ok(mut req) => {
                    if req.client_ip.is_none() {
                        req.client_ip = remote_ip.map(|ip| ip.to_string());
                    }
                    match svc.email_verifier.send_verification(&svc.keys, &req).await {
                        Ok(r) => json_resp(StatusCode::OK, &r),
                        Err(e) => json_error_response(&e),
                    }
                }
                Err(_) => json_error_response(&Error::InvalidArgument(
                    "invalid SendVerificationReq".into(),
                )),
            })
        }
        (Method::POST, "/v1/idp/email/verify") => {
            Some(match serde_json::from_slice::<VerifyEmailReq>(body) {
                Ok(req) => match svc.email_verifier.verify_code(&req) {
                    Ok(r) => json_resp(StatusCode::OK, &r),
                    Err(e) => json_error_response(&e),
                },
                Err(_) => {
                    json_error_response(&Error::InvalidArgument("invalid VerifyEmailReq".into()))
                }
            })
        }
        (Method::GET, "/v1/idp/email/verify") => {
            let params = parse_form_urlencoded(query.as_bytes());
            let req = VerifyEmailReq {
                tenant: params
                    .get("tenant")
                    .cloned()
                    .unwrap_or_else(|| "default".to_owned()),
                user_id: params.get("user_id").cloned().unwrap_or_default(),
                otp: params.get("otp").cloned(),
                magic_token: params.get("magic_token").cloned(),
            };
            Some(match svc.email_verifier.verify_code(&req) {
                Ok(r) => json_resp(StatusCode::OK, &r),
                Err(e) => json_error_response(&e),
            })
        }
        (Method::POST, "/oauth2/authorize") => Some(match parse_json(body) {
            Ok(v) => match handle_oauth_authorize(svc, &v) {
                Ok(code) => json_resp(StatusCode::OK, &json!({ "code": code })),
                Err(e) => json_error_response(&e),
            },
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/oauth2/token") => Some(match handle_oauth_token(svc, headers, body) {
            Ok(tok) => json_resp(StatusCode::OK, &tok),
            Err(e) => json_error_response(&e),
        }),
        (Method::POST, "/oauth2/device_authorization") => {
            Some(match parse_form_or_json(headers, body) {
                Ok(p) => {
                    let tenant = p.get("tenant").map(String::as_str).unwrap_or("default");
                    let client_id = p.get("client_id").map(String::as_str).unwrap_or("");
                    let scope = p
                        .get("scope")
                        .map(String::as_str)
                        .unwrap_or("openid profile email");
                    match svc.idp.start_device_authorization(tenant, client_id, scope) {
                        Ok(r) => json_resp(StatusCode::OK, &r),
                        Err(e) => json_error_response(&e),
                    }
                }
                Err(e) => json_error_response(&e),
            })
        }
        (Method::POST, "/oauth2/device/approve") => Some(match parse_json(body) {
            Ok(v) => match (req_str(&v, "device_code"), req_str(&v, "user_id")) {
                (Ok(dc), Ok(uid)) => {
                    let approve = v.get("approve").and_then(Value::as_bool).unwrap_or(true);
                    match svc.idp.approve_device_code(dc, uid, approve) {
                        Ok(()) => json_resp(StatusCode::OK, &json!({ "approved": approve })),
                        Err(e) => json_error_response(&e),
                    }
                }
                (Err(e), _) | (_, Err(e)) => json_error_response(&e),
            },
            Err(e) => json_error_response(&e),
        }),
        (Method::GET, "/oauth2/userinfo") => Some(match super::bearer_or_vault_token(headers) {
            Some(tok) => match svc.idp.verify_access_token(tok) {
                Ok(claims) => json_resp(StatusCode::OK, &claims),
                Err(e) => json_error_response(&e),
            },
            None => json_error_response(&Error::Unauthorized),
        }),
        (Method::POST, "/v1/idp/simulate-token") => {
            Some(match serde_json::from_slice::<SimulateTokenReq>(body) {
                Ok(req) => match svc.idp.simulate_token(&svc.iam, &req) {
                    Ok(r) => json_resp(StatusCode::OK, &r),
                    Err(e) => json_error_response(&e),
                },
                Err(_) => {
                    json_error_response(&Error::InvalidArgument("invalid SimulateTokenReq".into()))
                }
            })
        }
        _ => None,
    }
}

fn handle_upsert_tenant(svc: &IdVaultService, v: &Value) -> Result<Value> {
    let tenant = req_str(v, "tenant")?;
    let domains = v
        .get("allowed_email_domains")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let rec = svc.dir.upsert_tenant(
        tenant,
        EmailDomainPolicy {
            allowed_email_domains: domains,
        },
    )?;
    serde_json::to_value(rec).map_err(Error::backend)
}

fn handle_create_group(svc: &IdVaultService, v: &Value) -> Result<Value> {
    let tenant = req_str(v, "tenant")?;
    let name = req_str(v, "group_name")?;
    let tags = parse_string_map(v.get("principal_tags"));
    let rec = svc.dir.create_group(tenant, name, tags)?;
    serde_json::to_value(rec).map_err(Error::backend)
}

fn handle_add_member(svc: &IdVaultService, v: &Value) -> Result<Value> {
    let tenant = req_str(v, "tenant")?;
    let user_id = req_str(v, "user_id")?;
    let group_name = req_str(v, "group_name")?;
    let ttl_secs = v.get("ttl_secs").and_then(Value::as_u64);
    let rec = svc
        .dir
        .add_group_membership(tenant, user_id, group_name, ttl_secs)?;
    serde_json::to_value(rec).map_err(Error::backend)
}

fn handle_upsert_client(svc: &IdVaultService, v: &Value) -> Result<Value> {
    let client: OAuthClientRecord =
        serde_json::from_value(v.get("client").cloned().unwrap_or_else(|| v.clone()))
            .map_err(|_| Error::InvalidArgument("invalid OAuthClientRecord".into()))?;
    let raw_secret = v.get("client_secret").and_then(Value::as_str);
    let out = svc.dir.upsert_client(client, raw_secret)?;
    serde_json::to_value(out).map_err(Error::backend)
}

fn handle_get_email_settings(svc: &IdVaultService, tenant: &str) -> Result<Value> {
    let rec = load_email_settings(&svc.store, tenant)?;
    Ok(json!({ "settings": rec.as_ref().map(redact_settings) }))
}

async fn handle_test_email(svc: &IdVaultService, tenant: &str, v: &Value) -> Result<()> {
    let to = req_str(v, "to")?;
    let cfg = load_email_settings(&svc.store, tenant)?.ok_or(Error::NotFound)?;
    crate::idp::mail::send_with_settings(
        &svc.keys,
        &cfg,
        &crate::idp::MailMessage {
            from: cfg.from_address.clone(),
            to: to.to_owned(),
            subject: "Gamja IdP email settings test".to_owned(),
            text_body: "Your Gamja IdP email transport test succeeded.".to_owned(),
        },
        None,
    )
    .await
}

fn handle_oauth_authorize(svc: &IdVaultService, v: &Value) -> Result<String> {
    let tenant = v.get("tenant").and_then(Value::as_str).unwrap_or("default");
    let user_id = req_str(v, "user_id")?;
    let user = svc
        .dir
        .get_user(tenant, user_id)?
        .ok_or(Error::Unauthorized)?;
    if let Some(pw) = v.get("password").and_then(Value::as_str) {
        let hash = user.password_hash.as_deref().ok_or(Error::Unauthorized)?;
        if !verify_password(hash, pw) {
            return Err(Error::Unauthorized);
        }
    } else if let Some(passkey) = v.get("passkey") {
        let cred_id = req_str(passkey, "credential_id_b64")?;
        let stored = user
            .passkeys
            .iter()
            .find(|p| p.credential_id_b64 == cred_id)
            .ok_or(Error::Unauthorized)?;
        verify_passkey_assertion(&PasskeyAssertion {
            alg: &stored.alg,
            pubkey_b64: &stored.pubkey_b64,
            rp_id: req_str(passkey, "rp_id")?,
            expected_challenge: req_str(passkey, "challenge")?,
            client_data_json_b64: req_str(passkey, "client_data_json_b64")?,
            authenticator_data_b64: req_str(passkey, "authenticator_data_b64")?,
            signature_b64: req_str(passkey, "signature_b64")?,
            prev_sign_count: stored.sign_count,
        })?;
    } else {
        return Err(Error::Unauthorized);
    }

    if let Some(sealed_totp) = &user.totp_sealed_b64 {
        let code = v
            .get("totp_code")
            .and_then(Value::as_str)
            .ok_or(Error::Unauthorized)?;
        let dek = svc.keys.tenant_dek(crate::tables::SYSTEM_TENANT)?;
        let env = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, sealed_totp)
            .map_err(|_| Error::corruption("corrupt TOTP base64"))?;
        let aad = format!("totp\0{tenant}\0{user_id}");
        let secret = crate::crypto::open_aead(&dek, aad.as_bytes(), &env)?;
        if !verify_totp_code(&secret, code) {
            return Err(Error::Unauthorized);
        }
    }

    let req: IssueAuthCodeReq = serde_json::from_value(v.clone())
        .map_err(|_| Error::InvalidArgument("invalid authorize request".into()))?;
    svc.idp.issue_auth_code(&req)
}

fn handle_oauth_token(
    svc: &IdVaultService,
    headers: &HeaderMap,
    body: &Bytes,
) -> Result<crate::idp::TokenResponse> {
    let p = parse_form_or_json(headers, body)?;
    let grant = p
        .get("grant_type")
        .map(String::as_str)
        .ok_or_else(|| Error::InvalidArgument("missing grant_type".into()))?;
    match grant {
        "authorization_code" => svc.idp.exchange_auth_code(
            req_map(&p, "code")?,
            req_map(&p, "client_id")?,
            req_map(&p, "redirect_uri")?,
            req_map(&p, "code_verifier")?,
        ),
        "client_credentials" => svc.idp.client_credentials(
            p.get("tenant").map(String::as_str).unwrap_or("default"),
            req_map(&p, "client_id")?,
            req_map(&p, "client_secret")?,
            p.get("scope").map(String::as_str).unwrap_or(""),
        ),
        "refresh_token" => svc
            .idp
            .refresh_token(req_map(&p, "refresh_token")?, req_map(&p, "client_id")?),
        "urn:ietf:params:oauth:grant-type:device_code" => svc
            .idp
            .exchange_device_code(req_map(&p, "device_code")?, req_map(&p, "client_id")?),
        "urn:ietf:params:oauth:grant-type:token-exchange" => svc.idp.token_exchange(
            req_map(&p, "subject_token")?,
            req_map(&p, "audience")?,
            p.get("scope").map(String::as_str).unwrap_or("openid"),
        ),
        _ => Err(Error::InvalidArgument(
            format!("unsupported grant_type: {grant}").into(),
        )),
    }
}

fn parse_form_or_json(headers: &HeaderMap, body: &Bytes) -> Result<BTreeMap<String, String>> {
    let ct = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if ct.contains("application/json") {
        let v = parse_json_or_empty(body)?;
        let mut map = BTreeMap::new();
        if let Some(obj) = v.as_object() {
            for (k, val) in obj {
                if let Some(s) = val.as_str() {
                    map.insert(k.clone(), s.to_owned());
                }
            }
        }
        Ok(map)
    } else {
        Ok(parse_form_urlencoded(body))
    }
}

fn req_map<'a>(m: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str> {
    m.get(k)
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| Error::InvalidArgument(format!("missing parameter: {k}").into()))
}

fn query_param(query: &str, name: &str) -> Option<String> {
    parse_form_urlencoded(query.as_bytes()).remove(name)
}

fn parse_string_map(v: Option<&Value>) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(obj) = v.and_then(Value::as_object) {
        for (k, val) in obj {
            if let Some(s) = val.as_str() {
                out.insert(k.clone(), s.to_owned());
            }
        }
    }
    out
}
