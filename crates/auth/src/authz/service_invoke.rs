//! Authenticated internal service-principal invocation signing and verification.
//!
//! Used by stateless gateways (e.g., `gw-s3` -> `gw-function`) to invoke target resources as a
//! verified AWS service principal (such as `s3.amazonaws.com`) carrying tamper-proof
//! `aws:SourceArn` and `aws:SourceAccount` context derived from the cluster's shared `Authority`.

use crate::Authority;
use contracts::{
    authz::{AuthMethod, AuthenticatedPrincipalSpec, Principal, PrincipalKind, validate_namespace},
    headers,
};
use http::HeaderMap;
use model::{Error, Result, crypto::ct_eq};
use ring::hmac;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const SERVICE_INVOKE_DOMAIN: &[u8] = b"gamja-service-invocation-v1";
const MAX_CLOCK_SKEW_SECS: u64 = 300;
const ALLOWED_SERVICE_PRINCIPALS: &[&str] = &["s3.amazonaws.com"];

/// Verified source context carried on an internal service-principal invocation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceInvocationClaims {
    pub service_principal: String,
    pub source_arn: String,
    pub source_account: String,
}

/// Authenticated internal service-principal invocation.
#[derive(Clone, Debug)]
pub struct VerifiedServiceInvocation {
    pub principal: Principal,
    pub claims: ServiceInvocationClaims,
}

/// Returns `true` when the request carries internal service-invocation authentication headers.
pub fn has_service_invocation_headers(headers_map: &HeaderMap) -> bool {
    headers_map.contains_key(headers::SERVICE_PRINCIPAL)
        || headers_map.contains_key(headers::SERVICE_SIGNATURE)
}

/// Construct a validated `PrincipalKind::Service` identity inside `crates/auth`.
pub fn mint_service_principal(service_id: &str, namespace: &str) -> Result<Principal> {
    validate_service_principal_id(service_id)?;
    validate_namespace(namespace)?;
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::Service,
        arn: format!("arn:gamja:iam::{namespace}:service/{service_id}"),
        namespace: namespace.to_owned(),
        userid: service_id.to_owned(),
        role_name: None,
        role_session_name: None,
        source_identity: None,
        issuer: None,
        sub: None,
        aud: Vec::new(),
        tags: BTreeMap::new(),
        transitive_tag_keys: Vec::new(),
        claims: BTreeMap::new(),
        auth_method: AuthMethod::Service,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
}

/// Compute signed internal service-invocation headers bound to method, path, invocation type,
/// source context, timestamp, and body SHA-256.
pub fn sign_service_invocation_headers(
    authority: &Authority,
    method: &str,
    path: &str,
    invocation_type: &str,
    claims: &ServiceInvocationClaims,
    body: &[u8],
    now_secs: u64,
) -> Result<Vec<(&'static str, String)>> {
    validate_claims(claims)?;
    let sig = compute_signature(
        authority,
        method,
        path,
        invocation_type,
        claims,
        body,
        now_secs,
    );
    Ok(vec![
        (headers::SERVICE_PRINCIPAL, claims.service_principal.clone()),
        (headers::SOURCE_ARN, claims.source_arn.clone()),
        (headers::SOURCE_ACCOUNT, claims.source_account.clone()),
        (headers::SERVICE_TIMESTAMP, now_secs.to_string()),
        (headers::SERVICE_SIGNATURE, sig),
    ])
}

/// Verify signed internal service-invocation headers and return the authenticated service
/// [`Principal`] and verified source claims. Fails closed on missing, expired, or invalid MACs.
pub fn verify_service_invocation_headers(
    authority: &Authority,
    method: &str,
    path: &str,
    invocation_type: &str,
    headers_map: &HeaderMap,
    body: &[u8],
    now_secs: u64,
) -> Result<VerifiedServiceInvocation> {
    let service_principal = required_header(headers_map, headers::SERVICE_PRINCIPAL)?;
    let source_arn = required_header(headers_map, headers::SOURCE_ARN)?;
    let source_account = required_header(headers_map, headers::SOURCE_ACCOUNT)?;
    let ts_raw = required_header(headers_map, headers::SERVICE_TIMESTAMP)?;
    let sig_raw = required_header(headers_map, headers::SERVICE_SIGNATURE)?;

    let ts: u64 = ts_raw.parse().map_err(|_| Error::Unauthorized)?;
    if now_secs.abs_diff(ts) > MAX_CLOCK_SKEW_SECS {
        return Err(Error::Unauthorized);
    }

    let claims = ServiceInvocationClaims {
        service_principal: service_principal.to_owned(),
        source_arn: source_arn.to_owned(),
        source_account: source_account.to_owned(),
    };
    validate_claims(&claims).map_err(|_| Error::Unauthorized)?;

    let expected = compute_signature(authority, method, path, invocation_type, &claims, body, ts);
    if !ct_eq(expected.as_bytes(), sig_raw.as_bytes()) {
        return Err(Error::Unauthorized);
    }

    let principal = mint_service_principal(&claims.service_principal, &claims.source_account)?;
    Ok(VerifiedServiceInvocation { principal, claims })
}

fn validate_service_principal_id(service_id: &str) -> Result<()> {
    if ALLOWED_SERVICE_PRINCIPALS
        .iter()
        .any(|allowed| allowed.eq_ignore_ascii_case(service_id))
    {
        Ok(())
    } else {
        Err(Error::InvalidArgument(
            format!("unsupported internal service principal '{service_id}'").into(),
        ))
    }
}

fn validate_claims(claims: &ServiceInvocationClaims) -> Result<()> {
    validate_service_principal_id(&claims.service_principal)?;
    validate_namespace(&claims.source_account)?;
    if claims.source_arn.is_empty()
        || claims.source_arn.len() > 2048
        || claims.source_arn.chars().any(char::is_control)
    {
        return Err(Error::InvalidArgument("invalid source ARN".into()));
    }
    Ok(())
}

fn required_header<'a>(headers_map: &'a HeaderMap, name: &'static str) -> Result<&'a str> {
    let mut all = headers_map.get_all(name).iter();
    let first = all.next().ok_or(Error::Unauthorized)?;
    if all.next().is_some() {
        return Err(Error::Unauthorized);
    }
    first.to_str().map_err(|_| Error::Unauthorized)
}

fn compute_signature(
    authority: &Authority,
    method: &str,
    path: &str,
    invocation_type: &str,
    claims: &ServiceInvocationClaims,
    body: &[u8],
    timestamp: u64,
) -> String {
    let key = authority.derive_domain_key(SERVICE_INVOKE_DOMAIN);
    let body_hash = model::hex::encode(&Sha256::digest(body));
    let mac_key = hmac::Key::new(hmac::HMAC_SHA256, &*key);
    let mut ctx = hmac::Context::with_key(&mac_key);
    let ts_str = timestamp.to_string();
    for part in [
        method,
        path,
        invocation_type,
        claims.service_principal.as_str(),
        claims.source_arn.as_str(),
        claims.source_account.as_str(),
        ts_str.as_str(),
        body_hash.as_str(),
    ] {
        ctx.update((part.len() as u64).to_be_bytes().as_slice());
        ctx.update(part.as_bytes());
    }
    model::hex::encode(ctx.sign().as_ref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, test_support::CountingMemTable};
    use std::sync::Arc;

    #[tokio::test]
    async fn sign_and_verify_service_invocation_round_trip() {
        let mem = Arc::new(CountingMemTable::default());
        let authority = Authority::new(
            mem.into_client(),
            Config::new("https://auth.example.test").unwrap(),
        )
        .await
        .unwrap();
        let claims = ServiceInvocationClaims {
            service_principal: "s3.amazonaws.com".to_owned(),
            source_arn: "arn:aws:s3:::photos".to_owned(),
            source_account: "team-a".to_owned(),
        };
        let body = br#"{"Records":[]}"#;
        let now = 1_700_000_000;
        let signed = sign_service_invocation_headers(
            &authority,
            "POST",
            "/2015-03-31/functions/arn:aws:lambda:us-east-1:team-a:function:thumb/invocations",
            "Event",
            &claims,
            body,
            now,
        )
        .unwrap();
        let mut map = HeaderMap::new();
        for (k, v) in signed {
            map.insert(
                http::header::HeaderName::from_static(k),
                http::HeaderValue::from_str(&v).unwrap(),
            );
        }
        assert!(has_service_invocation_headers(&map));

        let verified = verify_service_invocation_headers(
            &authority,
            "POST",
            "/2015-03-31/functions/arn:aws:lambda:us-east-1:team-a:function:thumb/invocations",
            "Event",
            &map,
            body,
            now + 60,
        )
        .unwrap();
        assert_eq!(verified.principal.kind(), PrincipalKind::Service);
        assert_eq!(verified.principal.userid(), "s3.amazonaws.com");
        assert_eq!(verified.principal.namespace(), "team-a");
        assert_eq!(verified.claims, claims);

        // Tampered body fails closed.
        assert!(
            verify_service_invocation_headers(
                &authority,
                "POST",
                "/2015-03-31/functions/arn:aws:lambda:us-east-1:team-a:function:thumb/invocations",
                "Event",
                &map,
                b"{}",
                now + 60,
            )
            .is_err()
        );

        // Expired timestamp fails closed.
        assert!(
            verify_service_invocation_headers(
                &authority,
                "POST",
                "/2015-03-31/functions/arn:aws:lambda:us-east-1:team-a:function:thumb/invocations",
                "Event",
                &map,
                body,
                now + 301,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn service_principal_resource_policy_evaluates_source_arn_and_account() {
        let mem = Arc::new(CountingMemTable::default());
        let authority = Authority::new(
            mem.into_client(),
            Config::new("https://auth.example.test").unwrap(),
        )
        .await
        .unwrap();
        let principal = mint_service_principal("s3.amazonaws.com", "team-a").unwrap();
        let policy = r#"{
            "Version": "2012-10-17",
            "Id": "default",
            "Statement": [{
                "Sid": "s3-trigger",
                "Effect": "Allow",
                "Principal": { "Service": "s3.amazonaws.com" },
                "Action": "lambda:InvokeFunction",
                "Resource": "arn:aws:lambda:us-east-1:team-a:function:thumb",
                "Condition": {
                    "ArnLike": { "AWS:SourceArn": "arn:aws:s3:::photos" },
                    "StringEquals": { "AWS:SourceAccount": "team-a" }
                }
            }]
        }"#;
        let authorizer = authority.authorizer();
        let resource = "arn:aws:lambda:us-east-1:team-a:function:thumb";

        // Matching bucket ARN + account -> Allow.
        let mut req = crate::authz::AuthzRequest::new("lambda:InvokeFunction", resource);
        req.source_arn = Some("arn:aws:s3:::photos");
        req.source_account = Some("team-a");
        req.resource_policy_json = Some(policy);
        req.resource_policy_namespace = Some("team-a");
        assert!(authorizer.authorize(&principal, &req).unwrap().is_allow());

        // Mismatched SourceArn -> Deny.
        let mut bad_arn = req.clone();
        bad_arn.source_arn = Some("arn:aws:s3:::other-bucket");
        assert!(
            !authorizer
                .authorize(&principal, &bad_arn)
                .unwrap()
                .is_allow()
        );

        // Mismatched SourceAccount -> Deny.
        let mut bad_acct = req.clone();
        bad_acct.source_account = Some("team-b");
        assert!(
            !authorizer
                .authorize(&principal, &bad_acct)
                .unwrap()
                .is_allow()
        );

        // No resource policy -> Deny.
        let mut no_pol = req;
        no_pol.resource_policy_json = None;
        assert!(
            !authorizer
                .authorize(&principal, &no_pol)
                .unwrap()
                .is_allow()
        );
    }
}
