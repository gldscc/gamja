//! Official AWS STS (`AWSSecurityTokenServiceV20110615`) Query XML engine backed directly by
//! `auth::Authority` (`_gamja.auth.{policies, sessions}`) with AWS-standard `ASIA...` credentials.
//!
//! Supports `AssumeRoleWithWebIdentity`, `AssumeRole`, and `GetCallerIdentity`.

use crate::{
    audit::{AuditInput, AuditLog},
    authz_bridge::{IamBridge, VerifiedCaller},
    idp::{jwks::AwsTagsClaim, oauth::OidcIdp},
    sts_xml::{JwksDoc, jwk_to_decoding_key, new_request_id, parse_sts_tags, req_param},
};
use auth::{
    identity::{Identity, IdentityProvider},
    sts::{VerifiedWebIdentityInput, assume::AssumeRoleRequest},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::iam_actions::sts as sts_act;
use jsonwebtoken::{Validation, decode, decode_header};
use model::{
    Error, Result,
    encoding::xml_escape,
    time::{format_rfc3339_utc, now_secs},
};
use parking_lot::RwLock;
use serde::Deserialize;
use std::{collections::BTreeMap, sync::Arc};

pub use crate::sts_xml::format_sts_error_xml;

#[derive(Clone, Debug, Deserialize)]
struct ExternalJwtClaims {
    iss: String,
    sub: String,
    #[serde(default)]
    exp: Option<u64>,
    #[serde(default)]
    aud: AudClaim,
    #[serde(default)]
    email_verified: Option<bool>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(rename = "https://aws.amazon.com/tags", default)]
    aws_tags: Option<AwsTagsClaim>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(untagged)]
enum AudClaim {
    #[default]
    None,
    One(String),
    Many(Vec<String>),
}

impl AudClaim {
    fn into_vec(self) -> Vec<String> {
        match self {
            Self::None => Vec::new(),
            Self::One(s) => vec![s],
            Self::Many(v) => v,
        }
    }
}

#[derive(Clone)]
pub struct StsService {
    pub iam: Arc<IamBridge>,
    pub idp: Arc<OidcIdp>,
    pub audit: Arc<AuditLog>,
    external_jwks: Arc<RwLock<BTreeMap<String, JwksDoc>>>,
}

impl StsService {
    pub fn new(iam: Arc<IamBridge>, idp: Arc<OidcIdp>, audit: Arc<AuditLog>) -> Self {
        Self {
            iam,
            idp,
            audit,
            external_jwks: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    pub fn register_external_jwks(&self, issuer: &str, jwks_json: &str) -> Result<()> {
        let doc: JwksDoc = serde_json::from_str(jwks_json)
            .map_err(|_| Error::InvalidArgument("invalid JWKS".into()))?;
        let norm = issuer.trim_end_matches('/');
        self.external_jwks.write().insert(norm.to_owned(), doc);
        self.iam.authority.register_local_issuer(norm);
        Ok(())
    }

    /// Dispatch a Query XML request (`application/x-www-form-urlencoded` or query params).
    pub async fn handle_query(
        &self,
        params: &BTreeMap<String, String>,
        caller: Option<&VerifiedCaller>,
    ) -> Result<String> {
        let action = params
            .get("Action")
            .map(String::as_str)
            .ok_or_else(|| Error::InvalidArgument("missing STS Action".into()))?;
        match action {
            "AssumeRoleWithWebIdentity" => self.assume_role_with_web_identity(params).await,
            "AssumeRole" => {
                let verified = caller.ok_or(Error::Unauthorized)?;
                self.assume_role(params, verified).await
            }
            "GetCallerIdentity" => {
                let verified = caller.ok_or(Error::Unauthorized)?;
                self.get_caller_identity(verified)
            }
            _ => Err(Error::InvalidArgument(
                format!("unsupported STS Action: {action}").into(),
            )),
        }
    }

    async fn assume_role_with_web_identity(
        &self,
        params: &BTreeMap<String, String>,
    ) -> Result<String> {
        let role_arn = req_param(params, "RoleArn")?;
        let session_name = req_param(params, "RoleSessionName")?;
        let token = req_param(params, "WebIdentityToken")?;
        let duration_seconds = parse_optional_duration(params.get("DurationSeconds"))?;
        let session_policy_json = params
            .get("Policy")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let (explicit_tags, explicit_trans) = parse_sts_tags(params);
        let source_identity = params
            .get("SourceIdentity")
            .map(String::as_str)
            .filter(|s| !s.is_empty());

        let token_info = self.verify_web_identity_token(token).await?;
        let iss = token_info.identity.issuer.clone();
        let sub = token_info.identity.subject.clone();
        let aud_str = token_info.identity.aud.first().cloned().unwrap_or_default();

        let role = self
            .iam
            .get_role_by_arn(role_arn)?
            .filter(|r| r.enabled)
            .ok_or(Error::Unauthorized)?;

        let assumed = self
            .iam
            .authority
            .issue_verified_web_identity(VerifiedWebIdentityInput {
                identity: token_info.identity,
                token_exp: token_info.token_exp,
                email_verified: token_info.email_verified,
                role_arn,
                session_name,
                duration_seconds,
                session_policy_json,
                tags: &explicit_tags,
                transitive_tag_keys: &explicit_trans,
                source_identity,
            })
            .await?;

        self.audit.record(AuditInput {
            tenant: &role.namespace,
            actor: &sub,
            action: sts_act::ASSUME_ROLE_WITH_WEB_IDENTITY,
            target: role_arn,
            outcome: "ok",
        })?;

        let req_id = new_request_id()?;
        Ok(format!(
            "<AssumeRoleWithWebIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
             <AssumeRoleWithWebIdentityResult>\
             <Credentials>\
             <AccessKeyId>{}</AccessKeyId>\
             <SecretAccessKey>{}</SecretAccessKey>\
             <SessionToken>{}</SessionToken>\
             <Expiration>{}</Expiration>\
             </Credentials>\
             <SubjectFromWebIdentityToken>{}</SubjectFromWebIdentityToken>\
             <AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser>\
             <Provider>{}</Provider>\
             <Audience>{}</Audience>\
             </AssumeRoleWithWebIdentityResult>\
             <ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata>\
             </AssumeRoleWithWebIdentityResponse>",
            xml_escape(&assumed.credentials.access_key_id),
            xml_escape(assumed.credentials.secret_access_key.expose_secret()),
            xml_escape(&assumed.credentials.session_token),
            xml_escape(&format_rfc3339_utc(assumed.credentials.expiration)),
            xml_escape(&sub),
            xml_escape(&assumed.assumed_role_id),
            xml_escape(&assumed.assumed_role_arn),
            xml_escape(&iss),
            xml_escape(&aud_str),
            xml_escape(&req_id),
        ))
    }

    async fn assume_role(
        &self,
        params: &BTreeMap<String, String>,
        caller: &VerifiedCaller,
    ) -> Result<String> {
        let role_arn = req_param(params, "RoleArn")?;
        let session_name = req_param(params, "RoleSessionName")?;
        let duration_seconds = parse_optional_duration(params.get("DurationSeconds"))?;
        let policy_json = params
            .get("Policy")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let external_id = params
            .get("ExternalId")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let source_identity = params
            .get("SourceIdentity")
            .map(String::as_str)
            .filter(|s| !s.is_empty());
        let (explicit_tags, explicit_trans) = parse_sts_tags(params);

        let caller_ak = caller.access_key_id.as_deref().ok_or(Error::Unauthorized)?;
        let signing_session = caller
            .signing_session
            .as_deref()
            .ok_or(Error::Unauthorized)?;

        let role = self
            .iam
            .get_role_by_arn(role_arn)?
            .filter(|r| r.enabled)
            .ok_or(Error::Unauthorized)?;

        let assumed = self
            .iam
            .authority
            .assume_role_with_session(
                caller_ak,
                signing_session,
                AssumeRoleRequest {
                    role_arn,
                    role_session_name: session_name,
                    duration_seconds,
                    policy_json,
                    external_id,
                    tags: &explicit_tags,
                    transitive_tag_keys: &explicit_trans,
                    source_identity,
                },
            )
            .await?;

        self.audit.record(AuditInput {
            tenant: &role.namespace,
            actor: caller.principal.arn(),
            action: sts_act::ASSUME_ROLE,
            target: role_arn,
            outcome: "ok",
        })?;

        let req_id = new_request_id()?;
        Ok(format!(
            "<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
             <AssumeRoleResult>\
             <Credentials>\
             <AccessKeyId>{}</AccessKeyId>\
             <SecretAccessKey>{}</SecretAccessKey>\
             <SessionToken>{}</SessionToken>\
             <Expiration>{}</Expiration>\
             </Credentials>\
             <AssumedRoleUser><AssumedRoleId>{}</AssumedRoleId><Arn>{}</Arn></AssumedRoleUser>\
             </AssumeRoleResult>\
             <ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata>\
             </AssumeRoleResponse>",
            xml_escape(&assumed.credentials.access_key_id),
            xml_escape(assumed.credentials.secret_access_key.expose_secret()),
            xml_escape(&assumed.credentials.session_token),
            xml_escape(&format_rfc3339_utc(assumed.credentials.expiration)),
            xml_escape(&assumed.assumed_role_id),
            xml_escape(&assumed.assumed_role_arn),
            xml_escape(&req_id),
        ))
    }

    fn get_caller_identity(&self, caller: &VerifiedCaller) -> Result<String> {
        let req_id = new_request_id()?;
        self.audit.record(AuditInput {
            tenant: caller.principal.namespace(),
            actor: caller.principal.arn(),
            action: sts_act::GET_CALLER_IDENTITY,
            target: caller.principal.arn(),
            outcome: "ok",
        })?;
        Ok(format!(
            "<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
             <GetCallerIdentityResult>\
             <UserId>{}</UserId>\
             <Account>{}</Account>\
             <Arn>{}</Arn>\
             </GetCallerIdentityResult>\
             <ResponseMetadata><RequestId>{}</RequestId></ResponseMetadata>\
             </GetCallerIdentityResponse>",
            xml_escape(caller.principal.userid()),
            xml_escape(&caller.account_id),
            xml_escape(caller.principal.arn()),
            xml_escape(&req_id),
        ))
    }

    async fn verify_web_identity_token(&self, token: &str) -> Result<VerifiedTokenIdentity> {
        // 1. Local gamja-id OIDC 1.0 IdP token.
        if let Ok(claims) = self.idp.verify_access_token(token) {
            return Ok(build_token_identity(
                claims.iss,
                claims.sub,
                vec![claims.aud],
                claims.exp.max(now_secs() + 1),
                claims.email_verified,
                claims.groups,
                claims.aws_tags,
            ));
        }

        // 2. Registered static external JWKS (if configured for this issuer).
        if let Ok(verified) = self.verify_registered_external_jwks(token) {
            return Ok(verified);
        }

        // 3. Authority external OIDC / Kubernetes workload OIDC issuers.
        let (identity, token_exp) = self
            .iam
            .authority
            .verify_external_workload_token(token)
            .await?;
        let email_verified = identity
            .claims
            .get("email_verified")
            .and_then(|v| v.first())
            .and_then(|s| s.parse::<bool>().ok());
        Ok(VerifiedTokenIdentity {
            identity,
            token_exp,
            email_verified,
        })
    }

    fn verify_registered_external_jwks(&self, token: &str) -> Result<VerifiedTokenIdentity> {
        let hdr = decode_header(token).map_err(|_| Error::Unauthorized)?;
        let kid = hdr.kid.ok_or(Error::Unauthorized)?;
        let payload_b64 = token.split('.').nth(1).ok_or(Error::Unauthorized)?;
        let payload_bytes = URL_SAFE_NO_PAD
            .decode(payload_b64)
            .map_err(|_| Error::Unauthorized)?;
        let unverified: ExternalJwtClaims =
            serde_json::from_slice(&payload_bytes).map_err(|_| Error::Unauthorized)?;
        let iss = unverified.iss.trim_end_matches('/').to_owned();
        let doc = self
            .external_jwks
            .read()
            .get(&iss)
            .cloned()
            .ok_or(Error::Unauthorized)?;
        let jwk = doc
            .keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(kid.as_str()))
            .ok_or(Error::Unauthorized)?;
        let dec_key = jwk_to_decoding_key(jwk, hdr.alg)?;
        let mut real_val = Validation::new(hdr.alg);
        real_val.set_issuer(&[&unverified.iss]);
        real_val.validate_aud = false;
        let verified = decode::<ExternalJwtClaims>(token, &dec_key, &real_val)
            .map_err(|_| Error::Unauthorized)?;
        let exp = verified.claims.exp.unwrap_or_else(|| now_secs() + 43_200);
        Ok(build_token_identity(
            verified.claims.iss,
            verified.claims.sub,
            verified.claims.aud.into_vec(),
            exp,
            verified.claims.email_verified,
            verified.claims.groups,
            verified.claims.aws_tags,
        ))
    }
}

struct VerifiedTokenIdentity {
    identity: Identity,
    token_exp: u64,
    email_verified: Option<bool>,
}

fn build_token_identity(
    iss: String,
    sub: String,
    aud: Vec<String>,
    token_exp: u64,
    email_verified: Option<bool>,
    groups: Vec<String>,
    aws_tags: Option<AwsTagsClaim>,
) -> VerifiedTokenIdentity {
    let mut tags = BTreeMap::new();
    let mut transitive_tag_keys = Vec::new();
    if let Some(aws) = aws_tags {
        for (k, vals) in aws.principal_tags {
            if let Some(first) = vals.into_iter().next() {
                tags.insert(k, first);
            }
        }
        transitive_tag_keys = aws.transitive_tag_keys;
    }
    let mut claims = BTreeMap::new();
    if !groups.is_empty() {
        claims.insert("groups".to_owned(), groups.clone());
    }
    if let Some(ev) = email_verified {
        claims.insert("email_verified".to_owned(), vec![ev.to_string()]);
    }
    let identity = Identity {
        provider: IdentityProvider::Oidc,
        issuer: iss,
        subject: sub,
        email: None,
        display_name: None,
        groups,
        roles: Vec::new(),
        claims,
        aud,
        tags,
        transitive_tag_keys,
        source_identity: None,
    };
    VerifiedTokenIdentity {
        identity,
        token_exp,
        email_verified,
    }
}

fn parse_optional_duration(raw: Option<&String>) -> Result<Option<u64>> {
    let Some(s) = raw.map(String::as_str).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let secs: u64 = s
        .parse()
        .map_err(|_| Error::InvalidArgument("invalid DurationSeconds".into()))?;
    Ok(Some(secs))
}
