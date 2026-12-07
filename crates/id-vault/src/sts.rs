//! Official AWS STS (`AWSSecurityTokenServiceV20110615`) Query XML engine.
//!
//! Supports `AssumeRoleWithWebIdentity`, `AssumeRole`, and `GetCallerIdentity`.

use crate::{
    audit::{AuditInput, AuditLog},
    authz_bridge::{VaultAuthz, VaultStsSession, VerifiedCaller, merge_principal_tags, token_hash},
    crypto::seal_aead,
    idp::{jwks::AwsTagsClaim, oauth::OidcIdp},
    sts_xml::{
        JwksDoc, jwk_to_decoding_key, new_request_id, parse_duration, parse_sts_tags, req_param,
        tags_vec_to_map, validate_session_name,
    },
};
use auth::authz::pure_eval::mint_principal;
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use contracts::{
    authz::{
        AuthMethod, AuthenticatedPrincipalSpec, PolicyKind, PrincipalKind, compile_policy,
        format_assumed_role_user_arn, parse_arn,
    },
    iam_actions::sts as sts_act,
};
use jsonwebtoken::{Validation, decode, decode_header};
use model::{
    Error, Result,
    encoding::xml_escape,
    time::{format_rfc3339_utc, now_secs},
};
use parking_lot::RwLock;
use serde::Deserialize;
use std::{collections::BTreeMap, sync::Arc};
use zeroize::Zeroizing;

pub use crate::sts_xml::format_sts_error_xml;

const MAX_CHAIN_DEPTH: u8 = 4;
const SYSTEM_TENANT: &str = "__system__";

#[derive(Clone, Debug, Deserialize)]
struct ExternalJwtClaims {
    iss: String,
    sub: String,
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
    pub authz: Arc<VaultAuthz>,
    pub idp: Arc<OidcIdp>,
    pub audit: Arc<AuditLog>,
    external_jwks: Arc<RwLock<BTreeMap<String, JwksDoc>>>,
}

impl StsService {
    pub fn new(authz: Arc<VaultAuthz>, idp: Arc<OidcIdp>, audit: Arc<AuditLog>) -> Self {
        Self {
            authz,
            idp,
            audit,
            external_jwks: Arc::new(RwLock::new(BTreeMap::new())),
        }
    }

    pub fn register_external_jwks(&self, issuer: &str, jwks_json: &str) -> Result<()> {
        let doc: JwksDoc = serde_json::from_str(jwks_json)
            .map_err(|_| Error::InvalidArgument("invalid JWKS".into()))?;
        self.external_jwks
            .write()
            .insert(issuer.trim_end_matches('/').to_owned(), doc);
        Ok(())
    }

    /// Dispatch a Query XML request (`application/x-www-form-urlencoded` or query params).
    pub fn handle_query(
        &self,
        params: &BTreeMap<String, String>,
        caller: Option<&VerifiedCaller>,
    ) -> Result<String> {
        let action = params
            .get("Action")
            .map(String::as_str)
            .ok_or_else(|| Error::InvalidArgument("missing STS Action".into()))?;
        match action {
            "AssumeRoleWithWebIdentity" => self.assume_role_with_web_identity(params),
            "AssumeRole" => {
                let verified = caller.ok_or(Error::Unauthorized)?;
                self.assume_role(params, verified)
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

    fn assume_role_with_web_identity(&self, params: &BTreeMap<String, String>) -> Result<String> {
        let role_arn = req_param(params, "RoleArn")?;
        let session_name = req_param(params, "RoleSessionName")?;
        let token = req_param(params, "WebIdentityToken")?;
        validate_session_name(session_name)?;
        let role = self
            .authz
            .get_role_by_arn(role_arn)?
            .filter(|r| r.enabled)
            .ok_or(Error::Unauthorized)?;
        let duration = parse_duration(params.get("DurationSeconds"), role.max_session_secs)?;
        let session_policy = parse_session_policy(params.get("Policy"))?;
        let (explicit_tags, explicit_trans) = parse_sts_tags(params);

        let token_info = self.verify_web_identity_token(token)?;
        let mut base_tags = BTreeMap::new();
        let mut base_trans = Vec::new();
        if let Some(aws_tags) = &token_info.aws_tags {
            for (k, vals) in &aws_tags.principal_tags {
                if let Some(first) = vals.first() {
                    base_tags.insert(k.clone(), first.clone());
                }
            }
            base_trans = aws_tags.transitive_tag_keys.clone();
        }
        let (merged_tags, merged_trans) =
            merge_principal_tags(&base_tags, &base_trans, &explicit_tags, &explicit_trans)?;
        let mut claims_map = BTreeMap::new();
        if !token_info.groups.is_empty() {
            claims_map.insert("groups".to_owned(), token_info.groups);
        }
        if let Some(ev) = token_info.email_verified {
            claims_map.insert("email_verified".to_owned(), vec![ev.to_string()]);
        }
        let trust_principal = mint_principal(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: format!("arn:gamja:oidc::{}:sub/{}", role.namespace, token_info.sub),
            namespace: role.namespace.clone(),
            userid: token_info.sub.clone(),
            role_name: Some(role.name.clone()),
            role_session_name: Some(session_name.to_owned()),
            source_identity: None,
            issuer: Some(token_info.iss.clone()),
            sub: Some(token_info.sub.clone()),
            aud: token_info.aud.clone(),
            tags: merged_tags.clone(),
            transitive_tag_keys: merged_trans.clone(),
            claims: claims_map.clone(),
            auth_method: AuthMethod::OidcBearer,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        })?;
        self.authz
            .check_role_trust(crate::authz_bridge::RoleTrustCheck {
                role: &role,
                trust_principal: &trust_principal,
                action: sts_act::ASSUME_ROLE_WITH_WEB_IDENTITY,
                role_arn,
                req_tags: &tags_vec_to_map(&explicit_tags),
                external_id: None,
                email_verified: token_info.email_verified,
                require_tag_session: !explicit_tags.is_empty(),
            })?;

        let MintedStsSession {
            access_key_id: ak,
            secret_access_key: sk,
            session_token: st,
            expires_at: exp,
            assumed_role_arn: assumed_arn,
        } = self.mint_sts_session(MintStsInput {
            role_arn,
            namespace: &role.namespace,
            role_name: &role.name,
            session_name,
            userid: &token_info.sub,
            issuer: Some(token_info.iss.clone()),
            sub: Some(token_info.sub.clone()),
            aud: token_info.aud.clone(),
            tags: merged_tags,
            transitive_tag_keys: merged_trans,
            source_identity: None,
            claims: claims_map,
            session_policy_json: session_policy,
            email_verified: token_info.email_verified,
            chain_depth: 0,
            duration_secs: duration,
        })?;

        self.audit.record(AuditInput {
            tenant: &role.namespace,
            actor: &token_info.sub,
            action: sts_act::ASSUME_ROLE_WITH_WEB_IDENTITY,
            target: role_arn,
            outcome: "ok",
        })?;

        let req_id = new_request_id()?;
        let role_id = format!("{ak}:{session_name}");
        let aud_str = token_info.aud.first().map(String::as_str).unwrap_or("");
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
            xml_escape(&ak),
            xml_escape(&sk),
            xml_escape(&st),
            xml_escape(&format_rfc3339_utc(exp)),
            xml_escape(&token_info.sub),
            xml_escape(&role_id),
            xml_escape(&assumed_arn),
            xml_escape(&token_info.iss),
            xml_escape(aud_str),
            xml_escape(&req_id),
        ))
    }

    fn assume_role(
        &self,
        params: &BTreeMap<String, String>,
        caller: &VerifiedCaller,
    ) -> Result<String> {
        let role_arn = req_param(params, "RoleArn")?;
        let session_name = req_param(params, "RoleSessionName")?;
        validate_session_name(session_name)?;
        if caller.chain_depth >= MAX_CHAIN_DEPTH {
            return Err(Error::Unauthorized);
        }
        let parsed = parse_arn(role_arn)?;
        if parsed.service != "iam" {
            return Err(Error::InvalidArgument("expected IAM role ARN".into()));
        }
        let (explicit_tags, explicit_trans) = parse_sts_tags(params);
        let req_tag_map = tags_vec_to_map(&explicit_tags);
        self.authz
            .authorize_caller(caller, sts_act::ASSUME_ROLE, role_arn, &req_tag_map)?;
        if !explicit_tags.is_empty() {
            self.authz
                .authorize_caller(caller, sts_act::TAG_SESSION, role_arn, &req_tag_map)?;
        }
        let source_identity = params
            .get("SourceIdentity")
            .cloned()
            .or_else(|| caller.principal.source_identity().map(str::to_owned));
        if params.contains_key("SourceIdentity") {
            self.authz.authorize_caller(
                caller,
                sts_act::SET_SOURCE_IDENTITY,
                role_arn,
                &req_tag_map,
            )?;
        }

        // Enforce transitive tag preservation across AssumeRole chain.
        let mut inherited_tags = BTreeMap::new();
        let caller_trans = caller.principal.transitive_tag_keys();
        for tk in caller_trans {
            if req_tag_map.contains_key(tk) {
                return Err(Error::Unauthorized);
            }
            if let Some(val) = caller.principal.tags().get(tk) {
                inherited_tags.insert(tk.clone(), val.clone());
            }
        }
        let (merged_tags, merged_trans) = merge_principal_tags(
            &inherited_tags,
            caller_trans,
            &explicit_tags,
            &explicit_trans,
        )?;

        let role = self
            .authz
            .get_role_by_arn(role_arn)?
            .filter(|r| r.enabled)
            .ok_or(Error::Unauthorized)?;
        let duration = parse_duration(params.get("DurationSeconds"), role.max_session_secs)?;
        let session_policy = parse_session_policy(params.get("Policy"))?;
        let external_id = params.get("ExternalId").map(String::as_str);
        self.authz
            .check_role_trust(crate::authz_bridge::RoleTrustCheck {
                role: &role,
                trust_principal: &caller.principal,
                action: sts_act::ASSUME_ROLE,
                role_arn,
                req_tags: &req_tag_map,
                external_id,
                email_verified: caller.email_verified,
                require_tag_session: !explicit_tags.is_empty(),
            })?;

        let MintedStsSession {
            access_key_id: ak,
            secret_access_key: sk,
            session_token: st,
            expires_at: exp,
            assumed_role_arn: assumed_arn,
        } = self.mint_sts_session(MintStsInput {
            role_arn,
            namespace: &role.namespace,
            role_name: &role.name,
            session_name,
            userid: caller.principal.userid(),
            issuer: caller.principal.issuer().map(str::to_owned),
            sub: caller.principal.sub().map(str::to_owned),
            aud: caller.principal.aud().to_vec(),
            tags: merged_tags,
            transitive_tag_keys: merged_trans,
            source_identity,
            claims: caller.principal.claims().clone(),
            session_policy_json: session_policy,
            email_verified: caller.email_verified,
            chain_depth: caller.chain_depth.saturating_add(1),
            duration_secs: duration,
        })?;

        self.audit.record(AuditInput {
            tenant: &role.namespace,
            actor: caller.principal.arn(),
            action: sts_act::ASSUME_ROLE,
            target: role_arn,
            outcome: "ok",
        })?;

        let req_id = new_request_id()?;
        let role_id = format!("{ak}:{session_name}");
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
            xml_escape(&ak),
            xml_escape(&sk),
            xml_escape(&st),
            xml_escape(&format_rfc3339_utc(exp)),
            xml_escape(&role_id),
            xml_escape(&assumed_arn),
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

    fn verify_web_identity_token(&self, token: &str) -> Result<VerifiedTokenInfo> {
        if let Ok(claims) = self.idp.verify_access_token(token) {
            return Ok(VerifiedTokenInfo {
                iss: claims.iss,
                sub: claims.sub,
                aud: vec![claims.aud],
                email_verified: claims.email_verified,
                groups: claims.groups,
                aws_tags: claims.aws_tags,
            });
        }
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
        Ok(VerifiedTokenInfo {
            iss: verified.claims.iss,
            sub: verified.claims.sub,
            aud: verified.claims.aud.into_vec(),
            email_verified: verified.claims.email_verified,
            groups: verified.claims.groups,
            aws_tags: verified.claims.aws_tags,
        })
    }

    fn mint_sts_session(&self, input: MintStsInput<'_>) -> Result<MintedStsSession> {
        let mut rnd = [0u8; 48];
        getrandom::fill(&mut rnd).map_err(|_| Error::backend_message("CSPRNG failure"))?;
        let ak = format!("ASIA{}", model::hex::encode(&rnd[..8]).to_ascii_uppercase());
        let sk = Zeroizing::new(URL_SAFE_NO_PAD.encode(&rnd[8..38]));
        let st = Zeroizing::new(URL_SAFE_NO_PAD.encode(&rnd[24..48]));
        let exp = now_secs().saturating_add(input.duration_secs);
        let dek = self.authz.keys.tenant_dek(SYSTEM_TENANT)?;
        let aad = format!("sts-secret\0{ak}");
        let sealed = seal_aead(&dek, aad.as_bytes(), sk.as_bytes(), 1)?;
        let session = VaultStsSession {
            access_key_id: ak.clone(),
            secret_sealed_b64: STANDARD.encode(&sealed),
            session_token_hash: token_hash(&st),
            role_arn: input.role_arn.to_owned(),
            namespace: input.namespace.to_owned(),
            role_name: input.role_name.to_owned(),
            session_name: input.session_name.to_owned(),
            userid: input.userid.to_owned(),
            issuer: input.issuer,
            sub: input.sub,
            aud: input.aud,
            tags: input.tags,
            transitive_tag_keys: input.transitive_tag_keys,
            source_identity: input.source_identity,
            claims: input.claims,
            session_policy_json: input.session_policy_json,
            email_verified: input.email_verified,
            chain_depth: input.chain_depth,
            expires_at_sec: exp,
        };
        self.authz.save_sts_session(&session)?;
        let assumed_arn = format_assumed_role_user_arn(input.role_arn, input.session_name)?;
        Ok(MintedStsSession {
            access_key_id: ak,
            secret_access_key: sk,
            session_token: st,
            expires_at: exp,
            assumed_role_arn: assumed_arn,
        })
    }
}

struct MintedStsSession {
    access_key_id: String,
    secret_access_key: Zeroizing<String>,
    session_token: Zeroizing<String>,
    expires_at: u64,
    assumed_role_arn: String,
}

struct VerifiedTokenInfo {
    iss: String,
    sub: String,
    aud: Vec<String>,
    email_verified: Option<bool>,
    groups: Vec<String>,
    aws_tags: Option<AwsTagsClaim>,
}

struct MintStsInput<'a> {
    role_arn: &'a str,
    namespace: &'a str,
    role_name: &'a str,
    session_name: &'a str,
    userid: &'a str,
    issuer: Option<String>,
    sub: Option<String>,
    aud: Vec<String>,
    tags: BTreeMap<String, String>,
    transitive_tag_keys: Vec<String>,
    source_identity: Option<String>,
    claims: BTreeMap<String, Vec<String>>,
    session_policy_json: Option<String>,
    email_verified: Option<bool>,
    chain_depth: u8,
    duration_secs: u64,
}

fn parse_session_policy(raw: Option<&String>) -> Result<Option<String>> {
    let Some(json) = raw.filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    compile_policy(json, PolicyKind::Session)?;
    Ok(Some(json.clone()))
}
