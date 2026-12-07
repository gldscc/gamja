//! Pure role-centric IAM evaluation and SigV4 credential resolution backed by
//! `_gamja.idp.{directory,tokens}` (`TablePort`) and `auth::authz::pure_eval`.

use crate::{
    crypto::{KeyHierarchy, open_aead, seal_aead},
    tables::{VaultStore, set_ttl},
};
use auth::{
    authz::{
        AuthzManifest, PolicyRef,
        pure_eval::{evaluate_policies, evaluate_trust, mint_principal},
    },
    sigv4::{SigV4Request, SigV4Verifier},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use constant_time_eq::constant_time_eq_32;
use contracts::{
    authz::{
        AuthMethod, AuthzDoc, EffectiveSetInput, MAX_PRINCIPAL_TAGS, PolicyKind, Principal,
        PrincipalKind, RequestContext, compile_policy, parse_arn,
    },
    iam_actions::sts,
};
use model::{Error, Result, time::now_ms, time::now_secs};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeroize::Zeroizing;

const PK_NS_PREFIX: &str = "AUTHZ#NS#";
const PK_POLICY_PREFIX: &str = "AUTHZ#POLICY#";
const PK_ROLE_PREFIX: &str = "AUTHZ#ROLE#";
const PK_STATIC_PREFIX: &str = "AUTHZ#STATIC#";
const PK_STS_PREFIX: &str = "STS#";
const SK_META: &str = "META";
const SYSTEM_TENANT: &str = "__system__";

pub struct RoleTrustCheck<'a> {
    pub role: &'a VaultRoleRecord,
    pub trust_principal: &'a Principal,
    pub action: &'a str,
    pub role_arn: &'a str,
    pub req_tags: &'a BTreeMap<String, String>,
    pub external_id: Option<&'a str>,
    pub email_verified: Option<bool>,
    pub require_tag_session: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultNamespaceRecord {
    pub namespace: String,
    pub boundary_policy_json: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultPolicyRecord {
    pub namespace: String,
    pub name: String,
    pub policy_json: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultRoleRecord {
    pub namespace: String,
    pub name: String,
    pub trust_policy_json: String,
    pub attached_policies: Vec<String>,
    pub inline_policy_json: Option<String>,
    pub permission_boundary: Option<String>,
    pub max_session_secs: u64,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultStaticKeyRecord {
    pub access_key_id: String,
    pub secret_sealed_b64: String,
    pub namespace: String,
    pub userid: String,
    pub role_name: Option<String>,
    pub inline_policy_json: Option<String>,
    pub enabled: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct VaultStsSession {
    pub access_key_id: String,
    pub secret_sealed_b64: String,
    pub session_token_hash: [u8; 32],
    pub role_arn: String,
    pub namespace: String,
    pub role_name: String,
    pub session_name: String,
    pub userid: String,
    pub issuer: Option<String>,
    pub sub: Option<String>,
    pub aud: Vec<String>,
    pub tags: BTreeMap<String, String>,
    pub transitive_tag_keys: Vec<String>,
    pub source_identity: Option<String>,
    pub claims: BTreeMap<String, Vec<String>>,
    pub session_policy_json: Option<String>,
    pub email_verified: Option<bool>,
    pub chain_depth: u8,
    pub expires_at_sec: u64,
}

#[derive(Clone, Debug)]
pub struct VerifiedCaller {
    pub principal: Principal,
    pub account_id: String,
    pub role_arn: Option<String>,
    pub inline_policy_json: Option<String>,
    pub session_policy_json: Option<String>,
    pub email_verified: Option<bool>,
    pub chain_depth: u8,
    pub expires_at_sec: Option<u64>,
}

pub fn token_hash(token: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"gamja-id-vault-sts-token-v1");
    h.update(token.as_bytes());
    *h.finalize().as_bytes()
}

/// Pure IAM policy/role store and SigV4 verifier backed by `_gamja.idp.{directory,tokens}`.
#[derive(Clone)]
pub struct VaultAuthz {
    pub store: VaultStore,
    pub keys: std::sync::Arc<KeyHierarchy>,
    pub region: String,
    pub max_clock_skew_secs: u64,
}

impl VaultAuthz {
    pub fn new(
        store: VaultStore,
        keys: std::sync::Arc<KeyHierarchy>,
        region: impl Into<String>,
    ) -> Self {
        Self {
            store,
            keys,
            region: region.into(),
            max_clock_skew_secs: 300,
        }
    }

    pub fn upsert_namespace(&self, rec: &VaultNamespaceRecord) -> Result<()> {
        if let Some(bp) = &rec.boundary_policy_json {
            compile_policy(bp, PolicyKind::Boundary)?;
        }
        let pk = format!("{PK_NS_PREFIX}{}", rec.namespace);
        self.store
            .put_json(self.store.ids.idp_directory, &pk, SK_META, rec, |_| {})
    }

    pub fn upsert_policy(&self, rec: &VaultPolicyRecord) -> Result<()> {
        compile_policy(&rec.policy_json, PolicyKind::Managed)?;
        let pk = format!("{PK_POLICY_PREFIX}{}", rec.namespace);
        self.store
            .put_json(self.store.ids.idp_directory, &pk, &rec.name, rec, |_| {})
    }

    pub fn upsert_role(&self, rec: &VaultRoleRecord) -> Result<()> {
        compile_policy(&rec.trust_policy_json, PolicyKind::RoleTrust)?;
        if let Some(inline) = &rec.inline_policy_json {
            compile_policy(inline, PolicyKind::Inline)?;
        }
        let pk = format!("{PK_ROLE_PREFIX}{}", rec.namespace);
        self.store
            .put_json(self.store.ids.idp_directory, &pk, &rec.name, rec, |_| {})
    }

    pub fn get_role_by_arn(&self, role_arn: &str) -> Result<Option<VaultRoleRecord>> {
        let parsed = parse_arn(role_arn)?;
        if parsed.service != "iam" {
            return Err(Error::InvalidArgument("expected IAM role ARN".into()));
        }
        let role_name = parsed
            .resource
            .strip_prefix("role/")
            .ok_or_else(|| Error::InvalidArgument("expected role/<name> ARN".into()))?;
        let ns = if parsed.namespace.is_empty() {
            "root"
        } else {
            parsed.namespace.as_str()
        };
        let pk = format!("{PK_ROLE_PREFIX}{ns}");
        self.store
            .get_json(self.store.ids.idp_directory, &pk, role_name)
    }

    pub fn create_static_key(
        &self,
        access_key_id: &str,
        secret_key: &str,
        namespace: &str,
        userid: &str,
        role_name: Option<String>,
        inline_policy_json: Option<String>,
    ) -> Result<()> {
        if let Some(inline) = &inline_policy_json {
            compile_policy(inline, PolicyKind::Inline)?;
        }
        let dek = self.keys.tenant_dek(SYSTEM_TENANT)?;
        let aad = format!("static-key\0{access_key_id}");
        let sealed = seal_aead(&dek, aad.as_bytes(), secret_key.as_bytes(), 1)?;
        let rec = VaultStaticKeyRecord {
            access_key_id: access_key_id.to_owned(),
            secret_sealed_b64: STANDARD.encode(&sealed),
            namespace: namespace.to_owned(),
            userid: userid.to_owned(),
            role_name,
            inline_policy_json,
            enabled: true,
        };
        let pk = format!("{PK_STATIC_PREFIX}{access_key_id}");
        self.store
            .put_json(self.store.ids.idp_directory, &pk, SK_META, &rec, |_| {})
    }

    pub fn save_sts_session(&self, session: &VaultStsSession) -> Result<()> {
        let pk = format!("{PK_STS_PREFIX}{}", session.access_key_id);
        let exp = Some(session.expires_at_sec);
        self.store
            .put_json(self.store.ids.idp_tokens, &pk, SK_META, session, |item| {
                set_ttl(item, exp);
            })
    }

    /// Apply a declarative [`AuthzManifest`] into `_gamja.idp.directory`.
    pub fn apply_manifest(&self, manifest: AuthzManifest) -> Result<()> {
        for ns in manifest.namespaces {
            let boundary = ns
                .boundary_policy
                .map(|p| p.into_json_string())
                .transpose()?;
            self.upsert_namespace(&VaultNamespaceRecord {
                namespace: ns.namespace,
                boundary_policy_json: boundary,
            })?;
        }
        for pol in manifest.policies {
            let policy_json = pol.policy.into_json_string()?;
            self.upsert_policy(&VaultPolicyRecord {
                namespace: pol.namespace,
                name: pol.name,
                policy_json,
            })?;
        }
        for role in manifest.roles {
            let trust_policy_json = role.trust_policy.into_json_string()?;
            let inline_policy_json = role
                .inline_policy
                .map(|p| p.into_json_string())
                .transpose()?;
            self.upsert_role(&VaultRoleRecord {
                namespace: role.namespace,
                name: role.name,
                trust_policy_json,
                attached_policies: role.attached_policies,
                inline_policy_json,
                permission_boundary: role.permission_boundary,
                max_session_secs: role.max_session_secs,
                enabled: role.enabled,
            })?;
        }
        Ok(())
    }

    /// Verify a SigV4 request for `allowed_services` (e.g. `&["sts"]`, `&["secretsmanager"]`, `&["kms"]`).
    pub fn verify_sigv4(
        &self,
        req: SigV4Request<'_>,
        allowed_services: &[&str],
    ) -> Result<VerifiedCaller> {
        let verifier = SigV4Verifier::new(&self.region, allowed_services, self.max_clock_skew_secs);
        let now = now_secs();
        let validated = verifier
            .parse_and_validate_at(req, now)
            .map_err(Error::from)?;
        let access_key = validated.access_key().to_owned();
        let supplied_tok = req
            .headers
            .get(contracts::headers::amz::SECURITY_TOKEN)
            .and_then(|v| v.to_str().ok());

        let dek = self.keys.tenant_dek(SYSTEM_TENANT)?;
        if access_key.starts_with("ASIA") {
            let pk = format!("{PK_STS_PREFIX}{access_key}");
            let session: VaultStsSession = self
                .store
                .get_json(self.store.ids.idp_tokens, &pk, SK_META)?
                .ok_or(Error::Unauthorized)?;
            if session.expires_at_sec <= now {
                return Err(Error::Unauthorized);
            }
            let tok = supplied_tok.ok_or(Error::Unauthorized)?;
            if !constant_time_eq_32(&session.session_token_hash, &token_hash(tok)) {
                return Err(Error::Unauthorized);
            }
            let env = STANDARD
                .decode(&session.secret_sealed_b64)
                .map_err(|_| Error::corruption("corrupt STS sealed secret"))?;
            let aad = format!("sts-secret\0{access_key}");
            let secret_bytes = open_aead(&dek, aad.as_bytes(), &env)?;
            let secret_str = Zeroizing::new(
                std::str::from_utf8(&secret_bytes)
                    .map_err(|_| Error::corruption("non-utf8 STS secret"))?
                    .to_owned(),
            );
            validated
                .verify_signature(secret_str.as_str())
                .map_err(Error::from)?;
            let arn = contracts::authz::format_assumed_role_user_arn(
                &session.role_arn,
                &session.session_name,
            )?;
            let principal = mint_principal(contracts::authz::AuthenticatedPrincipalSpec {
                kind: PrincipalKind::RoleSession,
                arn,
                namespace: session.namespace.clone(),
                userid: session.userid.clone(),
                role_name: Some(session.role_name.clone()),
                role_session_name: Some(session.session_name.clone()),
                source_identity: session.source_identity.clone(),
                issuer: session.issuer.clone(),
                sub: session.sub.clone(),
                aud: session.aud.clone(),
                tags: session.tags.clone(),
                transitive_tag_keys: session.transitive_tag_keys.clone(),
                claims: session.claims.clone(),
                auth_method: AuthMethod::SigV4,
                expires_at: Some(session.expires_at_sec),
                revocation_epoch: None,
                scim_active: true,
                access_key_id: Some(access_key),
                service_account_id: None,
                peer_node_id: None,
            })?;
            return Ok(VerifiedCaller {
                principal,
                account_id: account_for_ns(&session.namespace),
                role_arn: Some(session.role_arn),
                inline_policy_json: None,
                session_policy_json: session.session_policy_json,
                email_verified: session.email_verified,
                chain_depth: session.chain_depth,
                expires_at_sec: Some(session.expires_at_sec),
            });
        }

        if supplied_tok.is_some() {
            return Err(Error::Unauthorized);
        }
        let pk = format!("{PK_STATIC_PREFIX}{access_key}");
        let static_rec: VaultStaticKeyRecord = self
            .store
            .get_json(self.store.ids.idp_directory, &pk, SK_META)?
            .ok_or(Error::Unauthorized)?;
        if !static_rec.enabled {
            return Err(Error::Unauthorized);
        }
        let env = STANDARD
            .decode(&static_rec.secret_sealed_b64)
            .map_err(|_| Error::corruption("corrupt static sealed secret"))?;
        let aad = format!("static-key\0{access_key}");
        let secret_bytes = open_aead(&dek, aad.as_bytes(), &env)?;
        let secret_str = Zeroizing::new(
            std::str::from_utf8(&secret_bytes)
                .map_err(|_| Error::corruption("non-utf8 static secret"))?
                .to_owned(),
        );
        validated
            .verify_signature(secret_str.as_str())
            .map_err(Error::from)?;
        let arn = format!(
            "arn:gamja:iam::{}:static/{access_key}",
            static_rec.namespace
        );
        let principal = mint_principal(contracts::authz::AuthenticatedPrincipalSpec {
            kind: PrincipalKind::StaticKey,
            arn,
            namespace: static_rec.namespace.clone(),
            userid: static_rec.userid.clone(),
            role_name: static_rec.role_name.clone(),
            role_session_name: None,
            source_identity: None,
            issuer: None,
            sub: None,
            aud: Vec::new(),
            tags: BTreeMap::new(),
            transitive_tag_keys: Vec::new(),
            claims: BTreeMap::new(),
            auth_method: AuthMethod::SigV4,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: Some(access_key),
            service_account_id: None,
            peer_node_id: None,
        })?;
        Ok(VerifiedCaller {
            principal,
            account_id: account_for_ns(&static_rec.namespace),
            role_arn: static_rec
                .role_name
                .as_ref()
                .map(|r| format!("arn:gamja:iam::{}:role/{r}", static_rec.namespace)),
            inline_policy_json: static_rec.inline_policy_json,
            session_policy_json: None,
            email_verified: None,
            chain_depth: 0,
            expires_at_sec: None,
        })
    }

    pub fn check_role_trust(&self, input: RoleTrustCheck<'_>) -> Result<()> {
        let role = input.role;
        let trust_doc = compile_policy(&role.trust_policy_json, PolicyKind::RoleTrust)?;
        let doc_id = format!("role-trust:{}:{}", role.namespace, role.name);
        let now = now_secs();
        let ctx = RequestContext::new(input.trust_principal, input.action, input.role_arn, now)
            .with_request_tags(input.req_tags)
            .with_external_id(input.external_id)
            .with_target_role_name(Some(&role.name))
            .with_email_verified(input.email_verified);
        if !evaluate_trust(&trust_doc, &doc_id, &ctx).is_allow() {
            return Err(Error::Unauthorized);
        }
        if input.require_tag_session {
            let tag_ctx =
                RequestContext::new(input.trust_principal, sts::TAG_SESSION, input.role_arn, now)
                    .with_request_tags(input.req_tags)
                    .with_external_id(input.external_id)
                    .with_target_role_name(Some(&role.name))
                    .with_email_verified(input.email_verified);
            if !evaluate_trust(&trust_doc, &doc_id, &tag_ctx).is_allow() {
                return Err(Error::Unauthorized);
            }
        }
        Ok(())
    }

    pub fn authorize_caller(
        &self,
        caller: &VerifiedCaller,
        action: &str,
        resource: &str,
        req_tags: &BTreeMap<String, String>,
    ) -> Result<()> {
        let now = now_secs();
        if caller.expires_at_sec.is_some_and(|exp| exp <= now) {
            return Err(Error::Unauthorized);
        }
        let mut input = EffectiveSetInput::default();
        if let Some(inline) = &caller.inline_policy_json {
            input.identity_docs.push(AuthzDoc {
                doc_id: "inline".to_owned(),
                authoring_namespace: caller.principal.namespace().to_owned(),
                kind: PolicyKind::Inline,
                policy: std::sync::Arc::new(compile_policy(inline, PolicyKind::Inline)?),
            });
        }
        if let Some(role_name) = caller.principal.role_name() {
            let pk = format!("{PK_ROLE_PREFIX}{}", caller.principal.namespace());
            let role: VaultRoleRecord = self
                .store
                .get_json(self.store.ids.idp_directory, &pk, role_name)?
                .ok_or(Error::Unauthorized)?;
            if !role.enabled {
                return Err(Error::Unauthorized);
            }
            if let Some(inline) = &role.inline_policy_json {
                input.identity_docs.push(AuthzDoc {
                    doc_id: format!("role-inline:{role_name}"),
                    authoring_namespace: role.namespace.clone(),
                    kind: PolicyKind::Inline,
                    policy: std::sync::Arc::new(compile_policy(inline, PolicyKind::Inline)?),
                });
            }
            for raw_ref in &role.attached_policies {
                let pref = PolicyRef::parse(raw_ref, &role.namespace)?;
                let ppk = format!("{PK_POLICY_PREFIX}{}", pref.namespace);
                if let Some(pol) = self.store.get_json::<VaultPolicyRecord>(
                    self.store.ids.idp_directory,
                    &ppk,
                    &pref.name,
                )? {
                    input.identity_docs.push(AuthzDoc {
                        doc_id: pref.canonical_string(),
                        authoring_namespace: pol.namespace,
                        kind: PolicyKind::Managed,
                        policy: std::sync::Arc::new(compile_policy(
                            &pol.policy_json,
                            PolicyKind::Managed,
                        )?),
                    });
                }
            }
            if let Some(pb_ref) = &role.permission_boundary {
                let pref = PolicyRef::parse(pb_ref, &role.namespace)?;
                let ppk = format!("{PK_POLICY_PREFIX}{}", pref.namespace);
                if let Some(pol) = self.store.get_json::<VaultPolicyRecord>(
                    self.store.ids.idp_directory,
                    &ppk,
                    &pref.name,
                )? {
                    input.permission_boundary = Some(AuthzDoc {
                        doc_id: pref.canonical_string(),
                        authoring_namespace: pol.namespace,
                        kind: PolicyKind::Boundary,
                        policy: std::sync::Arc::new(compile_policy(
                            &pol.policy_json,
                            PolicyKind::Boundary,
                        )?),
                    });
                }
            }
        }
        if let Some(sp) = &caller.session_policy_json {
            input.session_policy = Some(AuthzDoc {
                doc_id: "session".to_owned(),
                authoring_namespace: caller.principal.namespace().to_owned(),
                kind: PolicyKind::Session,
                policy: std::sync::Arc::new(compile_policy(sp, PolicyKind::Session)?),
            });
        }
        let ns_pk = format!("{PK_NS_PREFIX}{}", caller.principal.namespace());
        if let Some(ns_rec) = self.store.get_json::<VaultNamespaceRecord>(
            self.store.ids.idp_directory,
            &ns_pk,
            SK_META,
        )? && let Some(bp) = &ns_rec.boundary_policy_json
        {
            input.namespace_boundaries.insert(
                caller.principal.namespace().to_owned(),
                AuthzDoc {
                    doc_id: format!("ns-boundary:{}", caller.principal.namespace()),
                    authoring_namespace: "root".to_owned(),
                    kind: PolicyKind::Boundary,
                    policy: std::sync::Arc::new(compile_policy(bp, PolicyKind::Boundary)?),
                },
            );
        }
        let ctx = RequestContext::new(&caller.principal, action, resource, now)
            .with_request_tags(req_tags)
            .with_email_verified(caller.email_verified);
        let decision = evaluate_policies(input, &ctx)?;
        if decision.is_allow() {
            Ok(())
        } else {
            Err(Error::Unauthorized)
        }
    }
}

pub fn account_for_ns(ns: &str) -> String {
    if ns == "root" {
        contracts::authz::AWS_ROOT_ACCOUNT_ALIAS.to_owned()
    } else {
        ns.to_owned()
    }
}

pub fn merge_principal_tags(
    base_tags: &BTreeMap<String, String>,
    base_transitive: &[String],
    explicit_tags: &[(String, String)],
    explicit_transitive: &[String],
) -> Result<(BTreeMap<String, String>, Vec<String>)> {
    let mut merged = base_tags.clone();
    for (k, v) in explicit_tags {
        if k.is_empty() || k.len() > 128 || k.chars().any(char::is_control) {
            return Err(Error::InvalidArgument("invalid STS session tag key".into()));
        }
        if v.len() > 256 || v.chars().any(char::is_control) {
            return Err(Error::InvalidArgument(
                "invalid STS session tag value".into(),
            ));
        }
        merged.insert(k.clone(), v.clone());
    }
    if merged.len() > MAX_PRINCIPAL_TAGS {
        return Err(Error::InvalidArgument("principal tags exceed limit".into()));
    }
    let mut trans = base_transitive.to_vec();
    for k in explicit_transitive {
        if !trans.contains(k) {
            trans.push(k.clone());
        }
    }
    let _ = now_ms();
    Ok((merged, trans))
}
