//! Auto-RAG peer RPCs: resolve as an execution role without issuing STS credentials, and
//! import legacy keys into the single reserved secret-name prefix.

use super::*;
use crate::authz_bridge::{RoleTrustCheck, account_for_ns};
use auth::{
    VerificationFreshness,
    authz::{ActorAuthority, AuthzRequest, UpsertRoleInput, pure_eval::mint_principal},
};
use contracts::{
    authz::{
        Arn, AuthMethod, AuthenticatedPrincipalSpec, BEDROCK_SERVICE_PRINCIPAL, Principal,
        PrincipalKind, canonical_role_key, normalize_account_to_namespace, parse_arn,
        validate_namespace,
    },
    auto_rag::validate_policy_id,
    iam_actions::sts as sts_act,
    table::{ConditionCheck, TableConflict},
    validation::{MAX_OBJECT_KEY_BYTES, non_empty_text},
};
use transport::id_vault_rpc::{
    ImportAutoRagSecretRequest, ImportedAutoRagSecret, ResolveServiceSecretRequest,
    ResolvedServiceSecret, Service,
};

const SECRET_PREFIX: &str = "_gamja/auto-rag/";
const ROLE_NAME: &str = "gamja-auto-rag-service-role";
const SESSION_NAME: &str = "auto-rag";

impl SecretsManager {
    pub(crate) fn resolve_service_secret(
        &self,
        request: ResolveServiceSecretRequest,
        service_principal: &'static str,
    ) -> Result<ResolvedServiceSecret> {
        self.resolve_service_secret_inner(request, service_principal, || {})
    }

    #[cfg(test)]
    pub(crate) fn resolve_service_secret_between_checks(
        &self,
        request: ResolveServiceSecretRequest,
        service_principal: &'static str,
        between_checks: impl FnOnce(),
    ) -> Result<ResolvedServiceSecret> {
        self.resolve_service_secret_inner(request, service_principal, between_checks)
    }

    fn resolve_service_secret_inner(
        &self,
        request: ResolveServiceSecretRequest,
        service_principal: &'static str,
        between_checks: impl FnOnce(),
    ) -> Result<ResolvedServiceSecret> {
        let tenant = normalize_account_to_namespace(&request.account_id);
        let target = parse_arn(&request.secret_arn).ok();
        let actor = canonical_role_key(&request.role_arn)
            .ok()
            .map(|(ns, name)| Arn::sts_assumed_role(&ns, &name, SESSION_NAME).to_gamja_arn());
        let result = self.resolve_role_secret(&request, service_principal, between_checks);
        // Audit successes and failures before returning any secret material. Invalid input is
        // not copied verbatim into the audit log.
        self.audit.record(AuditInput {
            tenant: if validate_namespace(tenant).is_ok() {
                tenant
            } else {
                "root"
            },
            actor: actor.as_deref().unwrap_or("auto-rag"),
            action: sm_act::GET_SECRET_VALUE,
            target: &target
                .map_or_else(|| "invalid secret ARN".to_owned(), |arn| arn.to_gamja_arn()),
            outcome: if result.is_ok() { "ok" } else { "denied" },
        })?;
        result.map(|value| ResolvedServiceSecret { value })
    }

    fn resolve_role_secret(
        &self,
        request: &ResolveServiceSecretRequest,
        service_principal: &'static str,
        between_checks: impl FnOnce(),
    ) -> Result<Zeroizing<Vec<u8>>> {
        let tenant = normalize_account_to_namespace(&request.account_id);
        validate_namespace(tenant).map_err(|_| Error::Unauthorized)?;
        let (role_ns, role_name) =
            canonical_role_key(&request.role_arn).map_err(|_| Error::Unauthorized)?;
        let secret = parse_arn(&request.secret_arn).map_err(|_| Error::Unauthorized)?;
        let secret_name = secret
            .resource
            .strip_prefix("secret:")
            .ok_or(Error::Unauthorized)?;
        if request.service != Service::AutoRag
            || service_principal != BEDROCK_SERVICE_PRINCIPAL
            || role_ns != tenant
            || secret.namespace != tenant
            || secret.service != "secretsmanager"
        {
            return Err(Error::Unauthorized);
        }
        let store = self.authz.authority.authz_store();
        // Bracket trust evaluation and live secret-access authorization with the IAM policy
        // epoch so a concurrent role/policy update cannot combine trust from one revision with
        // permissions from another.
        let (policy_epoch_before, _) = store.epoch_pair()?;
        let role = self
            .authz
            .get_role_by_arn(&request.role_arn)?
            .filter(|r| r.enabled && r.namespace == tenant && r.name == role_name)
            .ok_or(Error::Unauthorized)?;
        let trust = service_identity(service_principal)?;
        self.authz.check_role_trust(RoleTrustCheck {
            role: &role,
            trust_principal: &trust,
            action: sts_act::ASSUME_ROLE,
            role_arn: &request.role_arn,
            req_tags: &BTreeMap::new(),
            external_id: None,
            email_verified: None,
            require_tag_session: false,
        })?;
        between_checks();
        let meta = self
            .load_meta(tenant, DEFAULT_BRANCH, secret_name)?
            .ok_or(Error::Unauthorized)?;
        if meta.tenant != tenant
            || meta.branch != DEFAULT_BRANCH
            || meta.name != secret_name
            || meta.deleted_at_ms.is_some()
            || parse_arn(&meta.arn)?.to_gamja_arn() != secret.to_gamja_arn()
        {
            return Err(Error::Unauthorized);
        }
        let principal = role_identity(tenant, &role_name, service_principal)?;
        self.authz.check_sync_freshness()?;
        let mut req = AuthzRequest::new(sm_act::GET_SECRET_VALUE, &meta.arn);
        req.request_tags = &meta.tags;
        req.secure_transport = Some(true);
        // Unlike a data-plane session, each resolution must observe a role edit immediately.
        // Use the same IAM evaluator, with the existing live-freshness mode and no resource policy.
        let decision = self.authz.authority.authorizer().authorize_with_freshness(
            &principal,
            &req,
            VerificationFreshness::LiveControlPlane,
        )?;
        if !decision.is_allow() {
            return Err(Error::Unauthorized);
        }
        let (policy_epoch_after, _) = store.epoch_pair()?;
        if policy_epoch_after != policy_epoch_before {
            return Err(Error::Unauthorized);
        }
        let ver = self.select_version(&meta, &Value::Null, None)?;
        self.open_secret_version(&meta, &ver)
    }

    pub(crate) fn import_auto_rag_secret(
        &self,
        request: ImportAutoRagSecretRequest,
        actor: &str,
    ) -> Result<ImportedAutoRagSecret> {
        validate_policy_id(&request.policy_id)?;
        let name = format!("{SECRET_PREFIX}{}", request.policy_id);
        validate_secret_name(&name)?;
        let tenant = normalize_account_to_namespace(&request.account_id);
        validate_namespace(tenant)?;
        non_empty_text(
            request.api_key.expose_secret(),
            MAX_OBJECT_KEY_BYTES,
            "invalid Auto-RAG API key",
        )?;
        let account = account_for_ns(tenant);
        // The existing role store owns namespace validation and role catalog mutation.
        let store = self.authz.authority.authz_store();
        if store.get_role(tenant, ROLE_NAME)?.is_none() {
            store.upsert_role(&ActorAuthority::root(), UpsertRoleInput {
                namespace: tenant.to_owned(), name: ROLE_NAME.to_owned(), description: None,
                trust_policy_json: json!({"Version":"2012-10-17","Statement":[{
                    "Effect":"Allow", "Principal":{"Service":BEDROCK_SERVICE_PRINCIPAL}, "Action":sts_act::ASSUME_ROLE,
                }]}).to_string(),
                inline_policy_json: Some(json!({"Version":"2012-10-17","Statement":[{
                    "Effect":"Allow", "Action":sm_act::GET_SECRET_VALUE,
                    "Resource":self.secret_arn(&account, &format!("{SECRET_PREFIX}*")),
                }]}).to_string()),
                attached_policies: Vec::new(), permission_boundary: None, max_session_secs: 3600,
                allow_console_admin: false, enabled: true,
            })?;
        }
        let secret_arn = self.import_secret(
            tenant,
            &account,
            &name,
            request.api_key.expose_secret().as_bytes(),
        )?;
        self.audit.record(AuditInput {
            tenant,
            actor,
            action: sm_act::CREATE_SECRET,
            target: &secret_arn,
            outcome: "ok",
        })?;
        Ok(ImportedAutoRagSecret {
            secret_arn,
            role_arn: Arn::iam_role(tenant, ROLE_NAME).to_gamja_arn(),
        })
    }

    fn import_secret(&self, tenant: &str, account: &str, name: &str, key: &[u8]) -> Result<String> {
        if let Some(existing) = self.load_meta(tenant, DEFAULT_BRANCH, name)? {
            return Ok(existing.arn);
        }
        let mut meta = self.new_meta(tenant, account, DEFAULT_BRANCH, name);
        let version =
            self.prepare_secret_version(&mut meta, key, false, None, &["AWSCURRENT".to_owned()])?;
        match self.commit_secret_creation(&meta, Some(&version)) {
            Ok(()) => Ok(meta.arn),
            Err(error)
                if TableConflict::of(&error)
                    == Some(TableConflict::Condition(ConditionCheck::TxPut)) =>
            {
                self.load_meta(tenant, DEFAULT_BRANCH, name)?
                    .map(|existing| existing.arn)
                    .ok_or(error)
            }
            Err(error) => Err(error),
        }
    }
}

fn service_identity(service_principal: &str) -> Result<Principal> {
    mint_principal(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::Service,
        arn: format!("arn:gamja:service:::{service_principal}"),
        namespace: "root".to_owned(),
        userid: service_principal.to_owned(),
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

fn role_identity(tenant: &str, role_name: &str, service_principal: &str) -> Result<Principal> {
    mint_principal(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn: Arn::sts_assumed_role(tenant, role_name, SESSION_NAME).to_gamja_arn(),
        namespace: tenant.to_owned(),
        userid: SESSION_NAME.to_owned(),
        role_name: Some(role_name.to_owned()),
        role_session_name: Some(SESSION_NAME.to_owned()),
        source_identity: None,
        issuer: Some(service_principal.to_owned()),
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
