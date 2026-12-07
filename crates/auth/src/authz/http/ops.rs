//! Authn/authz guards and mutation/explain/capabilities executors for `/auth/v1/authz/*`.

use super::types::{
    HttpCapabilitiesBody, HttpExplainBody, HttpNamespaceBody, HttpResourcePolicyBody, HttpRoleBody,
    QueryOpts, validation_error_response,
};
use crate::{
    Authority,
    authz::{
        bootstrap::PolicyDocInput,
        types::{
            ActorAuthority, AuthzRequest, MutateReply, UpsertNamespaceInput, UpsertPolicyInput,
            UpsertResourcePolicyInput, UpsertRoleInput, validate_policy_doc_and_lint,
        },
    },
    http::wire,
};
use bytes::Bytes;
use contracts::authz::{
    AuthMethod, AuthenticatedPrincipalSpec, Decision, PolicyKind, Principal, PrincipalKind,
    canonical_role_key, format_assumed_role_user_arn, lint_policy, parse_arn,
};
use http::Response;
use http_body_util::Full;
use model::{Error, Result};
use std::collections::BTreeMap;

pub(super) struct CallerAuth {
    pub(super) actor: ActorAuthority,
    pub(super) principal: Option<Principal>,
}

impl Authority {
    pub(super) async fn authorize_authz_route_authenticated(
        &self,
        cookie: &str,
        csrf: Option<&str>,
    ) -> Result<CallerAuth> {
        let (_, session, _) = self.session(cookie).await?;
        if let Some(csrf_token) = csrf {
            let actual = self.signature("csrf", csrf_token.as_bytes());
            if !self.verify_signature("csrf", session.csrf.as_bytes(), &actual) {
                return Err(Error::Unauthorized);
            }
        }
        match session.principal {
            crate::session::Principal::LocalAdmin => {
                if self
                    .admin_record()
                    .await?
                    .is_none_or(|admin| admin.disabled)
                {
                    return Err(Error::Unauthorized);
                }
                Ok(CallerAuth {
                    actor: ActorAuthority::root(),
                    principal: None,
                })
            }
            crate::session::Principal::External { identity, role_arn } => {
                if self
                    .scim_enrichment(&identity)
                    .await?
                    .is_some_and(|s| !s.active)
                {
                    return Err(Error::Unauthorized);
                }
                if let Ok((ns, role_name)) = canonical_role_key(&role_arn) {
                    let store = self.authz_store().clone();
                    let (ns_c, rn_c) = (ns.clone(), role_name.clone());
                    let role_exists = self
                        .run_authz_blocking(move || store.get_role(&ns_c, &rn_c))
                        .await?
                        .is_some();
                    if role_exists {
                        let principal =
                            build_session_principal(&identity, &role_arn, &ns, &role_name)?;
                        let actor = ActorAuthority::from_principal(&principal);
                        return Ok(CallerAuth {
                            actor,
                            principal: Some(principal),
                        });
                    }
                }
                Err(Error::Unauthorized)
            }
        }
    }

    pub(super) async fn authorize_authz_route(
        &self,
        cookie: &str,
        csrf: Option<&str>,
        action: &str,
        resource: &str,
    ) -> Result<CallerAuth> {
        let caller = self
            .authorize_authz_route_authenticated(cookie, csrf)
            .await?;
        if let Some(ref principal) = caller.principal {
            let authorizer = self.authorizer().clone();
            let p_owned = principal.clone();
            let act = action.to_owned();
            let res = resource.to_owned();
            let decision = self
                .run_authz_blocking(move || {
                    authorizer.authorize(&p_owned, &AuthzRequest::new(&act, &res))
                })
                .await?;
            if decision != Decision::Allow {
                return Err(Error::Unauthorized);
            }
        }
        Ok(caller)
    }

    pub(super) async fn exec_upsert_namespace(
        &self,
        actor: ActorAuthority,
        namespace: String,
        body: HttpNamespaceBody,
        opts: &QueryOpts,
    ) -> Result<Response<Full<Bytes>>> {
        let boundary_json = body
            .boundary_policy_json
            .map(PolicyDocInput::into_json_string)
            .transpose()?;
        let lint = if let Some(ref json_str) = boundary_json {
            match validate_policy_doc_and_lint(json_str, PolicyKind::Boundary, opts.validate) {
                Ok(l) => l,
                Err(_) if opts.validate => {
                    return validation_error_response(lint_policy(json_str, PolicyKind::Boundary));
                }
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        if opts.dry_run {
            return wire::json(&serde_json::json!({
                "dry_run": true,
                "namespace": namespace,
                "lint": lint,
            }));
        }
        let store = self.authz_store().clone();
        let (item, epoch) = self
            .run_authz_blocking(move || {
                store.upsert_namespace(
                    &actor,
                    UpsertNamespaceInput {
                        namespace,
                        display_name: body.display_name,
                        description: body.description,
                        boundary_policy_json: boundary_json,
                    },
                )
            })
            .await?;
        wire::json(&MutateReply { item, epoch, lint })
    }

    pub(super) async fn exec_upsert_policy(
        &self,
        actor: ActorAuthority,
        namespace: String,
        name: String,
        description: Option<String>,
        policy: PolicyDocInput,
        opts: &QueryOpts,
    ) -> Result<Response<Full<Bytes>>> {
        let policy_json = policy.into_json_string()?;
        let lint =
            match validate_policy_doc_and_lint(&policy_json, PolicyKind::Managed, opts.validate) {
                Ok(l) => l,
                Err(_) if opts.validate => {
                    return validation_error_response(lint_policy(
                        &policy_json,
                        PolicyKind::Managed,
                    ));
                }
                Err(e) => return Err(e),
            };
        if opts.dry_run {
            return wire::json(&serde_json::json!({
                "dry_run": true,
                "namespace": namespace,
                "name": name,
                "lint": lint,
            }));
        }
        let store = self.authz_store().clone();
        let (item, epoch) = self
            .run_authz_blocking(move || {
                store.upsert_policy(
                    &actor,
                    UpsertPolicyInput {
                        namespace,
                        name,
                        description,
                        policy_json,
                    },
                )
            })
            .await?;
        wire::json(&MutateReply { item, epoch, lint })
    }

    pub(super) async fn exec_upsert_role(
        &self,
        actor: ActorAuthority,
        namespace: String,
        name: String,
        body: HttpRoleBody,
        opts: &QueryOpts,
    ) -> Result<Response<Full<Bytes>>> {
        let trust_json = body.trust_policy_json.into_json_string()?;
        let inline_json = body
            .inline_policy_json
            .map(PolicyDocInput::into_json_string)
            .transpose()?;
        let lint =
            match validate_policy_doc_and_lint(&trust_json, PolicyKind::RoleTrust, opts.validate) {
                Ok(l) => l,
                Err(_) if opts.validate => {
                    return validation_error_response(lint_policy(
                        &trust_json,
                        PolicyKind::RoleTrust,
                    ));
                }
                Err(e) => return Err(e),
            };
        if let Some(ref inline_str) = inline_json
            && let Err(e) =
                validate_policy_doc_and_lint(inline_str, PolicyKind::Inline, opts.validate)
        {
            if opts.validate {
                return validation_error_response(lint_policy(inline_str, PolicyKind::Inline));
            }
            return Err(e);
        }
        if opts.dry_run {
            return wire::json(&serde_json::json!({
                "dry_run": true,
                "namespace": namespace,
                "name": name,
                "lint": lint,
            }));
        }
        let store = self.authz_store().clone();
        let (item, epoch) = self
            .run_authz_blocking(move || {
                store.upsert_role(
                    &actor,
                    UpsertRoleInput {
                        namespace,
                        name,
                        description: body.description,
                        trust_policy_json: trust_json,
                        attached_policies: body.attached_policies,
                        inline_policy_json: inline_json,
                        permission_boundary: body.permission_boundary,
                        max_session_secs: body.max_session_secs,
                        allow_console_admin: body.allow_console_admin,
                        enabled: body.enabled,
                    },
                )
            })
            .await?;
        let aws_ns = if item.namespace == "root" {
            contracts::authz::AWS_ROOT_ACCOUNT_ALIAS
        } else {
            item.namespace.as_str()
        };
        self.sts_cache.invalidate_role(&item.arn());
        self.sts_cache
            .invalidate_role(&format!("arn:aws:iam::{aws_ns}:role/{}", item.name));
        wire::json(&MutateReply { item, epoch, lint })
    }

    pub(super) async fn exec_put_resource_policy(
        &self,
        actor: ActorAuthority,
        bucket: String,
        body: HttpResourcePolicyBody,
        opts: &QueryOpts,
    ) -> Result<Response<Full<Bytes>>> {
        let policy_json = body.policy_json.into_json_string()?;
        let lint =
            match validate_policy_doc_and_lint(&policy_json, PolicyKind::Resource, opts.validate) {
                Ok(l) => l,
                Err(_) if opts.validate => {
                    return validation_error_response(lint_policy(
                        &policy_json,
                        PolicyKind::Resource,
                    ));
                }
                Err(e) => return Err(e),
            };
        if opts.dry_run {
            return wire::json(&serde_json::json!({
                "dry_run": true,
                "bucket": bucket,
                "lint": lint,
            }));
        }
        let store = self.authz_store().clone();
        let (item, epoch) = self
            .run_authz_blocking(move || {
                store.put_resource_policy(
                    &actor,
                    UpsertResourcePolicyInput {
                        bucket,
                        authoring_namespace: body.authoring_namespace,
                        policy_json,
                    },
                )
            })
            .await?;
        wire::json(&MutateReply { item, epoch, lint })
    }

    pub(super) async fn exec_explain(
        &self,
        caller: CallerAuth,
        body: HttpExplainBody,
    ) -> Result<Response<Full<Bytes>>> {
        let target_principal = resolve_target_principal(
            caller.principal.as_ref(),
            body.role_arn.as_deref(),
            body.principal_arn.as_deref(),
            body.session_name.as_deref(),
            body.tags,
            body.claims,
        )?;
        let session_policy_json = body
            .session_policy
            .map(PolicyDocInput::into_json_string)
            .transpose()?;
        let authorizer = self.authorizer().clone();
        let res = self
            .run_authz_blocking(move || {
                let mut req = AuthzRequest::new(&body.action, &body.resource);
                req.source_ip = body.source_ip;
                req.secure_transport = body.secure_transport;
                req.s3_prefix = body.s3_prefix.as_deref();
                req.s3_delimiter = body.s3_delimiter.as_deref();
                req.session_policy_json = session_policy_json.as_deref();
                authorizer.explain(&target_principal, &req)
            })
            .await?;
        wire::json(&res)
    }

    async fn eval_capabilities_for_caller(
        &self,
        caller: &CallerAuth,
        role_arn: Option<&str>,
        checks: Vec<(String, String)>,
    ) -> Result<Vec<crate::authz::CapabilityResult>> {
        if let Some(ra) = role_arn
            && let Some(ref cp) = caller.principal
        {
            let authorizer = self.authorizer().clone();
            let cp_owned = cp.clone();
            let ra_owned = ra.to_owned();
            let allowed = self
                .run_authz_blocking(move || {
                    authorizer.authorize(
                        &cp_owned,
                        &AuthzRequest::new("iam:SimulatePrincipalPolicy", &ra_owned),
                    )
                })
                .await?;
            if allowed != Decision::Allow {
                return Err(Error::Unauthorized);
            }
        }
        let target_principal = resolve_target_principal(
            caller.principal.as_ref(),
            role_arn,
            None,
            None,
            BTreeMap::new(),
            BTreeMap::new(),
        )?;
        let authorizer = self.authorizer().clone();
        self.run_authz_blocking(move || {
            let reqs: Vec<AuthzRequest<'_>> = checks
                .iter()
                .map(|(action, resource)| AuthzRequest::new(action, resource))
                .collect();
            authorizer.capabilities(&target_principal, &reqs)
        })
        .await
    }

    pub(super) async fn exec_capabilities(
        &self,
        caller: CallerAuth,
        body: HttpCapabilitiesBody,
    ) -> Result<Response<Full<Bytes>>> {
        let checks = body
            .checks
            .into_iter()
            .map(|c| (c.action, c.resource))
            .collect();
        let results = self
            .eval_capabilities_for_caller(&caller, body.role_arn.as_deref(), checks)
            .await?;
        wire::json(&serde_json::json!({ "results": results }))
    }

    /// Evaluate `(action, resource)` checks directly in-process for a cookie-authenticated session.
    pub async fn evaluate_session_capabilities(
        &self,
        cookie: &str,
        csrf: Option<&str>,
        role_arn: Option<&str>,
        checks: &[(String, String)],
    ) -> Result<Vec<bool>> {
        let _permit = self.enter()?;
        let caller = self
            .authorize_authz_route_authenticated(cookie, csrf)
            .await?;
        let results = self
            .eval_capabilities_for_caller(&caller, role_arn, checks.to_vec())
            .await?;
        Ok(results.into_iter().map(|r| r.decision.is_allow()).collect())
    }

    pub(crate) async fn run_authz_blocking<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let permit = self
            .state_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::ResourceExhausted("authority state workers busy".into()))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|_| Error::ResourceExhausted("authority state worker failed".into()))?
    }
}

pub(crate) fn principal_claims(
    identity: &crate::identity::Identity,
) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut claims = identity.claims.clone();
    if !identity.groups.is_empty() {
        claims
            .entry("groups".to_owned())
            .or_insert_with(|| identity.groups.clone());
    }
    if !identity.roles.is_empty() {
        claims
            .entry("roles".to_owned())
            .or_insert_with(|| identity.roles.clone());
    }
    claims
}

pub(crate) fn build_session_principal(
    identity: &crate::identity::Identity,
    role_arn: &str,
    ns: &str,
    role_name: &str,
) -> Result<Principal> {
    let arn = format_assumed_role_user_arn(role_arn, &identity.subject)?;
    let auth_method = match identity.provider {
        crate::identity::IdentityProvider::Saml => AuthMethod::SamlCookie,
        crate::identity::IdentityProvider::Oidc => AuthMethod::OidcCookie,
        _ => AuthMethod::SigV4,
    };
    Principal::authenticated(AuthenticatedPrincipalSpec {
        kind: PrincipalKind::RoleSession,
        arn,
        namespace: ns.to_owned(),
        userid: format!("{role_name}:{}", identity.subject),
        role_name: Some(role_name.to_owned()),
        role_session_name: Some(identity.subject.clone()),
        source_identity: identity.source_identity.clone(),
        issuer: (!identity.issuer.is_empty()).then(|| identity.issuer.clone()),
        sub: (!identity.subject.is_empty()).then(|| identity.subject.clone()),
        aud: identity.aud.clone(),
        tags: identity.tags.clone(),
        transitive_tag_keys: identity.transitive_tag_keys.clone(),
        claims: principal_claims(identity),
        auth_method,
        expires_at: None,
        revocation_epoch: None,
        scim_active: true,
        access_key_id: None,
        service_account_id: None,
        peer_node_id: None,
    })
}

/// Build a target [`Principal`] for `Authorizer::explain` from role/assumed-role ARN, tags, and claims.
pub fn resolve_explain_principal(
    caller: Option<&Principal>,
    role_arn: Option<&str>,
    principal_arn: Option<&str>,
    session_name: Option<&str>,
    tags: BTreeMap<String, String>,
    claims: BTreeMap<String, Vec<String>>,
) -> Result<Principal> {
    resolve_target_principal(caller, role_arn, principal_arn, session_name, tags, claims)
}

fn resolve_target_principal(
    caller: Option<&Principal>,
    role_arn: Option<&str>,
    principal_arn: Option<&str>,
    session_name: Option<&str>,
    tags: BTreeMap<String, String>,
    claims: BTreeMap<String, Vec<String>>,
) -> Result<Principal> {
    let Some(arn_str) = role_arn.or(principal_arn) else {
        if let Some(p) = caller {
            return Ok(p.clone());
        }
        return Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: "arn:gamja:sts::root:assumed-role/Administrator/local-admin".to_owned(),
            namespace: "root".to_owned(),
            userid: "Administrator:local-admin".to_owned(),
            role_name: Some("Administrator".to_owned()),
            role_session_name: Some("local-admin".to_owned()),
            source_identity: None,
            issuer: None,
            sub: None,
            aud: Vec::new(),
            tags,
            transitive_tag_keys: Vec::new(),
            claims,
            auth_method: AuthMethod::OidcCookie,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        });
    };
    if arn_str == "anonymous" {
        return Ok(Principal::anonymous());
    }
    if let Ok((ns, role_name)) = canonical_role_key(arn_str) {
        let sess = session_name.unwrap_or("explain-session");
        let assumed_arn = format_assumed_role_user_arn(arn_str, sess)?;
        return Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: assumed_arn,
            namespace: ns,
            userid: format!("{role_name}:{sess}"),
            role_name: Some(role_name),
            role_session_name: Some(sess.to_owned()),
            source_identity: None,
            issuer: None,
            sub: None,
            aud: Vec::new(),
            tags,
            transitive_tag_keys: Vec::new(),
            claims,
            auth_method: AuthMethod::SigV4,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        });
    }
    let parsed = parse_arn(arn_str)?;
    if parsed.service == "sts"
        && let Some(tail) = parsed.resource.strip_prefix("assumed-role/")
    {
        let (role_name, sess) = tail
            .split_once('/')
            .ok_or_else(|| Error::InvalidArgument("invalid assumed-role ARN".into()))?;
        return Principal::authenticated(AuthenticatedPrincipalSpec {
            kind: PrincipalKind::RoleSession,
            arn: arn_str.to_owned(),
            namespace: parsed.namespace,
            userid: format!("{role_name}:{sess}"),
            role_name: Some(role_name.to_owned()),
            role_session_name: Some(sess.to_owned()),
            source_identity: None,
            issuer: None,
            sub: None,
            aud: Vec::new(),
            tags,
            transitive_tag_keys: Vec::new(),
            claims,
            auth_method: AuthMethod::SigV4,
            expires_at: None,
            revocation_epoch: None,
            scim_active: true,
            access_key_id: None,
            service_account_id: None,
            peer_node_id: None,
        });
    }
    Err(Error::InvalidArgument(
        "explain requires role_arn, assumed-role ARN, or 'anonymous'".into(),
    ))
}
