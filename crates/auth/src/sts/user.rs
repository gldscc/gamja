//! Console-authenticated User Space STS credential issuance under `Authority`.

use super::{Issued, TemporaryCredentials, assume::build_assumed_role_arn};
use crate::{
    Authority,
    identity::{Identity, IdentityProvider},
    session::Principal,
};
use contracts::{
    authz::{Arn, PolicyKind, compile_policy, validate_sts_session_name},
    iam_actions::{
        dynamodb as ddb_actions, gamjavector as vec_actions, rds_data, s3 as s3_actions,
        secretsmanager,
    },
};
use model::{Error, Result};
use std::sync::LazyLock;

const USER_STS_MIN_DURATION_SECS: u64 = 900;
const USER_STS_MAX_DURATION_SECS: u64 = 3_600;

static POLICY_ALL_JSON: LazyLock<String> = LazyLock::new(|| {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["{}","{}","{}"],"Resource":"*"}}]}}"#,
        s3_actions::ALL,
        ddb_actions::ALL,
        vec_actions::ALL
    )
});
static POLICY_S3_JSON: LazyLock<String> = LazyLock::new(|| {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":"{}","Resource":"*"}}]}}"#,
        s3_actions::ALL
    )
});
static POLICY_DYNAMODB_JSON: LazyLock<String> = LazyLock::new(|| {
    format!(
        r#"{{"Version":"2012-10-17","Statement":[{{"Effect":"Allow","Action":["{}","{}"],"Resource":"*"}}]}}"#,
        ddb_actions::ALL,
        vec_actions::ALL
    )
});
static POLICY_RDS_DATA_JSON: LazyLock<String> = LazyLock::new(|| {
    serde_json::json!({"Version":"2012-10-17","Statement":[{
        "Effect":"Allow","Action":[rds_data::ALL,secretsmanager::GET_SECRET_VALUE,secretsmanager::LIST_SECRETS],"Resource":"*"
    }]}).to_string()
});
const POLICY_DENY_ALL_JSON: &str =
    r#"{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}]}"#;

/// Service permission scope for User Space temporary STS credentials.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserStsScope {
    All,
    S3,
    DynamoDb,
    /// Internal Console RDB requests only. Never accepted by the public parser.
    RdsData,
}

impl UserStsScope {
    /// Parse `"all"`, `"s3"`, or `"dynamodb"` (trimmed, ASCII case-insensitive).
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "s3" => Ok(Self::S3),
            "dynamodb" => Ok(Self::DynamoDb),
            _ => Err(Error::InvalidArgument(
                "STS scope must be all, s3, or dynamodb".into(),
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::S3 => "s3",
            Self::DynamoDb => "dynamodb",
            Self::RdsData => "rds-data",
        }
    }

    pub(crate) fn role_arn(self) -> String {
        Arn::iam_role("root", &format!("gamja-user-{}", self.as_str())).to_gamja_arn()
    }

    /// Multi-service IAM policy JSON (`PolicyScope::MultiService`) enforcing this scope.
    pub fn policy_json(self) -> &'static str {
        match self {
            Self::All => POLICY_ALL_JSON.as_str(),
            Self::S3 => POLICY_S3_JSON.as_str(),
            Self::RdsData => POLICY_RDS_DATA_JSON.as_str(),
            Self::DynamoDb => POLICY_DYNAMODB_JSON.as_str(),
        }
    }
}

/// Request parameters for issuing scoped User Space STS credentials via `Authority`.
#[derive(Clone, Copy, Debug)]
pub struct IssueUserStsRequest<'a> {
    pub cookie: &'a str,
    pub csrf: &'a str,
    pub duration_seconds: u64,
    pub scope: UserStsScope,
    pub role_session_name: Option<&'a str>,
}

/// Temporary User Space STS credentials issued and persisted by `Authority`.
pub struct UserStsCredentials {
    pub credentials: TemporaryCredentials,
    pub scope: String,
    pub arn: String,
}

impl Authority {
    /// Issue AWS-standard `ASIA...` temporary STS credentials for an authenticated Console user.
    ///
    /// Persists a standard `Issued` record (`auth/v1/credential/<access_key>`) with a
    /// `PolicyScope::MultiService` scoped policy (public scopes or internal RDB) and canonical
    /// `sts-secret` / `sts-token` derivation so credentials validate in `signing_session()`,
    /// respect `revoke()` and live `QuarantineSet`, and enforce RBAC/mapping intersection.
    pub async fn issue_user_sts(&self, req: IssueUserStsRequest<'_>) -> Result<UserStsCredentials> {
        let _permit = self.enter()?;

        let max_ttl = self
            .config
            .limits
            .credential_max_ttl
            .as_secs()
            .min(USER_STS_MAX_DURATION_SECS);
        if !(USER_STS_MIN_DURATION_SECS..=USER_STS_MAX_DURATION_SECS)
            .contains(&req.duration_seconds)
            || req.duration_seconds > max_ttl
        {
            return Err(Error::InvalidArgument(
                "invalid STS duration or role session name".into(),
            ));
        }

        let ctx = self
            .resolve_checked_session_context(req.cookie, Some(req.csrf))
            .await?;
        let principal = ctx.session.principal;
        let session_expires = ctx.session.expires;
        let access = ctx.access;
        let identity_opt = ctx.identity;
        self.check_write_allowed(
            &access.principal,
            identity_opt.as_ref().map(|id| id.subject.as_str()),
        )?;

        let session_name = resolve_user_session_name(req.role_session_name, &access.principal)?;
        let scope_policy_json = req.scope.policy_json();
        compile_policy(scope_policy_json, PolicyKind::Session)?;

        let identity = identity_opt.unwrap_or_else(|| Identity {
            provider: IdentityProvider::Local,
            issuer: "local".to_owned(),
            subject: access.principal.clone(),
            ..Identity::default()
        });
        identity.validate()?;

        let (role_arn, inline_policy_json, session_policy_json) = match &principal {
            Principal::External { role_arn, .. }
                if contracts::authz::canonical_role_key(role_arn).is_ok() =>
            {
                let canonical_role_arn = access.role.clone().ok_or(Error::Unauthorized)?;
                (canonical_role_arn, None, Some(scope_policy_json.to_owned()))
            }
            // RDB can only narrow an existing role. Never mint an inline grant.
            _ if req.scope == UserStsScope::RdsData => return Err(Error::Unauthorized),
            Principal::External { role_arn, .. } if role_arn == "oidc:registry" => (
                req.scope.role_arn(),
                Some(POLICY_DENY_ALL_JSON.to_owned()),
                Some(scope_policy_json.to_owned()),
            ),
            _ => (
                req.scope.role_arn(),
                Some(scope_policy_json.to_owned()),
                None,
            ),
        };

        let now = crate::now()?;
        let expires = now
            .checked_add(req.duration_seconds)
            .ok_or(Error::InvalidArgument("STS expiration overflow".into()))?
            .min(session_expires);
        if expires <= now {
            return Err(Error::Unauthorized);
        }

        let credentials = self
            .persist_issued_credentials(Issued {
                identity,
                role_arn: role_arn.clone(),
                wire_role: None,
                principal_id: None,
                session_name: session_name.clone(),
                expires,
                revoked: false,
                inline_policy_json,
                session_policy_json,
                chain_depth: 0,
                revocation_epoch: None,
                user_revocation_gen: None,
                email_verified: None,
            })
            .await?;

        let arn = build_assumed_role_arn(&role_arn, &session_name)?;
        Ok(UserStsCredentials {
            credentials,
            scope: req.scope.as_str().to_owned(),
            arn,
        })
    }
}

fn resolve_user_session_name(requested: Option<&str>, principal: &str) -> Result<String> {
    match requested.map(str::trim).filter(|s| !s.is_empty()) {
        Some(name) => {
            validate_sts_session_name(name)?;
            Ok(name.to_owned())
        }
        None => {
            let derived: String = principal
                .chars()
                .filter(|c| c.is_ascii_alphanumeric() || "_+=,.@-".contains(*c))
                .take(64)
                .collect();
            let candidate = if derived.len() >= 2 {
                derived
            } else {
                "user".to_owned()
            };
            validate_sts_session_name(&candidate)?;
            Ok(candidate)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Config,
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
        session::Principal,
        sigv4::SigV4Request,
        test_support::{MockOidcIdp, loopback_cfg, mem_tables, signed_sts_headers},
    };
    use contracts::security_shield::QuarantinedPrincipal;

    #[tokio::test]
    async fn user_sts_validates_enforces_scopes_role_quarantine_and_revoke() -> Result<()> {
        let idp = MockOidcIdp::start().await;
        let mut cfg = loopback_cfg();
        cfg.providers.oidc = Some(idp.oidc_config());
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        let auth = Authority::new(mem_tables(), cfg).await?;

        let actor = ActorAuthority::root();
        auth.authz_store().upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
        let secret = "arn:aws:secretsmanager:us-east-1:0:secret:test";
        let role_pol = serde_json::json!({
            "Version":"2012-10-17",
            "Statement":[
                {"Effect":"Allow","Action":[vec_actions::ALL,secretsmanager::DELETE_SECRET,secretsmanager::LIST_SECRETS],"Resource":"*"},
                {"Effect":"Allow","Action":secretsmanager::GET_SECRET_VALUE,"Resource":secret},
                {"Effect":"Allow","Action":s3_actions::ALL,"Resource":"arn:aws:s3:::team-a/*"},
                {"Effect":"Allow","Action":ddb_actions::ALL,"Resource":"arn:aws:dynamodb:*:*:table/team_a_*"}
            ]
        });
        auth.authz_store().upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: "dev".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(role_pol.to_string()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;

        let admin = auth.create_session(Principal::LocalAdmin).await?;
        let user_id = Identity {
            provider: IdentityProvider::Oidc,
            issuer: idp.issuer.clone(),
            subject: "alice".into(),
            groups: vec!["devs".into()],
            ..Identity::default()
        };
        let user_sess = auth
            .create_session(Principal::External {
                identity: Box::new(user_id),
                role_arn: "arn:gamja:iam::root:role/dev".into(),
            })
            .await?;

        assert!(UserStsScope::parse(UserStsScope::RdsData.as_str()).is_err());
        let registry = auth
            .create_session(Principal::External {
                identity: Box::new(Identity {
                    provider: IdentityProvider::Oidc,
                    issuer: idp.issuer.clone(),
                    subject: "registry".into(),
                    ..Identity::default()
                }),
                role_arn: "oidc:registry".into(),
            })
            .await;
        assert!(registry.is_err());
        assert!(matches!(
            auth.issue_user_sts(IssueUserStsRequest {
                cookie: &admin.cookie,
                csrf: &admin.csrf_token,
                duration_seconds: 900,
                scope: UserStsScope::RdsData,
                role_session_name: None
            })
            .await,
            Err(Error::Unauthorized)
        ));
        assert!(
            auth.records
                .list(super::super::CREDENTIAL_PREFIX, None, 1)?
                .keys
                .is_empty()
        );
        let rds = auth
            .issue_user_sts(IssueUserStsRequest {
                cookie: &user_sess.cookie,
                csrf: &user_sess.csrf_token,
                duration_seconds: 900,
                scope: UserStsScope::RdsData,
                role_session_name: None,
            })
            .await?;
        let signing = auth
            .signing_session(&rds.credentials.access_key_id)
            .await?
            .expect("role session");
        assert!(signing.allows(secretsmanager::GET_SECRET_VALUE, secret)?);
        assert!(signing.allows(secretsmanager::LIST_SECRETS, secret)?);
        for (action, resource) in [
            (s3_actions::GET_OBJECT, "arn:aws:s3:::team-a/data.txt"),
            (
                ddb_actions::GET_ITEM,
                "arn:aws:dynamodb:us-east-1:0:table/team_a_orders",
            ),
            (
                vec_actions::QUERY,
                "arn:aws:gamjavector:us-east-1:0:index/test",
            ),
            (secretsmanager::DELETE_SECRET, secret),
            (
                secretsmanager::GET_SECRET_VALUE,
                "arn:aws:secretsmanager:us-east-1:0:secret:other",
            ),
            (
                rds_data::EXECUTE_STATEMENT,
                "arn:aws:rds:us-east-1:0:cluster:default",
            ),
        ] {
            assert!(!signing.allows(action, resource)?, "{action}");
        }

        // S3-scoped user STS validates in signing_session(), authorizes S3 in team-a,
        // rejects other buckets and rejects DynamoDB.
        let s3_creds = auth
            .issue_user_sts(IssueUserStsRequest {
                cookie: &user_sess.cookie,
                csrf: &user_sess.csrf_token,
                duration_seconds: 1800,
                scope: UserStsScope::S3,
                role_session_name: Some("ci-s3"),
            })
            .await?;
        assert!(s3_creds.credentials.access_key_id.starts_with("ASIA"));
        assert_eq!(s3_creds.arn, "arn:gamja:sts::root:assumed-role/dev/ci-s3");
        let s3_signing = auth
            .signing_session(&s3_creds.credentials.access_key_id)
            .await?
            .expect("S3 user STS must resolve in signing_session");
        assert_eq!(
            s3_signing.credential.secret_key,
            s3_creds.credentials.secret_access_key
        );
        assert_eq!(
            s3_signing.credential.session_token.as_deref(),
            Some(s3_creds.credentials.session_token.as_str())
        );
        assert!(s3_signing.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::team-a/data.txt")?);
        assert!(!s3_signing.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::team-b/data.txt")?);
        assert!(!s3_signing.allows(
            ddb_actions::GET_ITEM,
            "arn:aws:dynamodb:us-east-1:0:table/team_a_orders"
        )?);
        assert!(
            auth.authorize(
                &s3_creds.credentials.access_key_id,
                Some(&s3_creds.credentials.session_token),
                s3_actions::GET_OBJECT,
                "arn:aws:s3:::team-a/data.txt",
            )
            .await?
        );
        assert!(
            !auth
                .authorize(
                    &s3_creds.credentials.access_key_id,
                    Some(&s3_creds.credentials.session_token),
                    ddb_actions::GET_ITEM,
                    "arn:aws:dynamodb:us-east-1:0:table/team_a_orders",
                )
                .await?
        );

        // SigV4 GetCallerIdentity succeeds with the canonical sts-secret / sts-token.
        let body = b"Action=GetCallerIdentity&Version=2011-06-15";
        let headers = signed_sts_headers(
            &s3_creds.credentials.access_key_id,
            s3_creds.credentials.secret_access_key.expose_secret(),
            Some(&s3_creds.credentials.session_token),
            body,
        );
        let caller = auth
            .get_caller_identity_sigv4(SigV4Request {
                method: "POST",
                path: "/sts",
                query: "",
                headers: &headers,
                body,
            })
            .await?;
        assert_eq!(caller.arn, s3_creds.arn);

        // DynamoDB-scoped user STS allows team_a_* tables and blocks S3 and team_b_* tables.
        let ddb_creds = auth
            .issue_user_sts(IssueUserStsRequest {
                cookie: &user_sess.cookie,
                csrf: &user_sess.csrf_token,
                duration_seconds: 900,
                scope: UserStsScope::DynamoDb,
                role_session_name: None,
            })
            .await?;
        let ddb_signing = auth
            .signing_session(&ddb_creds.credentials.access_key_id)
            .await?
            .expect("DynamoDB user STS must resolve in signing_session");
        assert!(ddb_signing.allows(
            ddb_actions::PUT_ITEM,
            "arn:aws:dynamodb:us-east-1:0:table/team_a_orders"
        )?);
        assert!(!ddb_signing.allows(
            ddb_actions::PUT_ITEM,
            "arn:aws:dynamodb:us-east-1:0:table/team_b_orders"
        )?);
        assert!(!ddb_signing.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::team-a/data.txt")?);

        // QuarantineSet immediately blocks write actions on cached session AND blocks new issuance.
        auth.quarantine_principal(QuarantinedPrincipal {
            target: contracts::security_shield::QuarantineTarget {
                principal_id: "alice".into(),
                reason: "burst".into(),
                worm_lock_id: None,
            },
            incident_id: "inc-user-sts".into(),
            quarantined_at_ms: 1_000,
            quarantined_by: "admin".into(),
        })?;
        let quarantined_session = auth
            .signing_session(&s3_creds.credentials.access_key_id)
            .await?
            .expect("quarantined session still resolves for check");
        assert!(quarantined_session.is_quarantined());
        assert!(
            !quarantined_session.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::team-a/data.txt")?
        );
        assert!(
            auth.issue_user_sts(IssueUserStsRequest {
                cookie: &user_sess.cookie,
                csrf: &user_sess.csrf_token,
                duration_seconds: 900,
                scope: UserStsScope::All,
                role_session_name: None,
            })
            .await
            .is_err()
        );
        auth.unquarantine_principal("alice");

        // Revoke permanently invalidates the credential and evicts STS cache.
        auth.revoke(
            &admin.cookie,
            &admin.csrf_token,
            &s3_creds.credentials.access_key_id,
        )
        .await?;
        assert!(
            auth.signing_session(&s3_creds.credentials.access_key_id)
                .await?
                .is_none()
        );
        assert!(
            !auth
                .authorize(
                    &s3_creds.credentials.access_key_id,
                    Some(&s3_creds.credentials.session_token),
                    s3_actions::GET_OBJECT,
                    "arn:aws:s3:::team-a/data.txt",
                )
                .await?
        );

        // LocalAdmin `all` scope allows both S3 and DynamoDB, and respects non-escalation (no sts:AssumeRole).
        let admin_creds = auth
            .issue_user_sts(IssueUserStsRequest {
                cookie: &admin.cookie,
                csrf: &admin.csrf_token,
                duration_seconds: 900,
                scope: UserStsScope::All,
                role_session_name: Some("admin-cli"),
            })
            .await?;
        let admin_signing = auth
            .signing_session(&admin_creds.credentials.access_key_id)
            .await?
            .expect("admin user STS must resolve");
        assert!(admin_signing.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::any/obj")?);
        assert!(admin_signing.allows(
            ddb_actions::PUT_ITEM,
            "arn:aws:dynamodb:us-east-1:0:table/any_tbl"
        )?);
        assert!(!admin_signing.allows(
            contracts::iam_actions::sts::ASSUME_ROLE,
            "arn:aws:iam::123456789012:role/any"
        )?);

        Ok(())
    }

    #[tokio::test]
    async fn user_sts_intersects_role_policy_when_scoped() -> Result<()> {
        let mut cfg = Config::new("https://auth.example.test")?;
        cfg.providers.oidc = Some(crate::OidcConfig::new(
            "https://idp.example.test",
            "console",
        ));
        let auth = Authority::new(mem_tables(), cfg).await?;
        let actor = ActorAuthority::root();
        auth.authz_store().upsert_namespace(
            &actor,
            UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )?;
        let role = "arn:gamja:iam::root:role/s3-reader";
        auth.authz_store().upsert_role(
            &actor,
            UpsertRoleInput {
                namespace: "root".into(),
                name: "s3-reader".into(),
                description: None,
                trust_policy_json: r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity"}]}"#.into(),
                attached_policies: vec![],
                inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::docs/*"}]}"#.into()),
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )?;

        let bob = auth
            .create_session(Principal::External {
                identity: Box::new(Identity {
                    provider: IdentityProvider::Oidc,
                    issuer: "https://idp.example.test".into(),
                    subject: "bob".into(),
                    ..Identity::default()
                }),
                role_arn: role.into(),
            })
            .await?;

        let creds = auth
            .issue_user_sts(IssueUserStsRequest {
                cookie: &bob.cookie,
                csrf: &bob.csrf_token,
                duration_seconds: 900,
                scope: UserStsScope::All,
                role_session_name: Some("bob-cli"),
            })
            .await?;
        let session = auth
            .signing_session(&creds.credentials.access_key_id)
            .await?
            .expect("mapped user STS must resolve");
        assert!(session.allows(s3_actions::GET_OBJECT, "arn:aws:s3:::docs/readme.md")?);
        assert!(!session.allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::docs/readme.md")?);
        assert!(!session.allows(
            ddb_actions::GET_ITEM,
            "arn:aws:dynamodb:us-east-1:0:table/orders"
        )?);
        Ok(())
    }
}
