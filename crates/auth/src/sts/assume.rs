//! SigV4-authenticated STS `AssumeRole` (with role chaining & trust checks) and `GetCallerIdentity`.

use super::{
    DEFAULT_ACCOUNT_ID, Issued, SigningSession, TemporaryCredentials, trust, validate_session_name,
};
use crate::{
    Authority,
    authz::{DEFAULT_SESSION_SECS, MAX_SESSION_SECS, MIN_SESSION_SECS, RoleRecord},
    identity::{Identity, IdentityProvider},
    sigv4::{SigV4Request, SigV4Verifier},
};
use contracts::authz::{
    PolicyKind, canonical_role_key, compile_policy, format_assumed_role_user_arn,
};
use http::HeaderMap;
use model::{Error, Result, crypto::ct_eq};
use std::collections::BTreeMap;

const STS_SIGV4_REGION: &str = "us-east-1";
const STS_SIGV4_CLOCK_SKEW_SECS: u64 = 300;
/// Maximum allowed role-chaining depth (`chain_depth < 2`, yielding at most depth 2).
pub const MAX_ROLE_CHAIN_DEPTH: u8 = 2;

/// Input parameters for SigV4-authenticated `sts:AssumeRole`.
#[derive(Clone, Copy, Debug, Default)]
pub struct AssumeRoleRequest<'a> {
    pub role_arn: &'a str,
    pub role_session_name: &'a str,
    pub duration_seconds: Option<u64>,
    pub policy_json: Option<&'a str>,
    pub external_id: Option<&'a str>,
    pub tags: &'a [(String, String)],
    pub transitive_tag_keys: &'a [String],
    pub source_identity: Option<&'a str>,
}

/// Issued credentials and AWS STS assumed-role identifiers returned by `AssumeRole`.
pub struct AssumedRoleCredentials {
    pub credentials: TemporaryCredentials,
    pub assumed_role_id: String,
    pub assumed_role_arn: String,
}

/// Caller metadata returned by `sts:GetCallerIdentity`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CallerIdentity {
    pub account_id: String,
    pub arn: String,
    pub user_id: String,
}

impl Authority {
    /// Authenticate a SigV4 `service="sts"` request, enforce live expiry and quarantine,
    /// and verify `sts:AssumeRole` trust/chaining/policy rules before issuing temporary credentials.
    pub async fn assume_role_sigv4(
        &self,
        request: SigV4Request<'_>,
        params: AssumeRoleRequest<'_>,
    ) -> Result<AssumedRoleCredentials> {
        let _permit = self.enter()?;
        let now = crate::now()?;
        self.assume_role_sigv4_at(request, params, now).await
    }

    pub(crate) async fn assume_role_sigv4_at(
        &self,
        request: SigV4Request<'_>,
        params: AssumeRoleRequest<'_>,
        now_secs: u64,
    ) -> Result<AssumedRoleCredentials> {
        let (caller_access_key, caller) = self
            .authenticate_sts_caller_at(request, contracts::iam_actions::sts::ASSUME_ROLE, now_secs)
            .await?;

        if canonical_role_key(params.role_arn).is_err() {
            return Err(Error::InvalidArgument("invalid STS RoleArn".into()));
        }
        validate_session_name(params.role_session_name)?;

        if let Some(policy_json) = params.policy_json {
            compile_policy(policy_json, PolicyKind::Session)?;
        }
        if let Some(ext) = params.external_id
            && (ext.is_empty() || ext.len() > 1224 || ext.chars().any(char::is_control))
        {
            return Err(Error::InvalidArgument("invalid STS ExternalId".into()));
        }

        if caller.chain_depth >= MAX_ROLE_CHAIN_DEPTH {
            return Err(Error::Unauthorized);
        }

        if !caller.allows(contracts::iam_actions::sts::ASSUME_ROLE, params.role_arn)? {
            return Err(Error::Unauthorized);
        }

        let role = self
            .authz_store
            .resolve_role_by_arn(params.role_arn)?
            .ok_or(Error::Unauthorized)?;
        self.assume_role_sigv4_authz(&caller_access_key, &caller, params, now_secs, role)
            .await
    }

    async fn assume_role_sigv4_authz(
        &self,
        caller_access_key: &str,
        caller: &SigningSession,
        params: AssumeRoleRequest<'_>,
        now_secs: u64,
        role: RoleRecord,
    ) -> Result<AssumedRoleCredentials> {
        if !role.enabled {
            return Err(Error::Unauthorized);
        }
        let requested = params
            .duration_seconds
            .unwrap_or_else(|| DEFAULT_SESSION_SECS.min(role.max_session_secs));
        if !(MIN_SESSION_SECS..=MAX_SESSION_SECS).contains(&requested) {
            return Err(Error::InvalidArgument(
                "invalid STS duration or role session name".into(),
            ));
        }
        let effective_duration = requested.min(role.max_session_secs);
        let caller_identity = caller.identity.as_deref();
        let mut inherited_tags = BTreeMap::new();
        let mut inherited_transitive = Vec::new();
        if let Some(cid) = caller_identity {
            for k in &cid.transitive_tag_keys {
                if let Some(v) = cid.tags.get(k) {
                    inherited_tags.insert(k.clone(), v.clone());
                    inherited_transitive.push(k.clone());
                }
            }
        }
        let merged = trust::validate_and_merge_tags(
            &inherited_tags,
            &inherited_transitive,
            params.tags,
            params.transitive_tag_keys,
        )?;
        let caller_src = caller_identity.and_then(|c| c.source_identity.clone());
        let final_source_identity = match (caller_src, params.source_identity) {
            (Some(existing), Some(explicit)) if existing != explicit => {
                return Err(Error::Unauthorized);
            }
            (Some(existing), _) => Some(existing),
            (None, Some(explicit)) => Some(explicit.to_owned()),
            (None, None) => None,
        };
        let trust_caller = trust::build_sigv4_trust_caller(
            caller_access_key,
            caller,
            final_source_identity.as_deref(),
            &merged.request,
        )?;
        let require_tag_session = !merged.request.is_empty()
            || !inherited_tags.is_empty()
            || !params.transitive_tag_keys.is_empty();
        trust::evaluate_role_trust(
            &self.authorizer,
            &role,
            &trust_caller,
            &trust::TrustEvalParams {
                action: contracts::iam_actions::sts::ASSUME_ROLE,
                role_arn: params.role_arn,
                now_secs,
                request_tags: &merged.request,
                external_id: params.external_id,
                require_tag_session,
            },
        )?;

        let mut next_identity = caller_identity.cloned().unwrap_or_else(|| Identity {
            provider: IdentityProvider::Local,
            issuer: "sts".to_owned(),
            subject: caller.user_id.chars().take(256).collect(),
            ..Identity::default()
        });
        next_identity.tags = merged.merged;
        next_identity.transitive_tag_keys = merged.transitive;
        next_identity.source_identity = final_source_identity;
        next_identity.validate()?;

        let expires = now_secs
            .checked_add(effective_duration)
            .ok_or(Error::InvalidArgument("STS expiration overflow".into()))?;
        let next_depth = caller.chain_depth + 1;
        let credentials = self
            .persist_issued_credentials(Issued {
                identity: next_identity,
                role_arn: params.role_arn.to_owned(),
                session_name: params.role_session_name.to_owned(),
                expires,
                revoked: false,
                inline_policy_json: None,
                session_policy_json: params.policy_json.map(str::to_owned),
                chain_depth: next_depth,
                assumed_via_sts: true,
                caller_principals: vec![caller.caller_arn(), caller_access_key.to_owned()],
                revocation_epoch: None,
            })
            .await?;

        let assumed_role_id = format!("{}:{}", credentials.access_key_id, params.role_session_name);
        let assumed_role_arn =
            format_assumed_role_user_arn(params.role_arn, params.role_session_name)?;
        Ok(AssumedRoleCredentials {
            credentials,
            assumed_role_id,
            assumed_role_arn,
        })
    }

    /// Authenticate a SigV4 `service="sts"` request and return the caller's identity metadata.
    pub async fn get_caller_identity_sigv4(
        &self,
        request: SigV4Request<'_>,
    ) -> Result<CallerIdentity> {
        let _permit = self.enter()?;
        let now = crate::now()?;
        self.get_caller_identity_sigv4_at(request, now).await
    }

    pub(crate) async fn get_caller_identity_sigv4_at(
        &self,
        request: SigV4Request<'_>,
        now_secs: u64,
    ) -> Result<CallerIdentity> {
        let (_, session) = self
            .authenticate_sts_caller_at(
                request,
                contracts::iam_actions::sts::GET_CALLER_IDENTITY,
                now_secs,
            )
            .await?;
        Ok(CallerIdentity {
            account_id: session.account_id.clone(),
            arn: session.caller_arn(),
            user_id: session.user_id.clone(),
        })
    }

    async fn authenticate_sts_caller_at(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        now_secs: u64,
    ) -> Result<(String, SigningSession)> {
        let verifier = SigV4Verifier::new(STS_SIGV4_REGION, &["sts"], STS_SIGV4_CLOCK_SKEW_SECS);
        let validated = verifier.parse_and_validate_at(request, now_secs)?;
        let supplied_token =
            single_optional_header(request.headers, contracts::headers::amz::SECURITY_TOKEN)?;
        let access_key = validated.access_key().to_owned();
        let session = self
            .signing_session_inner(&access_key)
            .await?
            .ok_or(Error::Unauthorized)?;
        if session
            .credential
            .expires_at
            .is_some_and(|exp| exp <= now_secs)
        {
            return Err(Error::Unauthorized);
        }
        match (session.credential.session_token.as_deref(), supplied_token) {
            (Some(expected), Some(actual)) if ct_eq(expected.as_bytes(), actual.as_bytes()) => {}
            (None, None) => {}
            _ => return Err(Error::Unauthorized),
        }
        validated.verify_signature(session.credential.secret_key.expose_secret())?;
        session.check_quarantine(action)?;
        Ok((access_key, session))
    }
}

pub(super) fn parse_role_account_and_name(role_arn: &str) -> (Option<&str>, Option<&str>) {
    let rest = role_arn
        .strip_prefix("arn:aws:iam::")
        .or_else(|| role_arn.strip_prefix("arn:gamja:iam::"));
    let Some(rest) = rest else {
        return (None, None);
    };
    let Some((account, tail)) = rest.split_once(":role/") else {
        return (None, None);
    };
    let account_opt = (!account.is_empty()).then_some(account);
    let role_name = tail.rsplit('/').next().filter(|name| !name.is_empty());
    (account_opt, role_name)
}

pub(super) fn build_assumed_role_arn(role_arn: &str, session_name: &str) -> String {
    if let Ok(arn) = format_assumed_role_user_arn(role_arn, session_name) {
        return arn;
    }
    let (account, role_name) = parse_role_account_and_name(role_arn);
    let account = account.unwrap_or(DEFAULT_ACCOUNT_ID);
    let role_name = role_name.unwrap_or("role");
    format!("arn:aws:sts::{account}:assumed-role/{role_name}/{session_name}")
}

pub(super) fn build_caller_identity_arn(
    account_id: &str,
    role_arn: &str,
    session_name: Option<&str>,
    user_id: &str,
) -> String {
    if !role_arn.is_empty() {
        if let Some(session_name) = session_name {
            return build_assumed_role_arn(role_arn, session_name);
        }
        return role_arn.to_owned();
    }
    let account = if account_id.is_empty() {
        DEFAULT_ACCOUNT_ID
    } else {
        account_id
    };
    format!("arn:aws:iam::{account}:user/{user_id}")
}

fn single_optional_header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::InvalidArgument("duplicate request header".into()));
    }
    first
        .to_str()
        .map(Some)
        .map_err(|_| Error::InvalidArgument("non-ASCII request header".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput},
        records,
        sigv4::{SigV4Credentials, sha256_hex, sign_v4},
        sts::{CachedSigningSession, key as sts_key},
        test_support::{MemState, MockOidcIdp, loopback_cfg, signed_sts_headers, xml_tag},
    };
    use contracts::{StateStore, security_shield::QuarantinedPrincipal};
    use serde_json::json;
    use std::{net::SocketAddr, sync::Arc, time::Instant};

    const ENTRY: &str = "arn:gamja:iam::root:role/entry-app";
    const HOP1: &str = "arn:gamja:iam::root:role/hop-one";
    const HOP2: &str = "arn:gamja:iam::root:role/hop-two";
    const HOP3: &str = "arn:gamja:iam::root:role/hop-three";
    const DATA: &str = "arn:gamja:iam::root:role/multi-service";

    fn seed_role(auth: &Authority, name: &str, trust_policy_json: &str, inline_policy_json: &str) {
        let actor = ActorAuthority::root();
        if auth.authz_store().get_namespace("root").unwrap().is_none() {
            auth.authz_store()
                .upsert_namespace(
                    &actor,
                    UpsertNamespaceInput {
                        namespace: "root".into(),
                        display_name: None,
                        description: None,
                        boundary_policy_json: None,
                    },
                )
                .unwrap();
        }
        auth.authz_store()
            .upsert_role(
                &actor,
                UpsertRoleInput {
                    namespace: "root".into(),
                    name: name.into(),
                    description: None,
                    trust_policy_json: trust_policy_json.into(),
                    attached_policies: vec![],
                    inline_policy_json: Some(inline_policy_json.into()),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: true,
                },
            )
            .unwrap();
    }

    struct Sts(transport::http_client::HttpClient, SocketAddr);
    type Creds<'a> = (&'a str, &'a str, Option<&'a str>);
    impl Sts {
        async fn post(
            &self,
            path: &str,
            (ak, sk, tok): Creds<'_>,
            params: &[(&str, &str)],
        ) -> transport::http_client::HttpResponse {
            let body = url::form_urlencoded::Serializer::new(String::new())
                .extend_pairs(params.iter().copied())
                .finish();
            let amz = crate::http::iso8601(crate::now().unwrap()).replace(['-', ':'], "");
            let (hash, host) = (sha256_hex(body.as_bytes()), self.1.to_string());
            let mut hdrs = vec![
                ("host", host.as_str()),
                (contracts::headers::amz::CONTENT_SHA256, &hash),
                (contracts::headers::amz::DATE, &amz),
            ];
            if let Some(t) = tok {
                hdrs.push((contracts::headers::amz::SECURITY_TOKEN, t));
            }
            let az = sign_v4(
                SigV4Credentials {
                    access_key: ak,
                    secret_key: sk,
                    region: "us-east-1",
                    service: "sts",
                },
                "POST",
                path,
                "",
                &hdrs,
                &amz,
                &hash,
            );
            let mut r =
                transport::http_client::HttpRequest::post(format!("http://{}{path}", self.1))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .unwrap()
                    .header(contracts::headers::amz::DATE, &amz)
                    .unwrap()
                    .header(contracts::headers::amz::CONTENT_SHA256, &hash)
                    .unwrap()
                    .header("authorization", &az)
                    .unwrap();
            if let Some(t) = tok {
                r = r
                    .header(contracts::headers::amz::SECURITY_TOKEN, t)
                    .unwrap();
            }
            self.0.send(r.body(body)).await.unwrap()
        }
        async fn assume(
            &self,
            c: Creds<'_>,
            role: &str,
            sess: &str,
            extra: &[(&str, &str)],
        ) -> transport::http_client::HttpResponse {
            let mut p = vec![
                ("Action", "AssumeRole"),
                ("Version", "2011-06-15"),
                ("RoleArn", role),
                ("RoleSessionName", sess),
            ];
            p.extend_from_slice(extra);
            self.post("/sts", c, &p).await
        }
        async fn gci(&self, path: &str, c: Creds<'_>) -> transport::http_client::HttpResponse {
            self.post(
                path,
                c,
                &[("Action", "GetCallerIdentity"), ("Version", "2011-06-15")],
            )
            .await
        }
    }
    fn parse_creds(xml: &str) -> (String, String, String) {
        (
            xml_tag(xml, "AccessKeyId").unwrap(),
            xml_tag(xml, "SecretAccessKey").unwrap(),
            xml_tag(xml, "SessionToken").unwrap(),
        )
    }

    #[tokio::test]
    async fn http_sts_assumerole_chaining_session_policy_external_id_quarantine_and_caller_id() {
        let idp = MockOidcIdp::start().await;
        let mut cfg = loopback_cfg();
        cfg.providers.bootstrap_admin_password =
            Some(zeroize::Zeroizing::new("Admin-Test-Pass-1234!".into()));
        cfg.providers.oidc = Some(idp.oidc_config());
        let store = Arc::new(MemState::default());
        let auth = Authority::new(store.clone(), cfg).await.unwrap();
        seed_role(
            &auth,
            "entry-app",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":"alice"}}}]}"#,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","sts:AssumeRole"],"Resource":"*"}]}"#,
        );
        let hop1_trust = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:gamja:sts::root:assumed-role/entry-app/*"},"Action":"sts:AssumeRole","Condition":{"StringEquals":{"sts:ExternalId":"ext-123"}}}]}"#;
        let hop1_pol = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","sts:AssumeRole"],"Resource":"*"}]}"#;
        seed_role(&auth, "hop-one", hop1_trust, hop1_pol);
        seed_role(
            &auth,
            "hop-two",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:gamja:sts::root:assumed-role/hop-one/*"},"Action":"sts:AssumeRole"}]}"#,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","sts:AssumeRole"],"Resource":"*"}]}"#,
        );
        seed_role(
            &auth,
            "hop-three",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"sts:AssumeRole"}]}"#,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}"#,
        );
        let srv = auth
            .clone()
            .serve("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let sts = Sts(
            transport::http_client::HttpClient::new(Default::default()).unwrap(),
            srv.local_addr(),
        );

        // 1. AssumeRoleWithWebIdentity + narrowing Policy.
        let epol = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","sts:AssumeRole"],"Resource":"*"}]}).to_string();
        let jwt0 = idp.sign_jwt("alice", &["devs"]);
        let form0 = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs([
                ("Action", "AssumeRoleWithWebIdentity"),
                ("Version", "2011-06-15"),
                ("RoleArn", ENTRY),
                ("RoleSessionName", "web-entry"),
                ("WebIdentityToken", jwt0.as_str()),
                ("DurationSeconds", "1800"),
                ("Policy", epol.as_str()),
            ])
            .finish();
        let web = sts
            .0
            .send(
                transport::http_client::HttpRequest::post(format!("http://{}/sts", sts.1))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .unwrap()
                    .body(form0),
            )
            .await
            .unwrap();
        assert_eq!(web.status, 200);
        let (ak0, sk0, tok0) = parse_creds(web.text().unwrap());
        let c0 = (ak0.as_str(), sk0.as_str(), Some(tok0.as_str()));
        let s0 = auth.signing_session(&ak0).await.unwrap().unwrap();
        use contracts::iam_actions::s3 as s3_actions;
        assert!(
            s0.chain_depth() == 0
                && s0
                    .allows(s3_actions::GET_OBJECT, "arn:aws:s3:::f/r")
                    .unwrap()
                && !s0
                    .allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::f/r")
                    .unwrap()
        );
        assert!(
            auth.authorize(
                &ak0,
                Some(&tok0),
                s3_actions::GET_OBJECT,
                "arn:aws:s3:::f/r"
            )
            .await
            .unwrap()
                && !auth
                    .authorize(
                        &ak0,
                        Some(&tok0),
                        s3_actions::PUT_OBJECT,
                        "arn:aws:s3:::f/r"
                    )
                    .await
                    .unwrap()
        );

        // 2. GetCallerIdentity via SigV4 POST /.
        let gci = sts.gci("/", c0).await;
        assert_eq!(gci.status, 200);
        let gxml = gci.text().unwrap();
        assert_eq!(
            (
                xml_tag(gxml, "Account").as_deref(),
                xml_tag(gxml, "Arn").as_deref(),
                xml_tag(gxml, "UserId").as_deref()
            ),
            (
                Some("root"),
                Some("arn:gamja:sts::root:assumed-role/entry-app/web-entry"),
                Some(format!("{ak0}:web-entry").as_str())
            )
        );

        // 3. ExternalId missing/wrong (403), bad TTL (400), untrusted caller (403).
        for (role, extra, code) in [
            (HOP1, &[][..], 403),
            (HOP1, &[("ExternalId", "wrong")][..], 403),
            (
                HOP1,
                &[("ExternalId", "ext-123"), ("DurationSeconds", "43201")][..],
                400,
            ),
            (HOP2, &[][..], 403),
        ] {
            assert_eq!(sts.assume(c0, role, "h1", extra).await.status, code);
        }

        // 4. Hop 0->1 narrowing + non-escalation, hop 1->2, hop 2->3 denied (depth >= 2).
        let h1_pol = json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:DeleteObject","sts:AssumeRole"],"Resource":"*"}]}).to_string();
        let h1 = sts
            .assume(
                c0,
                HOP1,
                "hop1-sess",
                &[
                    ("ExternalId", "ext-123"),
                    ("DurationSeconds", "3600"),
                    ("Policy", &h1_pol),
                ],
            )
            .await;
        assert_eq!(h1.status, 200);
        let h1x = h1.text().unwrap();
        assert_eq!(
            xml_tag(h1x, "Arn").as_deref(),
            Some("arn:gamja:sts::root:assumed-role/hop-one/hop1-sess")
        );
        let (ak1, sk1, tok1) = parse_creds(h1x);
        let c1 = (ak1.as_str(), sk1.as_str(), Some(tok1.as_str()));
        let s1 = auth.signing_session(&ak1).await.unwrap().unwrap();
        assert!(
            s1.chain_depth() == 1
                && s1
                    .allows(s3_actions::GET_OBJECT, "arn:aws:s3:::f/a")
                    .unwrap()
                && !s1
                    .allows(s3_actions::PUT_OBJECT, "arn:aws:s3:::f/a")
                    .unwrap()
                && !s1
                    .allows(s3_actions::DELETE_OBJECT, "arn:aws:s3:::f/a")
                    .unwrap()
        );

        let h2 = sts
            .assume(c1, HOP2, "hop2-sess", &[("DurationSeconds", "900")])
            .await;
        assert_eq!(h2.status, 200);
        let (ak2, sk2, tok2) = parse_creds(h2.text().unwrap());
        let c2 = (ak2.as_str(), sk2.as_str(), Some(tok2.as_str()));
        assert_eq!(
            auth.signing_session(&ak2)
                .await
                .unwrap()
                .unwrap()
                .chain_depth(),
            2
        );
        assert_eq!(sts.assume(c2, HOP3, "h3", &[]).await.status, 403);

        // 5. Quarantine blocks GetCallerIdentity & AssumeRole, unquarantine restores.
        auth.quarantine_principal(QuarantinedPrincipal {
            target: contracts::security_shield::QuarantineTarget {
                principal_id: "alice".into(),
                reason: "c".into(),
                worm_lock_id: None,
            },
            incident_id: "i".into(),
            quarantined_at_ms: 1000,
            quarantined_by: "t".into(),
        })
        .unwrap();
        for r in [
            sts.gci("/sts", c1).await,
            sts.assume(c1, HOP2, "blk", &[]).await,
        ] {
            assert!(r.status == 403 && r.text().unwrap().contains(contracts::QUARANTINED_MSG));
        }
        assert!(
            auth.unquarantine_principal("alice").is_some()
                && sts.gci("/sts", c1).await.status == 200
        );

        // 6. Expiry rejects GetCallerIdentity; disabling role revokes hop1.
        let k2 = sts_key(&ak2).unwrap();
        let mut issued2: Issued = records::decode(&store.load(&k2).unwrap().unwrap()).unwrap();
        issued2.expires = crate::now().unwrap().saturating_sub(1);
        store
            .save(&k2, &records::encode(&issued2).unwrap())
            .unwrap();
        auth.sts_cache.invalidate_access(&ak2);
        assert_eq!(sts.gci("/sts", c2).await.status, 403);

        auth.authz_store()
            .upsert_role(
                &ActorAuthority::root(),
                UpsertRoleInput {
                    namespace: "root".into(),
                    name: "hop-one".into(),
                    description: None,
                    trust_policy_json: hop1_trust.into(),
                    attached_policies: vec![],
                    inline_policy_json: Some(hop1_pol.into()),
                    permission_boundary: None,
                    max_session_secs: 3600,
                    allow_console_admin: false,
                    enabled: false,
                },
            )
            .unwrap();
        auth.sts_cache.invalidate_role(HOP1);
        assert!(auth.signing_session(&ak1).await.unwrap().is_none());
        srv.shutdown().await.unwrap();
    }

    #[tokio::test]
    async fn dynamodb_vector_role_intersection_and_static_session_caller_id() {
        let idp = MockOidcIdp::start().await;
        let mut cfg = loopback_cfg();
        cfg.providers.oidc = Some(idp.oidc_config());
        let auth = Authority::new(Arc::new(MemState::default()), cfg)
            .await
            .unwrap();
        seed_role(
            &auth,
            "entry-app",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"StringEquals":{"gamja:sub":"alice"}}}]}"#,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:*","sts:AssumeRole"],"Resource":"*"}]}"#,
        );
        seed_role(
            &auth,
            "multi-service",
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":"arn:gamja:sts::root:assumed-role/entry-app/*"},"Action":"sts:AssumeRole"}]}"#,
            r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:*","gamjavector:*","s3:GetObject"],"Resource":"*"},{"Effect":"Deny","Action":"dynamodb:DeleteTable","Resource":"arn:aws:dynamodb:*:*:table/locked"}]}"#,
        );
        let entry = auth
            .assume_role_with_web_identity(&idp.sign_jwt("alice", &["devs"]), ENTRY, "e1", 900)
            .await
            .unwrap();
        let body = b"Action=AssumeRole&Version=2011-06-15";
        let headers = signed_sts_headers(
            &entry.access_key_id,
            entry.secret_access_key.expose_secret(),
            Some(&entry.session_token),
            body,
        );
        let narrow = r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["dynamodb:GetItem","dynamodb:PutItem","gamjavector:QueryVectors","gamjavector:CompactVectors"],"Resource":"*"}]}"#;
        let data = auth
            .assume_role_sigv4(
                SigV4Request {
                    method: "POST",
                    path: "/sts",
                    query: "",
                    headers: &headers,
                    body,
                },
                AssumeRoleRequest {
                    role_arn: DATA,
                    role_session_name: "w1",
                    duration_seconds: Some(900),
                    policy_json: Some(narrow),
                    external_id: None,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let sess = auth
            .signing_session(&data.credentials.access_key_id)
            .await
            .unwrap()
            .unwrap();
        use contracts::iam_actions::{
            dynamodb as ddb_actions, gamjavector as vec_actions, s3 as s3_actions,
        };
        for (act, res, ok) in [
            (
                ddb_actions::GET_ITEM,
                "arn:aws:dynamodb:us-east-1:0:table/orders_pub",
                true,
            ),
            (
                ddb_actions::PUT_ITEM,
                "arn:aws:dynamodb:us-east-1:0:table/orders_pub",
                true,
            ),
            (
                vec_actions::QUERY_VECTORS,
                "arn:aws:gamjavector:us-east-1:0:index/docs_main",
                true,
            ),
            (
                vec_actions::QUERY_VECTORS,
                "arn:aws:dynamodb:us-east-1:0:table/orders_pub",
                true,
            ),
            (
                ddb_actions::GET_ITEM,
                "arn:aws:dynamodb:us-east-1:0:table/orders_secret",
                true,
            ),
            (
                vec_actions::COMPACT_VECTORS,
                "arn:aws:gamjavector:us-east-1:0:index/docs_main",
                true,
            ),
            (s3_actions::GET_OBJECT, "arn:aws:s3:::bucket/obj", false),
        ] {
            assert_eq!(sess.allows(act, res).unwrap(), ok, "{act} {res}");
        }

        let (sak, ssk) = (
            "GJSA00000000000000000000000000000001",
            "static-secret-key-for-sts-caller-id-test",
        );
        auth.sts_cache.insert_if_epoch(sak, Arc::new(CachedSigningSession {
            secret_key: ssk.into(), session_token: None, expires_at: None, principal: format!("sa:{sak}"),
            inline_policy_json: Some(r#"{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"*"}]}"#.into()),
            session_policy_json: None, identity: None, authz_principal: None, chain_depth: 0, role_arn: String::new(),
            account_id: DEFAULT_ACCOUNT_ID.into(), user_id: sak.into(), session_name: None, cached_at: Instant::now(),
        }), auth.sts_cache.epoch());
        let gbody = b"Action=GetCallerIdentity&Version=2011-06-15";
        let gh = signed_sts_headers(sak, ssk, None, gbody);
        let caller = auth
            .get_caller_identity_sigv4(SigV4Request {
                method: "POST",
                path: "/sts",
                query: "",
                headers: &gh,
                body: gbody,
            })
            .await
            .unwrap();
        assert_eq!(
            (
                caller.account_id.as_str(),
                caller.user_id.as_str(),
                caller.arn.as_str()
            ),
            (
                DEFAULT_ACCOUNT_ID,
                sak,
                format!("arn:aws:iam::{DEFAULT_ACCOUNT_ID}:user/{sak}").as_str()
            )
        );
    }
}
