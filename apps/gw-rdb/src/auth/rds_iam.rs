//! AWS RDS IAM Database Authentication (`rds-db:connect`) presigned SigV4 token verifier.
//!
//! Verifies tokens produced by `aws rds generate-db-auth-token` and `@aws-sdk/rds-signer`
//! against Gamja's unified `auth::Authority` (`ASIA...` STS & `AKIA...` static keys) and
//! `auth::authz::Authorizer` (`Action = "rds-db:connect"`,
//! `Resource = "arn:aws:rds-db:<region>:<ns>:dbuser:<cluster>/<dbuser>"`).

use super::scram::hmac_sha256;
use auth::{
    authz::{Authorizer, AuthzRequest},
    sigv4::{SIGV4_ALGORITHM, UNSIGNED_PAYLOAD, derive_signing_key, hex_decode_32, sha256_hex},
};
use contracts::{
    authz::Principal,
    iam_actions::rds_db,
    rdb::{RdbError, RdbErrorCode, RdbResult},
};
use gateway_kit::security::SecuritySyncTracker;
use model::{
    crypto::{ct_eq, ct_eq_32},
    encoding::uri_encode,
    time::{now_ms, now_secs, parse_amz_date_utc},
};
use std::{net::IpAddr, sync::Arc};

/// Official AWS RDS IAM token maximum validity duration (15 minutes = 900 seconds).
pub const MAX_RDS_IAM_EXPIRES_SECS: u64 = 900;
const EMPTY_BODY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Parsed components of an AWS RDS IAM presigned `Action=connect` token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedRdsAuthToken {
    pub host_header: String,
    pub db_user: String,
    pub access_key: String,
    pub short_date: String,
    pub region: String,
    pub service: String,
    pub amz_date: String,
    pub signed_epoch_secs: u64,
    pub expires_secs: u64,
    pub session_token: Option<String>,
    pub canonical_query: String,
    pub signature: [u8; 32],
}

/// Verified RDS IAM caller metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RdsIamIdentity {
    pub access_key: String,
    pub principal: String,
    pub namespace: String,
}

/// Verifier for AWS `rds-db:connect` presigned SigV4 tokens.
pub struct RdsIamVerifier {
    region: String,
    cluster: String,
    max_clock_skew_secs: u64,
    allow_insecure_loopback: bool,
    authority: Option<Arc<auth::Authority>>,
    sync_tracker: Option<Arc<SecuritySyncTracker>>,
}

impl RdsIamVerifier {
    pub fn new(
        region: impl Into<String>,
        cluster: impl Into<String>,
        max_clock_skew_secs: u64,
        allow_insecure_loopback: bool,
        authority: Option<Arc<auth::Authority>>,
    ) -> Self {
        Self {
            region: region.into(),
            cluster: cluster.into(),
            max_clock_skew_secs,
            allow_insecure_loopback,
            authority,
            sync_tracker: None,
        }
    }

    pub fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.sync_tracker = Some(tracker);
        self
    }

    pub fn allows_insecure_loopback(&self) -> bool {
        self.allow_insecure_loopback
    }

    /// Verify `token` for `expected_db_user` and authorize `rds-db:connect` via `Authorizer`.
    pub async fn verify_connect_token(
        &self,
        token: &str,
        expected_db_user: &str,
        peer_ip: Option<IpAddr>,
        is_tls: bool,
    ) -> RdbResult<RdsIamIdentity> {
        let is_loopback = peer_ip.is_some_and(|ip| ip.is_loopback());
        if !is_tls && !(self.allow_insecure_loopback && is_loopback) {
            return Err(RdbError::new(
                RdbErrorCode::InvalidAuthorization,
                "TLS is required for AWS RDS IAM database authentication",
            ));
        }
        if let Some(tracker) = &self.sync_tracker
            && tracker.is_stale_configured(now_ms())
        {
            return Err(RdbError::new(
                RdbErrorCode::InvalidAuthorization,
                "security state synchronization is stale",
            ));
        }

        let parsed = parse_rds_auth_token(token)?;
        let now = now_secs();
        if parsed.region != self.region {
            return Err(RdbError::new(
                RdbErrorCode::InvalidPassword,
                "RDS IAM auth token region mismatch",
            ));
        }
        if parsed.db_user != expected_db_user {
            return Err(RdbError::new(
                RdbErrorCode::InvalidPassword,
                "RDS IAM auth token DBUser mismatch",
            ));
        }
        if parsed.expires_secs == 0 || parsed.expires_secs > MAX_RDS_IAM_EXPIRES_SECS {
            return Err(RdbError::new(
                RdbErrorCode::InvalidPassword,
                "RDS IAM auth token expiration exceeds 900 seconds",
            ));
        }
        let expires_at = parsed.signed_epoch_secs.saturating_add(parsed.expires_secs);
        if now > expires_at {
            return Err(RdbError::new(
                RdbErrorCode::InvalidPassword,
                "RDS IAM auth token has expired",
            ));
        }
        if self.max_clock_skew_secs > 0
            && parsed.signed_epoch_secs > now.saturating_add(self.max_clock_skew_secs)
        {
            return Err(RdbError::new(
                RdbErrorCode::InvalidPassword,
                "RDS IAM auth token timestamp is too far in the future",
            ));
        }

        let Some(authority) = &self.authority else {
            return Err(RdbError::new(
                RdbErrorCode::InvalidAuthorization,
                "IAM authority is not configured",
            ));
        };
        let session = authority
            .signing_session(&parsed.access_key)
            .await
            .map_err(|e| RdbError::new(RdbErrorCode::InvalidAuthorization, e.to_string()))?
            .ok_or_else(|| {
                RdbError::new(
                    RdbErrorCode::InvalidPassword,
                    "invalid or expired AWS access key",
                )
            })?;

        if session.credential.expires_at.is_some_and(|exp| exp <= now) {
            return Err(RdbError::new(
                RdbErrorCode::InvalidPassword,
                "AWS security token expired",
            ));
        }
        match (
            session.credential.session_token.as_deref(),
            parsed.session_token.as_deref(),
        ) {
            (Some(expected), Some(supplied)) if ct_eq(expected.as_bytes(), supplied.as_bytes()) => {
            }
            (None, None) => {}
            _ => {
                return Err(RdbError::new(
                    RdbErrorCode::InvalidPassword,
                    "invalid AWS session token",
                ));
            }
        }

        verify_token_signature(&parsed, session.credential.secret_key.expose_secret())?;

        if authority.is_quarantined(&parsed.access_key) {
            return Err(RdbError::new(
                RdbErrorCode::InvalidAuthorization,
                contracts::QUARANTINED_MSG,
            ));
        }

        let namespace = session
            .authz_principal()
            .map_or_else(|| "root".to_owned(), |p| p.namespace().to_owned());
        let resource_arn = format!(
            "arn:aws:rds-db:{}:{namespace}:dbuser:{}/{}",
            self.region, self.cluster, expected_db_user
        );

        if let Some(principal) = session.authz_principal().cloned() {
            authorize_rds_connect(
                Arc::clone(authority.authorizer()),
                principal,
                resource_arn,
                (
                    session.inline_policy_json().map(str::to_owned),
                    session.session_policy_json().map(str::to_owned),
                ),
                peer_ip,
                is_tls,
            )
            .await?;
        } else {
            let allowed = session
                .allows(rds_db::CONNECT, &resource_arn)
                .map_err(|e| RdbError::new(RdbErrorCode::InvalidAuthorization, e.to_string()))?;
            if !allowed {
                return Err(RdbError::new(
                    RdbErrorCode::InvalidAuthorization,
                    "IAM policy denies rds-db:connect",
                ));
            }
        }

        Ok(RdsIamIdentity {
            access_key: parsed.access_key,
            principal: session.credential.principal,
            namespace,
        })
    }
}

/// Returns `true` when `password` looks like an AWS RDS IAM presigned auth token.
pub fn looks_like_rds_auth_token(password: &str) -> bool {
    password.contains("X-Amz-Signature=") && password.contains("Action=connect")
}

/// Parse an official AWS `aws rds generate-db-auth-token` presigned token string.
pub fn parse_rds_auth_token(raw: &str) -> RdbResult<ParsedRdsAuthToken> {
    if raw.is_empty() || raw.len() > 8192 {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "invalid RDS IAM auth token length",
        ));
    }
    let normalized = if raw.starts_with("https://") || raw.starts_with("http://") {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };
    let parsed_url = url::Url::parse(&normalized).map_err(|_| {
        RdbError::new(
            RdbErrorCode::InvalidPassword,
            "malformed RDS IAM auth token URL",
        )
    })?;
    let host = parsed_url.host_str().ok_or_else(|| {
        RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token missing host",
        )
    })?;
    let host_header = match parsed_url.port() {
        Some(port) => format!("{}:{}", host.to_ascii_lowercase(), port),
        None => host.to_ascii_lowercase(),
    };
    if parsed_url.path() != "/" && !parsed_url.path().is_empty() {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token must target root path '/'",
        ));
    }

    let mut action: Option<String> = None;
    let mut db_user: Option<String> = None;
    let mut algorithm: Option<String> = None;
    let mut credential: Option<String> = None;
    let mut amz_date: Option<String> = None;
    let mut expires: Option<String> = None;
    let mut signed_headers: Option<String> = None;
    let mut session_token: Option<String> = None;
    let mut signature_hex: Option<String> = None;
    let mut canonical_pairs: Vec<(String, String)> = Vec::new();

    for (k, v) in parsed_url.query_pairs() {
        let key = k.as_ref();
        let val = v.as_ref();
        match key {
            "Action" => action = Some(val.to_owned()),
            "DBUser" => db_user = Some(val.to_owned()),
            "X-Amz-Algorithm" => algorithm = Some(val.to_owned()),
            "X-Amz-Credential" => credential = Some(val.to_owned()),
            "X-Amz-Date" => amz_date = Some(val.to_owned()),
            "X-Amz-Expires" => expires = Some(val.to_owned()),
            "X-Amz-SignedHeaders" => signed_headers = Some(val.to_owned()),
            "X-Amz-Security-Token" => session_token = Some(val.to_owned()),
            "X-Amz-Signature" => {
                signature_hex = Some(val.to_owned());
                continue;
            }
            _ => {}
        }
        canonical_pairs.push((uri_encode(key.as_bytes()), uri_encode(val.as_bytes())));
    }

    if action.as_deref() != Some("connect") {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token Action must be 'connect'",
        ));
    }
    if algorithm.as_deref() != Some(SIGV4_ALGORITHM) {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token requires AWS4-HMAC-SHA256",
        ));
    }
    if signed_headers.as_deref() != Some("host") {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token SignedHeaders must be 'host'",
        ));
    }
    let db_user = db_user.filter(|u| !u.is_empty()).ok_or_else(|| {
        RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token missing DBUser",
        )
    })?;
    let cred_raw = credential.ok_or_else(|| {
        RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token missing X-Amz-Credential",
        )
    })?;
    let parts: Vec<&str> = cred_raw.split('/').collect();
    if parts.len() != 5 || parts[3] != "rds-db" || parts[4] != "aws4_request" {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "invalid RDS IAM auth token credential scope",
        ));
    }
    let amz_date = amz_date.ok_or_else(|| {
        RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token missing X-Amz-Date",
        )
    })?;
    if amz_date.len() < 8 || &amz_date[..8] != parts[1] {
        return Err(RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token date does not match credential scope",
        ));
    }
    let signed_epoch_secs = parse_amz_date_utc(&amz_date).map_err(|_| {
        RdbError::new(
            RdbErrorCode::InvalidPassword,
            "invalid RDS IAM auth token X-Amz-Date",
        )
    })?;
    let expires_secs: u64 = expires
        .ok_or_else(|| {
            RdbError::new(
                RdbErrorCode::InvalidPassword,
                "RDS IAM auth token missing X-Amz-Expires",
            )
        })?
        .parse()
        .map_err(|_| {
            RdbError::new(
                RdbErrorCode::InvalidPassword,
                "invalid RDS IAM auth token X-Amz-Expires",
            )
        })?;
    let sig_raw = signature_hex.ok_or_else(|| {
        RdbError::new(
            RdbErrorCode::InvalidPassword,
            "RDS IAM auth token missing X-Amz-Signature",
        )
    })?;
    let signature = hex_decode_32(&sig_raw).map_err(|_| {
        RdbError::new(
            RdbErrorCode::InvalidPassword,
            "invalid RDS IAM auth token signature hex",
        )
    })?;

    canonical_pairs.sort();
    let canonical_query = canonical_pairs
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    Ok(ParsedRdsAuthToken {
        host_header,
        db_user,
        access_key: parts[0].to_owned(),
        short_date: parts[1].to_owned(),
        region: parts[2].to_owned(),
        service: parts[3].to_owned(),
        amz_date,
        signed_epoch_secs,
        expires_secs,
        session_token,
        canonical_query,
        signature,
    })
}

fn verify_token_signature(parsed: &ParsedRdsAuthToken, secret_key: &str) -> RdbResult<()> {
    let k_signing = derive_signing_key(
        secret_key,
        &parsed.short_date,
        &parsed.region,
        &parsed.service,
    );
    let scope = format!(
        "{}/{}/{}/aws4_request",
        parsed.short_date, parsed.region, parsed.service
    );
    for payload_hash in [EMPTY_BODY_SHA256, UNSIGNED_PAYLOAD] {
        let canonical_request = format!(
            "GET\n/\n{}\nhost:{}\n\nhost\n{payload_hash}",
            parsed.canonical_query, parsed.host_header
        );
        let string_to_sign = format!(
            "{SIGV4_ALGORITHM}\n{}\n{scope}\n{}",
            parsed.amz_date,
            sha256_hex(canonical_request.as_bytes())
        );
        let calculated = hmac_sha256(&*k_signing, string_to_sign.as_bytes());
        if ct_eq_32(&calculated, &parsed.signature) {
            return Ok(());
        }
    }
    Err(RdbError::new(
        RdbErrorCode::InvalidPassword,
        "RDS IAM auth token signature mismatch",
    ))
}

async fn authorize_rds_connect(
    authorizer: Arc<Authorizer>,
    principal: Principal,
    resource_arn: String,
    policies: (Option<String>, Option<String>),
    source_ip: Option<IpAddr>,
    is_tls: bool,
) -> RdbResult<()> {
    let decision = tokio::task::spawn_blocking(move || {
        let mut req = AuthzRequest::new(rds_db::CONNECT, &resource_arn);
        req.source_ip = source_ip;
        req.secure_transport = Some(is_tls);
        req.inline_policy_json = policies.0.as_deref();
        req.session_policy_json = policies.1.as_deref();
        authorizer.authorize(&principal, &req)
    })
    .await
    .map_err(|_| RdbError::new(RdbErrorCode::InvalidAuthorization, "authz worker failed"))?
    .map_err(|e| RdbError::new(RdbErrorCode::InvalidAuthorization, e.to_string()))?;

    if !decision.is_allow() {
        return Err(RdbError::new(
            RdbErrorCode::InvalidAuthorization,
            "IAM caller is not authorized to perform rds-db:connect",
        ));
    }
    Ok(())
}
