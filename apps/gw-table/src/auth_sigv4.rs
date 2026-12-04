//! AWS SigV4 HMAC-SHA256 verification via `auth::sigv4`, `crates/auth` credential lookup,
//! and IAM Deny-wins policy evaluation.

#[path = "iam_policy.rs"]
mod iam_policy;

pub use auth::sigv4::SigV4Request;
#[cfg(test)]
pub use auth::sigv4::{SigV4Credentials, sha256_hex};
use contracts::{iam_policy::GlobMatcher, secret::SecretString};
pub use iam_policy::IamPolicy;

use crate::{
    config::StaticTableCredential,
    error::{DynamoError, DynamoErrorCode},
};
use auth::sigv4::{SigV4Error, SigV4ErrorKind};
use constant_time_eq::constant_time_eq;
use http::HeaderMap;
use std::{collections::BTreeMap, sync::Arc};

const ALLOWED_SERVICES: &[&str] = &["dynamodb", "gamjavector"];

/// Authenticated caller identity attached to validated requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthIdentity {
    pub access_key: String,
    pub principal: String,
}

#[derive(Clone, Debug)]
struct StaticEntry {
    access_key: String,
    secret_key: SecretString,
    tables: Vec<GlobMatcher>,
    read: bool,
    write: bool,
    policy: Option<IamPolicy>,
}

/// SigV4 authenticator and IAM policy verifier backed by static credentials and/or `auth::Authority`.
pub struct SigV4Verifier {
    sigv4: auth::sigv4::SigV4Verifier,
    region: String,
    require_sigv4: bool,
    static_creds: BTreeMap<String, StaticEntry>,
    policies: BTreeMap<String, IamPolicy>,
    authority: Option<Arc<auth::Authority>>,
}

impl SigV4Verifier {
    pub fn new(
        region: impl Into<String>,
        require_sigv4: bool,
        max_clock_skew_secs: u64,
        static_credentials: &[StaticTableCredential],
        iam_policies: &BTreeMap<String, String>,
        authority: Option<Arc<auth::Authority>>,
    ) -> model::Result<Self> {
        let region = region.into();
        let mut static_creds = BTreeMap::new();
        for c in static_credentials {
            let policy = c
                .policy_json
                .as_deref()
                .map(IamPolicy::from_json)
                .transpose()?;
            static_creds.insert(
                c.access_key.clone(),
                StaticEntry {
                    access_key: c.access_key.clone(),
                    secret_key: c.secret_key.clone(),
                    tables: c
                        .tables
                        .iter()
                        .map(|pat| GlobMatcher::compile(pat))
                        .collect(),
                    read: c.read,
                    write: c.write,
                    policy,
                },
            );
        }
        let mut policies = BTreeMap::new();
        for (k, json) in iam_policies {
            policies.insert(k.clone(), IamPolicy::from_json(json)?);
        }
        let sigv4 =
            auth::sigv4::SigV4Verifier::new(region.clone(), ALLOWED_SERVICES, max_clock_skew_secs);
        Ok(Self {
            sigv4,
            region,
            require_sigv4,
            static_creds,
            policies,
            authority,
        })
    }

    pub async fn verify_and_authorize(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        table_name: Option<&str>,
        is_write: bool,
    ) -> Result<AuthIdentity, DynamoError> {
        let now_secs = model::time::now_secs();
        self.verify_and_authorize_at(request, action, table_name, is_write, now_secs)
            .await
    }

    pub async fn verify_and_authorize_at(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        table_name: Option<&str>,
        is_write: bool,
        now_secs: u64,
    ) -> Result<AuthIdentity, DynamoError> {
        if !self.require_sigv4 && !request.headers.contains_key(http::header::AUTHORIZATION) {
            return Ok(AuthIdentity {
                access_key: "anonymous".to_owned(),
                principal: "anonymous".to_owned(),
            });
        }

        let validated = self
            .sigv4
            .parse_and_validate_at(request, now_secs)
            .map_err(map_sigv4_error)?;

        let supplied_token = header_str(request.headers, contracts::headers::amz::SECURITY_TOKEN)?;
        let resource = self.resource_arn(table_name);
        let access_key = validated.access_key();

        if let Some(entry) = self.static_creds.get(access_key) {
            if supplied_token.is_some() {
                return Err(DynamoError::new(
                    DynamoErrorCode::UnrecognizedClientException,
                    "unexpected security token for static credential",
                ));
            }
            validated
                .verify_signature(entry.secret_key.expose_secret())
                .map_err(map_sigv4_error)?;
            self.authorize_static(entry, action, &resource, table_name, is_write)?;
            self.check_attached_policy(&entry.access_key, &entry.access_key, action, &resource)?;
            return Ok(AuthIdentity {
                access_key: entry.access_key.clone(),
                principal: entry.access_key.clone(),
            });
        }

        let Some(authority) = &self.authority else {
            return Err(DynamoError::new(
                DynamoErrorCode::UnrecognizedClientException,
                "unknown AWS access key",
            ));
        };
        let session = authority
            .signing_session(access_key)
            .await
            .map_err(|e| DynamoError::access_denied(e.to_string()))?
            .ok_or_else(|| {
                DynamoError::new(
                    DynamoErrorCode::UnrecognizedClientException,
                    "invalid or expired AWS access key",
                )
            })?;

        if session
            .credential
            .expires_at
            .is_some_and(|exp| exp <= now_secs)
        {
            return Err(DynamoError::access_denied("security token expired"));
        }
        match (session.credential.session_token.as_deref(), supplied_token) {
            (Some(expected), Some(supplied))
                if constant_time_eq(expected.as_bytes(), supplied.as_bytes()) => {}
            (None, None) => {}
            _ => {
                return Err(DynamoError::new(
                    DynamoErrorCode::UnrecognizedClientException,
                    "invalid security token",
                ));
            }
        }
        validated
            .verify_signature(session.credential.secret_key.expose_secret())
            .map_err(map_sigv4_error)?;

        if authority.is_quarantined(access_key) && (is_write || authority.quarantine_blocks_reads())
        {
            return Err(DynamoError::access_denied(contracts::QUARANTINED_MSG));
        }

        let allowed = session
            .allows(action, &resource)
            .map_err(|e| DynamoError::access_denied(e.to_string()))?;
        if !allowed {
            return Err(DynamoError::access_denied(
                "caller policy denies requested table operation",
            ));
        }
        self.check_attached_policy(access_key, &session.credential.principal, action, &resource)?;

        Ok(AuthIdentity {
            access_key: access_key.to_owned(),
            principal: session.credential.principal,
        })
    }

    fn authorize_static(
        &self,
        entry: &StaticEntry,
        action: &str,
        resource: &str,
        table_name: Option<&str>,
        is_write: bool,
    ) -> Result<(), DynamoError> {
        if let Some(policy) = &entry.policy
            && !policy.allows(action, resource)
        {
            return Err(DynamoError::access_denied(
                "IAM policy denies table operation",
            ));
        }
        if is_write && !entry.write {
            return Err(DynamoError::access_denied(
                "credential lacks write permission",
            ));
        }
        if !is_write && !entry.read {
            return Err(DynamoError::access_denied(
                "credential lacks read permission",
            ));
        }
        if let Some(table) = table_name
            && !entry.tables.is_empty()
            && !entry
                .tables
                .iter()
                .any(|matcher| matcher.matches::<false>(table))
        {
            return Err(DynamoError::access_denied(format!(
                "credential lacks access to table '{table}'"
            )));
        }
        Ok(())
    }

    fn check_attached_policy(
        &self,
        access_key: &str,
        principal: &str,
        action: &str,
        resource: &str,
    ) -> Result<(), DynamoError> {
        if let Some(policy) = self
            .policies
            .get(access_key)
            .or_else(|| self.policies.get(principal))
            && !policy.allows(action, resource)
        {
            return Err(DynamoError::access_denied(
                "IAM policy explicitly or implicitly denies operation",
            ));
        }
        Ok(())
    }

    pub fn resource_arn(&self, table_name: Option<&str>) -> String {
        match table_name {
            Some(t) => format!("arn:aws:dynamodb:{}:000000000000:table/{t}", self.region),
            None => "*".to_owned(),
        }
    }
}

fn map_sigv4_error(err: SigV4Error) -> DynamoError {
    match err.kind {
        SigV4ErrorKind::MissingAuthorization => {
            DynamoError::new(DynamoErrorCode::AccessDeniedException, err.message)
        }
        SigV4ErrorKind::InvalidHeader => DynamoError::validation(err.message),
        SigV4ErrorKind::MalformedAuthorization
        | SigV4ErrorKind::InvalidScope
        | SigV4ErrorKind::MissingDate
        | SigV4ErrorKind::InvalidDate
        | SigV4ErrorKind::ClockSkewExceeded
        | SigV4ErrorKind::PayloadDigestMismatch
        | SigV4ErrorKind::MissingSignedHeader
        | SigV4ErrorKind::SignatureMismatch => {
            DynamoError::new(DynamoErrorCode::InvalidSignatureException, err.message)
        }
    }
}

/// Sign an HTTP request with AWS SigV4 (used by tests and client helpers).
#[cfg(test)]
pub fn sign_v4(
    credentials: SigV4Credentials<'_>,
    method: &str,
    path: &str,
    host: &str,
    amz_date: &str,
    target: Option<&str>,
    body: &[u8],
) -> String {
    let payload_hash = sha256_hex(body);
    let mut headers = vec![
        ("host", host),
        (
            contracts::headers::amz::CONTENT_SHA256,
            payload_hash.as_str(),
        ),
        (contracts::headers::amz::DATE, amz_date),
    ];
    if let Some(t) = target {
        headers.push(("x-amz-target", t));
    }
    auth::sigv4::sign_v4(
        credentials,
        method,
        path,
        "",
        &headers,
        amz_date,
        &payload_hash,
    )
}

fn header_str(
    headers: &HeaderMap,
    name: impl http::header::AsHeaderName,
) -> Result<Option<&str>, DynamoError> {
    let mut values = headers.get_all(name).iter();
    let Some(val) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(DynamoError::validation("duplicate request header"));
    }
    val.to_str()
        .map(Some)
        .map_err(|_| DynamoError::validation("non-ASCII request header"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_entry_debug_redacts_secret_key() {
        let entry = StaticEntry {
            access_key: "AKIASTATICENTRY".into(),
            secret_key: SecretString::new("table-static-entry-secret-42"),
            tables: vec![GlobMatcher::compile("*")],
            read: true,
            write: false,
            policy: None,
        };
        let dbg = format!("{entry:?}");
        assert!(dbg.contains("AKIASTATICENTRY"));
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("table-static-entry-secret-42"));
    }
}
