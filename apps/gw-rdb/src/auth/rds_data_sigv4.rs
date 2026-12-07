//! AWS SigV4 verification (service `"rds-data"`) and `auth::authz::Authorizer` enforcement
//! for the `:8086` AWS RDS Data API (`RDSDataService`).

use crate::data_api::{error::DataApiError, secret::SecretLookupCreds};
use auth::{
    authz::{Authorizer, AuthzRequest},
    sigv4::{SigV4Error, SigV4ErrorKind, SigV4Request},
};
use contracts::{authz::Principal, iam_actions::secretsmanager as sm_iam};
use gateway_kit::security::SecuritySyncTracker;
use http::HeaderMap;
use model::{crypto::ct_eq, time::now_ms};
use std::{net::IpAddr, sync::Arc};
use zeroize::Zeroizing;

const ALLOWED_SERVICES: &[&str] = &["rds-data"];

/// Authenticated caller identity for an RDS Data API request.
#[derive(Clone)]
pub struct RdsDataIdentity {
    pub access_key: String,
    pub principal: String,
    pub namespace: String,
    pub secret_creds: SecretLookupCreds,
}

/// SigV4 verifier & IAM Authorizer wrapper for `:8086` `RDSDataService`.
pub struct RdsDataVerifier {
    sigv4: auth::sigv4::SigV4Verifier,
    region: String,
    authority: Option<Arc<auth::Authority>>,
    sync_tracker: Option<Arc<SecuritySyncTracker>>,
}

impl RdsDataVerifier {
    pub fn new(
        region: impl Into<String>,
        max_clock_skew_secs: u64,
        authority: Option<Arc<auth::Authority>>,
    ) -> Self {
        let region = region.into();
        let sigv4 =
            auth::sigv4::SigV4Verifier::new(region.clone(), ALLOWED_SERVICES, max_clock_skew_secs);
        Self {
            sigv4,
            region,
            authority,
            sync_tracker: None,
        }
    }

    pub fn with_sync_tracker(mut self, tracker: Arc<SecuritySyncTracker>) -> Self {
        self.sync_tracker = Some(tracker);
        self
    }

    pub fn region(&self) -> &str {
        &self.region
    }

    pub async fn verify_and_authorize(
        &self,
        request: SigV4Request<'_>,
        action: &str,
        resource_arn: &str,
        secret_arn: Option<&str>,
        source_ip: Option<IpAddr>,
    ) -> Result<RdsDataIdentity, DataApiError> {
        if let Some(tracker) = &self.sync_tracker
            && tracker.is_stale_configured(now_ms())
        {
            return Err(DataApiError::access_denied(
                "security state synchronization is stale",
            ));
        }

        let now_secs = model::time::now_secs();
        let validated = self
            .sigv4
            .parse_and_validate_at(request, now_secs)
            .map_err(map_sigv4_error)?;

        let supplied_token = header_str(request.headers, contracts::headers::amz::SECURITY_TOKEN)?;
        let access_key = validated.access_key();

        let Some(authority) = &self.authority else {
            return Err(DataApiError::access_denied("unknown AWS access key"));
        };
        let session = authority
            .signing_session(access_key)
            .await
            .map_err(|e| DataApiError::access_denied(e.to_string()))?
            .ok_or_else(|| DataApiError::access_denied("invalid or expired AWS access key"))?;

        if session
            .credential
            .expires_at
            .is_some_and(|exp| exp <= now_secs)
        {
            return Err(DataApiError::access_denied("security token expired"));
        }
        match (session.credential.session_token.as_deref(), supplied_token) {
            (Some(expected), Some(supplied)) if ct_eq(expected.as_bytes(), supplied.as_bytes()) => {
            }
            (None, None) => {}
            _ => {
                return Err(DataApiError::access_denied("invalid security token"));
            }
        }
        validated
            .verify_signature(session.credential.secret_key.expose_secret())
            .map_err(map_sigv4_error)?;

        if authority.is_quarantined(access_key) {
            return Err(DataApiError::access_denied(contracts::QUARANTINED_MSG));
        }

        let namespace = session
            .authz_principal()
            .map_or_else(|| "root".to_owned(), |p| p.namespace().to_owned());
        if let Some(principal) = session.authz_principal().cloned() {
            authorize_via_authorizer(
                Arc::clone(authority.authorizer()),
                principal.clone(),
                action,
                resource_arn,
                (session.inline_policy_json(), session.session_policy_json()),
                source_ip,
            )
            .await?;
            if let Some(sec_arn) = secret_arn {
                authorize_via_authorizer(
                    Arc::clone(authority.authorizer()),
                    principal,
                    sm_iam::GET_SECRET_VALUE,
                    sec_arn,
                    (session.inline_policy_json(), session.session_policy_json()),
                    source_ip,
                )
                .await
                .map_err(|_| {
                    DataApiError::access_denied(
                        "caller policy denies secretsmanager:GetSecretValue for secretArn",
                    )
                })?;
            }
        } else {
            let allowed = session
                .allows(action, resource_arn)
                .map_err(|e| DataApiError::access_denied(e.to_string()))?;
            if !allowed {
                return Err(DataApiError::access_denied(
                    "caller policy denies requested RDS Data API operation",
                ));
            }
            if let Some(sec_arn) = secret_arn {
                let sec_allowed = session
                    .allows(sm_iam::GET_SECRET_VALUE, sec_arn)
                    .map_err(|e| DataApiError::access_denied(e.to_string()))?;
                if !sec_allowed {
                    return Err(DataApiError::access_denied(
                        "caller policy denies secretsmanager:GetSecretValue for secretArn",
                    ));
                }
            }
        }

        let secret_creds = SecretLookupCreds {
            access_key: access_key.to_owned(),
            secret_key: Zeroizing::new(session.credential.secret_key.expose_secret().to_owned()),
            session_token: session
                .credential
                .session_token
                .map(|t| Zeroizing::new(t.to_owned())),
        };
        Ok(RdsDataIdentity {
            access_key: access_key.to_owned(),
            principal: session.credential.principal,
            namespace,
            secret_creds,
        })
    }
}

async fn authorize_via_authorizer(
    authorizer: Arc<Authorizer>,
    principal: Principal,
    action: &str,
    resource_arn: &str,
    policies: (Option<&str>, Option<&str>),
    source_ip: Option<IpAddr>,
) -> Result<(), DataApiError> {
    let action_owned = action.to_owned();
    let arn_owned = resource_arn.to_owned();
    let inline_owned = policies.0.map(str::to_owned);
    let session_owned = policies.1.map(str::to_owned);

    let decision = tokio::task::spawn_blocking(move || {
        let mut req = AuthzRequest::new(&action_owned, &arn_owned);
        req.source_ip = source_ip;
        req.inline_policy_json = inline_owned.as_deref();
        req.session_policy_json = session_owned.as_deref();
        authorizer.authorize(&principal, &req)
    })
    .await
    .map_err(|_| DataApiError::access_denied("authorization worker failed"))?
    .map_err(|e| DataApiError::access_denied(e.to_string()))?;

    if !decision.is_allow() {
        return Err(DataApiError::access_denied(
            "caller policy denies requested RDS Data API operation",
        ));
    }
    Ok(())
}

fn map_sigv4_error(err: SigV4Error) -> DataApiError {
    match err.kind {
        SigV4ErrorKind::InvalidHeader => DataApiError::bad_request(err.message),
        _ => DataApiError::access_denied(err.message),
    }
}

fn header_str(
    headers: &HeaderMap,
    name: impl http::header::AsHeaderName,
) -> Result<Option<&str>, DataApiError> {
    let mut values = headers.get_all(name).iter();
    let Some(val) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(DataApiError::bad_request("duplicate request header"));
    }
    val.to_str()
        .map(Some)
        .map_err(|_| DataApiError::bad_request("non-ASCII request header"))
}
