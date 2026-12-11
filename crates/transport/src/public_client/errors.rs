//! Typed, safely loggable public AWS API failures.

use super::credentials::CredentialError;
use crate::http_client::{HttpClientError, HttpResponse};
use http::StatusCode;
use std::fmt;

/// The error codes needed by reconciliation drivers. Unknown wire codes stay
/// opaque: never propagate an untrusted response body or message into logs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AwsErrorCode {
    ResourceNotFoundException,
    ConflictException,
    NotFound,
    NoSuchBucket,
    NoSuchKey,
    ResourceAlreadyExistsException,
    ConditionalCheckFailedException,
    Throttling,
    ThrottlingException,
    TooManyRequestsException,
    RequestLimitExceeded,
    ProvisionedThroughputExceededException,
    SlowDown,
    AccessDenied,
    AccessDeniedException,
    ExpiredToken,
    InvalidIdentityToken,
    ValidationException,
    Unknown,
}

impl AwsErrorCode {
    pub fn from_wire(raw: &str) -> Self {
        let code = raw
            .rsplit('#')
            .next()
            .unwrap_or(raw)
            .split(':')
            .next()
            .unwrap_or(raw);
        match code {
            "ResourceNotFoundException" => Self::ResourceNotFoundException,
            "ConflictException" => Self::ConflictException,
            "NotFound" => Self::NotFound,
            "NoSuchBucket" => Self::NoSuchBucket,
            "NoSuchKey" => Self::NoSuchKey,
            "ResourceAlreadyExistsException" => Self::ResourceAlreadyExistsException,
            "ConditionalCheckFailedException" => Self::ConditionalCheckFailedException,
            "Throttling" => Self::Throttling,
            "ThrottlingException" => Self::ThrottlingException,
            "TooManyRequestsException" => Self::TooManyRequestsException,
            "RequestLimitExceeded" => Self::RequestLimitExceeded,
            "ProvisionedThroughputExceededException" => {
                Self::ProvisionedThroughputExceededException
            }
            "SlowDown" => Self::SlowDown,
            "AccessDenied" => Self::AccessDenied,
            "AccessDeniedException" => Self::AccessDeniedException,
            "ExpiredToken" => Self::ExpiredToken,
            "InvalidIdentityToken" => Self::InvalidIdentityToken,
            "ValidationException" => Self::ValidationException,
            _ => Self::Unknown,
        }
    }

    pub const fn is_throttling(self) -> bool {
        matches!(
            self,
            Self::Throttling
                | Self::ThrottlingException
                | Self::TooManyRequestsException
                | Self::RequestLimitExceeded
                | Self::ProvisionedThroughputExceededException
                | Self::SlowDown
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportFailure {
    Connect,
    Timeout,
    Exchange,
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PublicApiError {
    InvalidRequest(&'static str),
    Credentials(Box<CredentialError>),
    Signing,
    Transport(TransportFailure),
    Response {
        status: StatusCode,
        code: AwsErrorCode,
    },
}

impl PublicApiError {
    pub(crate) fn from_transport(error: &HttpClientError) -> Self {
        let kind = match error {
            HttpClientError::Connect(_) => TransportFailure::Connect,
            HttpClientError::Timeout => TransportFailure::Timeout,
            HttpClientError::Transport(_) => TransportFailure::Exchange,
            _ => TransportFailure::Rejected,
        };
        Self::Transport(kind)
    }

    pub(crate) fn from_response(response: &HttpResponse) -> Self {
        let code = response
            .headers
            .get("x-amzn-errortype")
            .and_then(|value| value.to_str().ok())
            .map(AwsErrorCode::from_wire)
            .or_else(|| {
                let doc: serde_json::Value = serde_json::from_slice(&response.body).ok()?;
                ["__type", "code", "Code"]
                    .into_iter()
                    .find_map(|key| doc.get(key).and_then(serde_json::Value::as_str))
                    .map(AwsErrorCode::from_wire)
            })
            .or_else(|| {
                let doc = xmltree::Element::parse(response.body.as_ref()).ok()?;
                let error = if doc.name == "Error" {
                    &doc
                } else {
                    doc.get_child("Error")?
                };
                error
                    .get_child("Code")
                    .and_then(xmltree::Element::get_text)
                    .map(|value| AwsErrorCode::from_wire(&value))
            })
            .unwrap_or(AwsErrorCode::Unknown);
        Self::Response {
            status: response.status,
            code,
        }
    }

    pub(crate) fn retryable(&self) -> bool {
        match self {
            Self::Transport(
                TransportFailure::Connect | TransportFailure::Timeout | TransportFailure::Exchange,
            ) => true,
            Self::Response { status, code } => {
                status.is_server_error()
                    || *status == StatusCode::TOO_MANY_REQUESTS
                    || code.is_throttling()
            }
            _ => false,
        }
    }
}

impl fmt::Display for PublicApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidRequest(message) => write!(f, "invalid public API request: {message}"),
            Self::Credentials(error) => write!(f, "{error}"),
            Self::Signing => f.write_str("could not sign public API request"),
            Self::Transport(kind) => write!(f, "public API transport failure: {kind:?}"),
            Self::Response { status, code } => write!(f, "public API returned {status}: {code:?}"),
        }
    }
}

impl std::error::Error for PublicApiError {}
