//! Shared HTTP status and JSON/text error mapping for `gamja-console`.

#[cfg(feature = "user")]
use super::http::bytes_response;
use super::http::{BoxBody, boxed_text};
#[cfg(feature = "user")]
use bytes::Bytes;
use http::Response;
#[cfg(feature = "user")]
use http::{HeaderName, HeaderValue, StatusCode};
use model::Error;

/// Error type for IAM- and tenant-scoped user-space HTTP API operations.
#[derive(Debug)]
pub enum UserApiError {
    Forbidden(&'static str),
    #[cfg(feature = "user")]
    Json {
        status: u16,
        body: serde_json::Value,
        request_id: Option<String>,
    },
    Core(Error),
}

impl From<Error> for UserApiError {
    fn from(err: Error) -> Self {
        Self::Core(err)
    }
}

pub type ApiResult<T> = std::result::Result<T, UserApiError>;

/// Unified error mapper between `model::Error`, `UserApiError`, and HTTP status/responses.
pub(crate) struct ConsoleErrorMapper;

impl ConsoleErrorMapper {
    /// The console's single plain-text error response builder (ops and user
    /// APIs). Status and text come from [`auth::http::gateway_denial`], which
    /// applies the quarantine override and the shared gateway table; the
    /// dashboard reads only the status.
    pub(crate) fn to_response(err: &Error) -> Response<BoxBody> {
        let (status, message) = auth::http::gateway_denial(err);
        boxed_text(status, message)
    }

    pub(crate) fn user_to_response(err: &UserApiError) -> Response<BoxBody> {
        match err {
            UserApiError::Forbidden(msg) => boxed_text(403, msg),
            #[cfg(feature = "user")]
            UserApiError::Json {
                status,
                body,
                request_id,
            } => {
                let code =
                    StatusCode::from_u16(*status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
                let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
                let mut resp = bytes_response(
                    code,
                    HeaderValue::from_static("application/json"),
                    Bytes::from(payload),
                );
                if let Some(req_id) = request_id
                    && let Ok(val) = HeaderValue::from_str(req_id)
                {
                    resp.headers_mut().insert(
                        HeaderName::from_static(contracts::headers::AMZN_REQUEST_ID),
                        val,
                    );
                }
                resp
            }
            UserApiError::Core(core) => Self::to_response(core),
        }
    }
}
