//! Shared HTTP status and JSON/text error mapping for `gamja-console`.

use super::http::{BoxBody, boxed_text};
use http::Response;
use model::Error;

/// Error type for IAM- and tenant-scoped user-space HTTP API operations.
#[derive(Debug)]
pub enum UserApiError {
    Forbidden(&'static str),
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
            UserApiError::Core(core) => Self::to_response(core),
        }
    }
}
