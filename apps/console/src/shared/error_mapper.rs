//! Shared HTTP status and JSON/text error mapping for `gamja-console`.

use super::response_helpers::{BoxBody, boxed_text};
use http::{Response, StatusCode};
use model::Error;

/// Error type for RBAC- and tenant-scoped user-space HTTP API operations.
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

impl From<crate::user_tables_ops::TableOpError> for UserApiError {
    fn from(err: crate::user_tables_ops::TableOpError) -> Self {
        match err {
            crate::user_tables_ops::TableOpError::Forbidden(msg) => Self::Forbidden(msg),
            crate::user_tables_ops::TableOpError::Core(e) => Self::Core(e),
        }
    }
}

pub type ApiResult<T> = std::result::Result<T, UserApiError>;

/// Unified error mapper between `model::Error`, `UserApiError`, and HTTP status/responses.
pub(crate) struct ConsoleErrorMapper;

impl ConsoleErrorMapper {
    pub(crate) fn status_code(err: &Error) -> StatusCode {
        match err {
            Error::Unauthorized => StatusCode::UNAUTHORIZED,
            Error::NotFound => StatusCode::NOT_FOUND,
            Error::InvalidArgument(_) => StatusCode::BAD_REQUEST,
            Error::Conflict(_) => StatusCode::CONFLICT,
            Error::ResourceExhausted(_) => StatusCode::TOO_MANY_REQUESTS,
            _ => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    pub(crate) fn to_response(err: &Error) -> Response<BoxBody> {
        let status = Self::status_code(err);
        let msg = if status == StatusCode::SERVICE_UNAVAILABLE {
            "service unavailable"
        } else {
            "request denied"
        };
        boxed_text(status.as_u16(), msg)
    }

    pub(crate) fn user_to_response(err: &UserApiError) -> Response<BoxBody> {
        match err {
            UserApiError::Forbidden(msg) => boxed_text(403, msg),
            UserApiError::Core(core) => Self::to_response(core),
        }
    }

    pub(crate) fn map_authority_status(status: StatusCode) -> ApiResult<()> {
        match status {
            StatusCode::OK | StatusCode::ACCEPTED | StatusCode::CREATED => Ok(()),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                Err(UserApiError::Forbidden("operation denied by authority"))
            }
            StatusCode::BAD_REQUEST => {
                Err(Error::InvalidArgument("authority rejected invalid request").into())
            }
            StatusCode::NOT_FOUND => Err(Error::NotFound.into()),
            StatusCode::CONFLICT => Err(Error::Conflict("storage conflict".into()).into()),
            StatusCode::TOO_MANY_REQUESTS => {
                Err(Error::ResourceExhausted("authority rate limited".into()).into())
            }
            _ => Err(Error::Backend(Box::new(std::io::Error::other(format!(
                "authority returned HTTP {}",
                status.as_u16()
            ))))
            .into()),
        }
    }
}
