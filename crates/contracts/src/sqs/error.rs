//! Canonical AWS SQS error codes and typed `SqsError` taxonomy.

use model::Error;
use serde::{Deserialize, Serialize};
use std::fmt;

/// AWS SQS protocol error code with canonical HTTP status and wire code string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SqsErrorCode {
    NonExistentQueue,
    QueueDeletedRecently,
    QueueNameExists,
    PurgeQueueInProgress,
    ReceiptHandleIsInvalid,
    MessageNotInflight,
    BatchEntryIdsNotDistinct,
    TooManyEntriesInBatchRequest,
    EmptyBatchRequest,
    BatchRequestTooLong,
    InvalidBatchEntryId,
    InvalidAttributeName,
    InvalidAttributeValue,
    InvalidParameterValue,
    MissingParameter,
    InvalidIdFormat,
    InvalidMessageContents,
    OverLimit,
    AccessDenied,
    InvalidAction,
    ResourceNotFoundException,
    UnsupportedOperation,
    InternalError,
}

impl SqsErrorCode {
    /// Official AWS SQS error code string used in Query XML `<Code>` and JSON `__type`.
    pub const fn aws_code(self) -> &'static str {
        match self {
            Self::NonExistentQueue => "AWS.SimpleQueueService.NonExistentQueue",
            Self::QueueDeletedRecently => "AWS.SimpleQueueService.QueueDeletedRecently",
            Self::QueueNameExists => "QueueAlreadyExists",
            Self::PurgeQueueInProgress => "AWS.SimpleQueueService.PurgeQueueInProgress",
            Self::ReceiptHandleIsInvalid => "ReceiptHandleIsInvalid",
            Self::MessageNotInflight => "AWS.SimpleQueueService.MessageNotInflight",
            Self::BatchEntryIdsNotDistinct => "AWS.SimpleQueueService.BatchEntryIdsNotDistinct",
            Self::TooManyEntriesInBatchRequest => {
                "AWS.SimpleQueueService.TooManyEntriesInBatchRequest"
            }
            Self::EmptyBatchRequest => "AWS.SimpleQueueService.EmptyBatchRequest",
            Self::BatchRequestTooLong => "AWS.SimpleQueueService.BatchRequestTooLong",
            Self::InvalidBatchEntryId => "AWS.SimpleQueueService.InvalidBatchEntryId",
            Self::InvalidAttributeName => "InvalidAttributeName",
            Self::InvalidAttributeValue => "InvalidAttributeValue",
            Self::InvalidParameterValue => "InvalidParameterValue",
            Self::MissingParameter => "MissingParameter",
            Self::InvalidIdFormat => "InvalidIdFormat",
            Self::InvalidMessageContents => "InvalidMessageContents",
            Self::OverLimit => "OverLimit",
            Self::AccessDenied => "AccessDeniedException",
            Self::InvalidAction => "InvalidAction",
            Self::ResourceNotFoundException => "ResourceNotFoundException",
            Self::UnsupportedOperation => "AWS.SimpleQueueService.UnsupportedOperation",
            Self::InternalError => "InternalError",
        }
    }

    /// HTTP status code matching AWS SQS wire behavior.
    pub const fn http_status(self) -> u16 {
        match self {
            Self::ResourceNotFoundException => 404,
            Self::PurgeQueueInProgress | Self::OverLimit | Self::AccessDenied => 403,
            Self::InternalError => 500,
            _ => 400,
        }
    }

    /// AWS Query XML `<Type>` (`Sender` or `Receiver`).
    pub const fn fault_type(self) -> &'static str {
        match self {
            Self::InternalError => "Receiver",
            _ => "Sender",
        }
    }

    /// `true` when the error represents a client-side fault (`4xx`).
    pub const fn is_sender_fault(self) -> bool {
        !matches!(self, Self::InternalError)
    }
}

/// Typed AWS SQS service error preserving exact wire error code and human-readable message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SqsError {
    pub code: SqsErrorCode,
    pub message: String,
}

pub type SqsResult<T> = std::result::Result<T, SqsError>;

impl SqsError {
    pub fn new(code: SqsErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn non_existent_queue() -> Self {
        Self::new(
            SqsErrorCode::NonExistentQueue,
            "The specified queue does not exist.",
        )
    }

    pub fn queue_exists(message: impl Into<String>) -> Self {
        Self::new(SqsErrorCode::QueueNameExists, message)
    }

    pub fn invalid_param(message: impl Into<String>) -> Self {
        Self::new(SqsErrorCode::InvalidParameterValue, message)
    }

    pub fn missing_param(message: impl Into<String>) -> Self {
        Self::new(SqsErrorCode::MissingParameter, message)
    }

    pub fn invalid_attr_name(message: impl Into<String>) -> Self {
        Self::new(SqsErrorCode::InvalidAttributeName, message)
    }

    pub fn invalid_attr_val(message: impl Into<String>) -> Self {
        Self::new(SqsErrorCode::InvalidAttributeValue, message)
    }

    pub fn receipt_invalid(message: impl Into<String>) -> Self {
        Self::new(SqsErrorCode::ReceiptHandleIsInvalid, message)
    }

    pub fn access_denied(message: impl Into<String>) -> Self {
        Self::new(SqsErrorCode::AccessDenied, message)
    }

    pub fn over_limit(message: impl Into<String>) -> Self {
        Self::new(SqsErrorCode::OverLimit, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(SqsErrorCode::InternalError, message)
    }

    /// Convert an underlying Gamja `model::Error` into an `SqsError`.
    pub fn from_model_error(err: Error) -> Self {
        match err {
            Error::NotFound => Self::non_existent_queue(),
            Error::Unauthorized => Self::access_denied("Access denied"),
            Error::Conflict(msg) => Self::queue_exists(msg.to_string()),
            Error::InvalidArgument(msg) => Self::invalid_param(msg.to_string()),
            Error::ResourceExhausted(msg) => Self::over_limit(msg.to_string()),
            other => Self::internal(other.to_string()),
        }
    }
}

impl fmt::Display for SqsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.aws_code(), self.message)
    }
}

impl std::error::Error for SqsError {}
