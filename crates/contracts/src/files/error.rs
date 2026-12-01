use model::Error;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "snake_case", deny_unknown_fields)]
pub enum FilesError {
    NotFound,
    Exists,
    NotDirectory,
    IsDirectory,
    NotEmpty,
    Invalid { message: String },
    Stale,
    Permission,
    Access,
    ReadOnly,
    NoSpace,
    Resource { message: String },
    Conflict { message: String },
    Io { message: String },
}

impl FilesError {
    pub fn invalid(message: impl Into<String>) -> Self {
        Self::Invalid {
            message: message.into(),
        }
    }

    pub fn resource(message: impl Into<String>) -> Self {
        Self::Resource {
            message: message.into(),
        }
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict {
            message: message.into(),
        }
    }

    pub fn io(message: impl Into<String>) -> Self {
        Self::Io {
            message: message.into(),
        }
    }

    pub fn into_model_error(self) -> Error {
        match self {
            Self::NotFound | Self::Stale => Error::NotFound,
            Self::Exists => Error::Conflict("file or directory already exists".into()),
            Self::NotEmpty => Error::Conflict("directory is not empty".into()),
            Self::Conflict { message } => Error::Conflict(message),
            Self::NotDirectory => Error::InvalidArgument("not a directory"),
            Self::IsDirectory => Error::InvalidArgument("is a directory"),
            Self::Invalid { .. } => Error::InvalidArgument("invalid file operation"),
            Self::Permission | Self::Access | Self::ReadOnly => Error::Unauthorized,
            Self::NoSpace => Error::Io(std::io::Error::new(
                std::io::ErrorKind::StorageFull,
                "no space left",
            )),
            Self::Resource { message } => Error::ResourceExhausted(message),
            Self::Io { message } => Error::Io(std::io::Error::other(message)),
        }
    }
}

impl fmt::Display for FilesError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("not found"),
            Self::Exists => f.write_str("already exists"),
            Self::NotDirectory => f.write_str("not a directory"),
            Self::IsDirectory => f.write_str("is a directory"),
            Self::NotEmpty => f.write_str("directory not empty"),
            Self::Invalid { message } => write!(f, "invalid file operation: {message}"),
            Self::Stale => f.write_str("stale file handle"),
            Self::Permission => f.write_str("permission denied"),
            Self::Access => f.write_str("access denied"),
            Self::ReadOnly => f.write_str("read-only filesystem"),
            Self::NoSpace => f.write_str("no space left"),
            Self::Resource { message } => write!(f, "resource exhausted: {message}"),
            Self::Conflict { message } => write!(f, "conflict: {message}"),
            Self::Io { message } => write!(f, "I/O error: {message}"),
        }
    }
}

impl std::error::Error for FilesError {}

impl From<Error> for FilesError {
    fn from(error: Error) -> Self {
        match error {
            Error::Unauthorized => Self::Permission,
            Error::InvalidArgument(message) => Self::Invalid {
                message: message.into(),
            },
            Error::InvalidInput(message) => Self::Invalid {
                message: message.into_string(),
            },
            Error::NotFound => Self::NotFound,
            Error::Conflict(message) => Self::Conflict { message },
            Error::ResourceExhausted(message) => Self::Resource { message },
            Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::StorageFull => Self::NoSpace,
            Error::Io(io_err) if io_err.kind() == std::io::ErrorKind::PermissionDenied => {
                Self::Access
            }
            other => Self::Io {
                message: other.to_string(),
            },
        }
    }
}

impl From<std::io::Error> for FilesError {
    fn from(error: std::io::Error) -> Self {
        match error.kind() {
            std::io::ErrorKind::StorageFull => Self::NoSpace,
            std::io::ErrorKind::PermissionDenied => Self::Access,
            _ => Self::Io {
                message: error.to_string(),
            },
        }
    }
}

pub type FilesResult<T> = std::result::Result<T, FilesError>;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum WriteGroupError {
    /// The named inode failed validation before publication; zero writes were published.
    Rejected { inode: u64, error: FilesError },
    /// Publication may have reached stable storage; callers must never retry as single writes.
    Failed { error: FilesError },
}

impl WriteGroupError {
    pub fn into_error(self) -> FilesError {
        match self {
            Self::Rejected { error, .. } | Self::Failed { error } => error,
        }
    }
}

impl fmt::Display for WriteGroupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected { inode, error } => {
                write!(f, "write group rejected on inode {inode}: {error}")
            }
            Self::Failed { error } => write!(f, "write group failed: {error}"),
        }
    }
}

impl std::error::Error for WriteGroupError {}
