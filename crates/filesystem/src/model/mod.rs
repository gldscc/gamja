use contracts::files::{EntryCondition, FileAttributes, FileTime, FilesError};
use std::fmt;

#[derive(Debug)]
pub enum Error {
    NotFound,
    Exists,
    NotDirectory,
    IsDirectory,
    NotEmpty,
    Invalid,
    Stale,
    Permission,
    Resource,
    Conflict,
    Storage(::model::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(e) => e.fmt(f),
            other => write!(f, "filesystem: {other:?}"),
        }
    }
}
impl std::error::Error for Error {}

impl Error {
    /// [`FilesError::Conflict`] detail carried by [`Error::Conflict`].
    pub const CONFLICT_MESSAGE: &'static str = "filesystem version conflict";
    /// [`FilesError::Invalid`] detail carried by [`Error::Invalid`].
    pub const INVALID_MESSAGE: &'static str = "invalid filesystem argument";
    /// [`FilesError::Resource`] detail carried by [`Error::Resource`].
    pub const RESOURCE_MESSAGE: &'static str = "filesystem resource exhausted";
}

/// Filesystem -> [`::model::Error`] encoding.
///
/// [`Error::Storage`] unwraps to its cause; every other kind is encoded by the
/// single file-kind codec, [`From<FilesError> for ::model::Error`], so a kind
/// reaches gateways and the shared approval runtime exactly as the same
/// [`FilesError`] would (one encoding of `Stale`, `Exists`, ... workspace-wide).
impl From<Error> for ::model::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Storage(error) => error,
            kind => FilesError::from(kind).into(),
        }
    }
}

/// [`::model::Error`] -> filesystem decoding: the single file-kind codec
/// ([`From<::model::Error> for FilesError`]) classifies the error and
/// `Error::from_files` maps the result back to a filesystem kind. Anything
/// that is not the exact encoding of a filesystem kind stays an
/// [`Error::Storage`] cause, so storage failures keep their original detail
/// and source.
impl From<::model::Error> for Error {
    fn from(error: ::model::Error) -> Self {
        Self::from_files(&FilesError::from(error.duplicate())).unwrap_or(Self::Storage(error))
    }
}

impl Error {
    /// Inverse of [`From<Error> for FilesError`] for the kinds that survive a
    /// [`::model::Error`] boundary exactly. `NotFound` and `Permission` are
    /// not reconstructed: their encodings ([`::model::Error::NotFound`],
    /// [`::model::Error::Unauthorized`]) are also produced by storage and
    /// authorization layers, so they stay [`Error::Storage`] causes, which
    /// every consumer classifies the same way.
    fn from_files(error: &FilesError) -> Option<Self> {
        Some(match error {
            FilesError::Exists => Self::Exists,
            FilesError::NotDirectory => Self::NotDirectory,
            FilesError::IsDirectory => Self::IsDirectory,
            FilesError::NotEmpty => Self::NotEmpty,
            FilesError::Stale => Self::Stale,
            FilesError::Invalid { message } if message == Self::INVALID_MESSAGE => Self::Invalid,
            FilesError::Resource { message } if message == Self::RESOURCE_MESSAGE => Self::Resource,
            FilesError::Conflict { message } if message == Self::CONFLICT_MESSAGE => Self::Conflict,
            _ => return None,
        })
    }
}

/// The single filesystem -> [`FilesError`] authority.
impl From<Error> for FilesError {
    fn from(error: Error) -> Self {
        match error {
            Error::NotFound => Self::NotFound,
            Error::Exists => Self::Exists,
            Error::NotDirectory => Self::NotDirectory,
            Error::IsDirectory => Self::IsDirectory,
            Error::NotEmpty => Self::NotEmpty,
            Error::Invalid => Self::invalid(Error::INVALID_MESSAGE),
            Error::Stale => Self::Stale,
            Error::Permission => Self::Permission,
            Error::Resource => Self::resource(Error::RESOURCE_MESSAGE),
            Error::Conflict => Self::conflict(Error::CONFLICT_MESSAGE),
            Error::Storage(storage) => Self::from(storage),
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::Storage(e.into())
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone)]
pub(crate) struct Node {
    pub data_change: u64,
    pub base: Option<::model::PreparedReceipt>,
    pub base_visible: u64,
    pub attrs: FileAttributes,
    pub parent: u64,
    pub target: String,
}

impl Node {
    pub(crate) fn check_version(&self, generation: u64, change: u64) -> Result<()> {
        if self.attrs.generation != generation || self.attrs.change != change {
            return Err(Error::Conflict);
        }
        Ok(())
    }

    pub fn touch(&mut self, data: bool) -> Result<()> {
        self.attrs.change = self.attrs.change.checked_add(1).ok_or(Error::Resource)?;
        if data {
            self.data_change = self.attrs.change;
        }
        self.attrs.ctime = FileTime::now();
        if data {
            self.attrs.mtime = self.attrs.ctime;
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct TreeEntry<'a> {
    pub parent: u64,
    pub name: &'a str,
    pub condition: EntryCondition,
}
#[derive(Clone, Copy)]
pub struct TreeEdit<'a> {
    pub source: TreeEntry<'a>,
    pub target: TreeEntry<'a>,
    pub epoch: u64,
    pub recursive: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::model::ErrorKind;

    fn kinds() -> [Error; 10] {
        [
            Error::NotFound,
            Error::Exists,
            Error::NotDirectory,
            Error::IsDirectory,
            Error::NotEmpty,
            Error::Invalid,
            Error::Stale,
            Error::Permission,
            Error::Resource,
            Error::Conflict,
        ]
    }

    #[test]
    fn unit_kinds_map_to_typed_model_errors() {
        let expected = [
            ErrorKind::NotFound,
            ErrorKind::Conflict,
            ErrorKind::InvalidArgument,
            ErrorKind::InvalidArgument,
            ErrorKind::Conflict,
            ErrorKind::InvalidArgument,
            ErrorKind::Conflict,
            ErrorKind::Unauthorized,
            ErrorKind::ResourceExhausted,
            ErrorKind::Conflict,
        ];
        for (error, kind) in kinds().into_iter().zip(expected) {
            assert_eq!(::model::Error::from(error).kind(), kind);
        }
        let storage = ::model::Error::conflict("raced");
        assert!(matches!(
            ::model::Error::from(Error::Storage(storage)),
            ::model::Error::Conflict(message) if message == "raced"
        ));
    }

    #[test]
    fn model_round_trip_recovers_every_message_carrying_kind() {
        for error in kinds() {
            let name = format!("{error:?}");
            let back = Error::from(::model::Error::from(error));
            match name.as_str() {
                "NotFound" => assert!(matches!(back, Error::Storage(::model::Error::NotFound))),
                "Permission" => {
                    assert!(matches!(back, Error::Storage(::model::Error::Unauthorized)))
                }
                _ => assert_eq!(format!("{back:?}"), name),
            }
        }
        assert!(matches!(
            Error::from(::model::Error::conflict("other")),
            Error::Storage(::model::Error::Conflict(_))
        ));
    }

    #[test]
    fn files_error_via_model_equals_direct_mapping() {
        for error in kinds() {
            let name = format!("{error:?}");
            let direct = FilesError::from(error);
            let rebuilt = kinds()
                .into_iter()
                .find(|e| format!("{e:?}") == name)
                .unwrap();
            let via_model = FilesError::from(::model::Error::from(rebuilt));
            if name == "Permission" {
                // `model::Error::Unauthorized` is shared by every denial kind.
                assert_eq!(via_model, FilesError::Access);
            } else {
                assert_eq!(via_model, direct);
            }
        }
    }

    #[test]
    fn every_kind_has_the_same_model_encoding_as_its_files_error() {
        for error in kinds() {
            let name = format!("{error:?}");
            let files = FilesError::from(
                kinds()
                    .into_iter()
                    .find(|e| format!("{e:?}") == name)
                    .unwrap(),
            );
            let (fs_model, files_model) =
                (::model::Error::from(error), ::model::Error::from(files));
            assert_eq!(fs_model.kind(), files_model.kind(), "{name}");
            assert_eq!(fs_model.message(), files_model.message(), "{name}");
        }
        let stale = ::model::Error::from(Error::Stale);
        assert!(matches!(
            &stale,
            ::model::Error::Conflict(message) if message == FilesError::STALE_MESSAGE
        ));
        assert_eq!(FilesError::from(stale), FilesError::Stale);
    }

    #[test]
    fn non_sentinel_storage_errors_keep_their_cause() {
        let embedded = format!("{} on inode 7", FilesError::STALE_MESSAGE);
        assert!(matches!(
            Error::from(::model::Error::conflict(embedded.clone())),
            Error::Storage(::model::Error::Conflict(message)) if message == embedded
        ));
        let io = Error::from(::model::Error::Io(std::io::Error::new(
            std::io::ErrorKind::StorageFull,
            "full",
        )));
        let Error::Storage(::model::Error::Io(io)) = io else {
            panic!("storage I/O must stay a storage cause");
        };
        assert_eq!(io.kind(), std::io::ErrorKind::StorageFull);
        assert!(matches!(
            Error::from(::model::Error::resource_exhausted(
                FilesError::NO_SPACE_MESSAGE
            )),
            Error::Storage(::model::Error::ResourceExhausted(_))
        ));
    }
}
