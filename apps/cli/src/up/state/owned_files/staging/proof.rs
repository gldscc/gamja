//! Inode-bound ownership proof for staging entries.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::up::state::owned_files) struct EntryProof {
    nonce: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<FileIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    contents: Option<FileContents>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::up::state::owned_files) struct FileIdentity {
    dev: i128,
    ino: i128,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct FileContents {
    size: i128,
    mtime: i128,
    mtime_ns: i128,
}

#[cfg(unix)]
mod unix {
    use super::*;
    use model::Result;
    use rustix::{
        fd::{AsFd, OwnedFd},
        fs::{FileType, Mode, OFlags, Stat, fstat, openat},
        io::Errno,
    };

    #[derive(Clone, Copy, PartialEq, Eq)]
    pub(in crate::up::state::owned_files) enum EntryMatch {
        Missing,
        Foreign,
        Owned,
    }

    impl From<Stat> for FileIdentity {
        fn from(stat: Stat) -> Self {
            Self {
                dev: stat.st_dev.into(),
                ino: stat.st_ino.into(),
            }
        }
    }

    impl From<Stat> for FileContents {
        fn from(stat: Stat) -> Self {
            Self {
                size: stat.st_size.into(),
                mtime: stat.st_mtime.into(),
                mtime_ns: stat.st_mtime_nsec.into(),
            }
        }
    }

    impl EntryProof {
        pub(in crate::up::state::owned_files::staging) fn check_support(
            fd: &impl AsFd,
        ) -> Result<()> {
            xattr::check_support(fd).map_err(|err| {
                model::Error::backend_message(format!(
                    "bootstrap staging requires extended attribute support: {err}"
                ))
            })
        }

        pub(in crate::up::state::owned_files::staging) fn new(nonce: String) -> Self {
            Self {
                nonce,
                identity: None,
                contents: None,
            }
        }

        pub(in crate::up::state::owned_files::staging) fn stamp(
            &mut self,
            fd: &impl AsFd,
        ) -> Result<()> {
            xattr::write(fd, self.nonce.as_bytes()).map_err(std::io::Error::from)?;
            self.identity = Some(fstat(fd).map_err(std::io::Error::from)?.into());
            Ok(())
        }

        pub(in crate::up::state::owned_files::staging) fn is_bound(&self) -> bool {
            self.identity.is_some()
        }

        pub(in crate::up::state::owned_files::staging) fn record_contents(
            &mut self,
            fd: &impl AsFd,
        ) -> Result<()> {
            self.contents = Some(fstat(fd).map_err(std::io::Error::from)?.into());
            Ok(())
        }

        pub(in crate::up::state::owned_files::staging) fn matches(
            &self,
            fd: &impl AsFd,
        ) -> Result<bool> {
            if !xattr::matches(fd, self.nonce.as_bytes()).map_err(std::io::Error::from)? {
                return Ok(false);
            }
            let stat = fstat(fd).map_err(std::io::Error::from)?;
            Ok(self.identity.is_none_or(|id| id == stat.into())
                && self.contents.is_none_or(|contents| contents == stat.into()))
        }

        pub(in crate::up::state::owned_files) fn matches_file_at(
            &self,
            parent: &OwnedFd,
            name: &str,
        ) -> Result<EntryMatch> {
            let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
            let fd = match openat(parent, name, flags, Mode::empty()) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => return Ok(EntryMatch::Missing),
                Err(
                    Errno::LOOP
                    | Errno::MLINK
                    | Errno::NXIO
                    | Errno::ACCESS
                    | Errno::PERM
                    | Errno::OPNOTSUPP
                    | Errno::ISDIR
                    | Errno::NOTDIR,
                ) => return Ok(EntryMatch::Foreign),
                Err(err) => return Err(std::io::Error::from(err).into()),
            };
            let kind = FileType::from_raw_mode(fstat(&fd).map_err(std::io::Error::from)?.st_mode);
            if kind.is_file() && self.matches(&fd)? {
                Ok(EntryMatch::Owned)
            } else {
                Ok(EntryMatch::Foreign)
            }
        }
    }

    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "hurd",
        target_vendor = "apple"
    ))]
    mod xattr {
        use rustix::{
            fd::AsFd,
            fs::{XattrFlags, fgetxattr, fgetxattr_query, fsetxattr},
            io::{Errno, Result},
        };

        const KEY: &str = "user.gamja.staging-owner";

        #[cfg(target_vendor = "apple")]
        const MISSING: Errno = Errno::NOATTR;
        #[cfg(not(target_vendor = "apple"))]
        const MISSING: Errno = Errno::NODATA;

        pub(super) fn check_support(fd: &impl AsFd) -> Result<()> {
            match fgetxattr_query(fd, KEY) {
                Ok(_) | Err(MISSING) => Ok(()),
                Err(err) => Err(err),
            }
        }

        pub(super) fn write(fd: &impl AsFd, nonce: &[u8]) -> Result<()> {
            fsetxattr(fd, KEY, nonce, XattrFlags::CREATE)
        }

        pub(super) fn matches(fd: &impl AsFd, nonce: &[u8]) -> Result<bool> {
            let mut bytes = [0u8; super::super::super::STAGING_NONCE_HEX_LEN];
            match fgetxattr(fd, KEY, &mut bytes[..]) {
                Ok(len) => Ok(len == bytes.len() && model::crypto::ct_eq(&bytes, nonce)),
                Err(MISSING | Errno::RANGE | Errno::OPNOTSUPP | Errno::ACCESS | Errno::PERM) => {
                    Ok(false)
                }
                Err(err) => Err(err),
            }
        }
    }

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "hurd",
        target_vendor = "apple"
    )))]
    mod xattr {
        use rustix::{
            fd::AsFd,
            io::{Errno, Result},
        };

        pub(super) fn check_support(_: &impl AsFd) -> Result<()> {
            Err(Errno::OPNOTSUPP)
        }

        pub(super) fn write(_: &impl AsFd, _: &[u8]) -> Result<()> {
            Err(Errno::OPNOTSUPP)
        }

        pub(super) fn matches(_: &impl AsFd, _: &[u8]) -> Result<bool> {
            Ok(false)
        }
    }
}

#[cfg(unix)]
pub(in crate::up::state::owned_files) use unix::EntryMatch;
