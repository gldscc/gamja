//! App-customizable strategy policy for [`super::RemoteFilesStorage`].

use contracts::containers::Container;
use model::{Error, Result};
use std::{io::Read, sync::Arc};

/// Strategy trait parameterizing app-specific behavior for [`super::RemoteFilesStorage`].
///
/// Protocol gateways (such as `gamja-gw-webdav`) and user-facing control planes (such as
/// `gamja-console`) implement this trait to control read-only enforcement, share-path
/// writability checks, upload size limits, conditional overwrite semantics, and error
/// phrasing without duplicating the `CatalogDirectory + FilesPort` storage adapter.
pub trait RemoteFilesPolicy: Send + Sync {
    /// Whether the entire adapter is read-only regardless of per-share flags.
    fn is_read_only(&self) -> bool {
        false
    }

    /// Whether writes to the given share container should be rejected.
    fn is_share_read_only(&self, share: &Container) -> bool {
        self.is_read_only() || share.read_only
    }

    /// Optional maximum file size in bytes enforced during `upload`, `upload_typed`, and `replace`.
    fn max_file_bytes(&self) -> Option<u64> {
        None
    }

    /// Whether `copy_conditional` and `move_conditional` accept a non-`None` target version.
    fn allow_conditional_overwrite(&self) -> bool {
        true
    }

    /// Static error message returned when `copy` is invoked across different shares.
    fn cross_share_copy_error(&self) -> &'static str {
        "cross-share copy is unsupported"
    }

    /// Static error message returned when `move_item` is invoked across different shares.
    fn cross_share_move_error(&self) -> &'static str {
        "cross-share move is unsupported"
    }

    /// Encodes persisted upload metadata for `upload_typed` and `replace`.
    fn encode_upload_metadata(&self, content_type: &str) -> Result<Vec<u8>> {
        contracts::object_meta::encode_upload_metadata(content_type)
    }

    /// Validates whether a mutating operation on `path` inside `share` is permitted.
    ///
    /// Default behavior rejects read-only shares and rejects mutations targeting an NFS
    /// sub-share mountpoint under the root share (`slot == 0`), refreshing the cached share
    /// list on a match before returning `Error::Conflict`.
    fn check_writable_path(
        &self,
        share: &Container,
        all_shares: &[Container],
        path: &str,
        refresh_shares: &dyn Fn() -> Result<Arc<[Container]>>,
    ) -> Result<()> {
        if self.is_share_read_only(share) {
            return Err(Error::Unauthorized);
        }
        if share.slot == 0 {
            let first = path.split('/').next().unwrap_or("");
            if !first.is_empty() && all_shares.iter().any(|s| s.slot != 0 && s.name == first) {
                let fresh = refresh_shares()?;
                if fresh.iter().any(|s| s.slot != 0 && s.name == first) {
                    return Err(Error::Conflict("path is an NFS share mountpoint".into()));
                }
            }
        }
        Ok(())
    }
}

/// Configurable default [`RemoteFilesPolicy`] implementation.
#[derive(Clone, Debug)]
pub struct DefaultFilesPolicy {
    pub read_only: bool,
    pub max_file_bytes: Option<u64>,
    pub allow_conditional_overwrite: bool,
}

impl Default for DefaultFilesPolicy {
    fn default() -> Self {
        Self {
            read_only: false,
            max_file_bytes: None,
            allow_conditional_overwrite: true,
        }
    }
}

impl DefaultFilesPolicy {
    pub fn with_read_only(mut self, read_only: bool) -> Self {
        self.read_only = read_only;
        self
    }

    pub fn with_max_file_bytes(mut self, max_file_bytes: Option<u64>) -> Self {
        self.max_file_bytes = max_file_bytes;
        self
    }

    pub fn with_conditional_overwrite(mut self, allow: bool) -> Self {
        self.allow_conditional_overwrite = allow;
        self
    }
}

impl RemoteFilesPolicy for DefaultFilesPolicy {
    fn is_read_only(&self) -> bool {
        self.read_only
    }

    fn max_file_bytes(&self) -> Option<u64> {
        self.max_file_bytes
    }

    fn allow_conditional_overwrite(&self) -> bool {
        self.allow_conditional_overwrite
    }
}

/// Stream wrapper enforcing [`RemoteFilesPolicy::max_file_bytes`] without buffering.
pub(super) struct BoundedReader<'a> {
    inner: &'a mut dyn Read,
    limit: u64,
    read: u64,
    exceeded: bool,
}

impl<'a> BoundedReader<'a> {
    pub(super) fn new(inner: &'a mut dyn Read, limit: u64) -> Self {
        Self {
            inner,
            limit,
            read: 0,
            exceeded: false,
        }
    }

    pub(super) fn exceeded(&self) -> bool {
        self.exceeded
    }
}

impl Read for BoundedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let remaining = self.limit.saturating_sub(self.read);
        if remaining == 0 {
            let mut probe = [0u8; 1];
            return match self.inner.read(&mut probe)? {
                0 => Ok(0),
                _ => {
                    self.exceeded = true;
                    Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "file exceeds maximum size",
                    ))
                }
            };
        }
        let cap = buf.len().min(remaining.min(usize::MAX as u64) as usize);
        let n = self.inner.read(&mut buf[..cap])?;
        self.read = self.read.saturating_add(n as u64);
        Ok(n)
    }
}
