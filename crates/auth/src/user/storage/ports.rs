//! Segregated ISP capability ports and full [`Storage`] trait.

use super::{Binding, Collection, Directory, MoveOutcome, Node, Share};
use contracts::FileProperty;
use model::{Error, Result};
use std::{
    io::{Read, Write},
    sync::atomic::AtomicBool,
};

/// Random-access byte reader for a version-pinned object or file opened via user storage.
///
/// Reads starting at `offset` into `output`, returning the number of bytes transferred
/// (`0` at EOF). Thread-safe for concurrent range reads across async worker pools.
pub trait Reader: Send + Sync {
    fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<usize>;
}

/// Optional atomic directory-tree transaction capability for [`Storage`] backends.
pub trait CollectionStorage: Send + Sync {
    fn tree_epoch(&self, share: &str) -> Result<u64>;
    fn copy_collection(&self, edit: Collection<'_>, cancel: &AtomicBool) -> Result<Node>;
    fn move_collection(&self, edit: Collection<'_>, cancel: &AtomicBool) -> Result<MoveOutcome>;
}

/// Optional extended file-property capability for [`Storage`] backends.
pub trait PropertyStorage: Send + Sync {
    fn properties(&self, share: &str, path: &str) -> Result<Vec<FileProperty>>;
    fn patch_properties(
        &self,
        share: &str,
        path: &str,
        version: &str,
        changes: &[(bool, FileProperty)],
    ) -> Result<Node>;
}

/// Share discovery, lease binding, and optional capability probing (`collection`/`properties`).
pub trait ShareDiscoveryStorage: Send + Sync {
    fn as_collection(&self) -> Option<&dyn CollectionStorage> {
        None
    }
    fn as_properties(&self) -> Option<&dyn PropertyStorage> {
        None
    }
    fn shares(&self) -> Vec<Share>;
    fn bind(&self, share: &str) -> Result<Binding> {
        if !Self::shares(self).iter().any(|s| s.id == share) {
            return Err(Error::NotFound);
        }
        Ok(Binding {
            id: share.into(),
            lease: std::sync::Arc::new(()),
        })
    }
    fn supports_mkdir(&self, _: &str) -> bool {
        true
    }
}

/// Read-only storage capability: directory pagination, stat, ranged readers, and downloads.
pub trait StorageReadPort: Send + Sync {
    fn list(&self, share: &str, path: &str, after: Option<&str>, limit: usize)
    -> Result<Directory>;
    fn stat(&self, share: &str, path: &str) -> Result<Node>;
    fn open_read(&self, _share: &str, _path: &str, _version: &str) -> Result<Box<dyn Reader>> {
        Err(Error::InvalidArgument(
            "ranged reads are unsupported".into(),
        ))
    }
    fn download(
        &self,
        share: &str,
        path: &str,
        version: &str,
        output: &mut dyn Write,
    ) -> Result<()>;
}

/// Mutating storage capability: streaming uploads, conditional replacement, `mkdir`, and `delete`.
pub trait StorageWritePort: Send + Sync {
    fn upload(&self, share: &str, path: &str, input: &mut dyn Read) -> Result<Node>;
    fn upload_typed(
        &self,
        share: &str,
        path: &str,
        input: &mut dyn Read,
        _content_type: &str,
    ) -> Result<Node> {
        Self::upload(self, share, path, input)
    }
    fn replace(
        &self,
        share: &str,
        path: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node>;
    fn mkdir(&self, share: &str, path: &str) -> Result<()>;
    fn delete(&self, share: &str, path: &str, version: &str) -> Result<()>;
}

/// Server-side copy and move capability, including conditional target-version checks.
pub trait StorageTransferPort: Send + Sync {
    fn copy(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node>;
    fn copy_conditional(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        if target.is_some() {
            return Err(Error::InvalidArgument(
                "conditional overwrite unsupported".into(),
            ));
        }
        Self::copy(self, s, p, v, s, to, cancel)
    }
    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome>;
    fn move_conditional(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        if target.is_some() {
            return Err(Error::InvalidArgument(
                "conditional overwrite unsupported".into(),
            ));
        }
        Self::move_item(self, s, p, v, s, to, cancel)
    }
}

/// Composite segregated user-storage port combining discovery, read, write, and transfer sub-traits.
///
/// Automatically implemented for any type implementing [`ShareDiscoveryStorage`],
/// [`StorageReadPort`], [`StorageWritePort`], and [`StorageTransferPort`].
pub trait UserStoragePort:
    ShareDiscoveryStorage + StorageReadPort + StorageWritePort + StorageTransferPort
{
}

impl<T> UserStoragePort for T where
    T: ShareDiscoveryStorage + StorageReadPort + StorageWritePort + StorageTransferPort + ?Sized
{
}

/// Full user-facing file/bucket share storage port.
///
/// For narrow capability bounds (Interface Segregation), prefer [`ShareDiscoveryStorage`],
/// [`StorageReadPort`], [`StorageWritePort`], [`StorageTransferPort`], or [`UserStoragePort`].
/// Every `Storage` implementation automatically satisfies all four sub-traits.
pub trait Storage: Send + Sync {
    fn as_collection(&self) -> Option<&dyn CollectionStorage> {
        None
    }
    fn as_properties(&self) -> Option<&dyn PropertyStorage> {
        None
    }
    fn bind(&self, share: &str) -> Result<Binding> {
        if !Self::shares(self).iter().any(|s| s.id == share) {
            return Err(Error::NotFound);
        }
        Ok(Binding {
            id: share.into(),
            lease: std::sync::Arc::new(()),
        })
    }
    fn open_read(&self, _share: &str, _path: &str, _version: &str) -> Result<Box<dyn Reader>> {
        Err(Error::InvalidArgument(
            "ranged reads are unsupported".into(),
        ))
    }
    fn copy_conditional(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        if target.is_some() {
            return Err(Error::InvalidArgument(
                "conditional overwrite unsupported".into(),
            ));
        }
        Self::copy(self, s, p, v, s, to, cancel)
    }
    fn move_conditional(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        if target.is_some() {
            return Err(Error::InvalidArgument(
                "conditional overwrite unsupported".into(),
            ));
        }
        Self::move_item(self, s, p, v, s, to, cancel)
    }
    fn shares(&self) -> Vec<Share>;
    fn supports_mkdir(&self, _: &str) -> bool {
        true
    }
    fn list(&self, share: &str, path: &str, after: Option<&str>, limit: usize)
    -> Result<Directory>;
    fn stat(&self, share: &str, path: &str) -> Result<Node>;
    fn download(
        &self,
        share: &str,
        path: &str,
        version: &str,
        output: &mut dyn Write,
    ) -> Result<()>;
    fn upload(&self, share: &str, path: &str, input: &mut dyn Read) -> Result<Node>;
    fn upload_typed(
        &self,
        share: &str,
        path: &str,
        input: &mut dyn Read,
        _content_type: &str,
    ) -> Result<Node> {
        Self::upload(self, share, path, input)
    }
    fn replace(
        &self,
        share: &str,
        path: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node>;
    fn mkdir(&self, share: &str, path: &str) -> Result<()>;
    fn delete(&self, share: &str, path: &str, version: &str) -> Result<()>;
    fn copy(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node>;
    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome>;
}
