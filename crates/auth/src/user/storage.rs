//! File-share port. Paths are share-relative; native adapters never open host filesystem paths.
//!
//! In addition to the full [`Storage`] trait, this module provides segregated ISP capability
//! sub-traits so callers can depend only on the surface they use:
//! - [`ShareDiscoveryStorage`]: share enumeration, lease binding, mkdir support, and optional
//!   collection/property capability discovery.
//! - [`StorageReadPort`]: directory listing, metadata stat, ranged `open_read`, and streaming
//!   downloads.
//! - [`StorageWritePort`]: streaming uploads, versioned replacement, `mkdir`, and deletion.
//! - [`StorageTransferPort`]: cross-share and conditional `copy`/`move_item` transfers.
//! - [`UserStoragePort`]: composite supertrait with a blanket implementation over the four
//!   sub-traits.
//!
//! Every [`Storage`] implementation automatically satisfies all four sub-traits and
//! [`UserStoragePort`], while segregated implementations can bridge back to [`Storage`] via
//! [`ComposedStorage`].
pub use contracts::FileProperty;
use model::{Error, Result};
use serde::Serialize;
use std::{
    io::{Read, Write},
    sync::atomic::AtomicBool,
};
#[derive(Clone, Debug, Serialize)]
pub struct Share {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub read_only: bool,
    pub export_path: String,
}
#[derive(Clone, Debug, Serialize)]
pub struct Node {
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub modified_unix_seconds: i64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub version: String,
}
#[derive(Serialize)]
pub struct Directory {
    pub version: String,
    pub entries: Vec<Node>,
    pub next_cursor: Option<String>,
}
#[derive(Serialize)]
pub struct MoveOutcome {
    pub source_removed: bool,
}
pub struct Binding {
    pub id: String,
    pub lease: std::sync::Arc<dyn Send + Sync>,
}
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
        Err(Error::InvalidArgument("ranged reads are unsupported"))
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
            return Err(Error::InvalidArgument("conditional overwrite unsupported"));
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
            return Err(Error::InvalidArgument("conditional overwrite unsupported"));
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
        Err(Error::InvalidArgument("ranged reads are unsupported"))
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
            return Err(Error::InvalidArgument("conditional overwrite unsupported"));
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
            return Err(Error::InvalidArgument("conditional overwrite unsupported"));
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

impl<T: Storage + ?Sized> ShareDiscoveryStorage for T {
    fn as_collection(&self) -> Option<&dyn CollectionStorage> {
        Storage::as_collection(self)
    }
    fn as_properties(&self) -> Option<&dyn PropertyStorage> {
        Storage::as_properties(self)
    }
    fn shares(&self) -> Vec<Share> {
        Storage::shares(self)
    }
    fn bind(&self, share: &str) -> Result<Binding> {
        Storage::bind(self, share)
    }
    fn supports_mkdir(&self, share: &str) -> bool {
        Storage::supports_mkdir(self, share)
    }
}

impl<T: Storage + ?Sized> StorageReadPort for T {
    fn list(
        &self,
        share: &str,
        path: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Directory> {
        Storage::list(self, share, path, after, limit)
    }
    fn stat(&self, share: &str, path: &str) -> Result<Node> {
        Storage::stat(self, share, path)
    }
    fn open_read(&self, share: &str, path: &str, version: &str) -> Result<Box<dyn Reader>> {
        Storage::open_read(self, share, path, version)
    }
    fn download(
        &self,
        share: &str,
        path: &str,
        version: &str,
        output: &mut dyn Write,
    ) -> Result<()> {
        Storage::download(self, share, path, version, output)
    }
}

impl<T: Storage + ?Sized> StorageWritePort for T {
    fn upload(&self, share: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
        Storage::upload(self, share, path, input)
    }
    fn upload_typed(
        &self,
        share: &str,
        path: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        Storage::upload_typed(self, share, path, input, content_type)
    }
    fn replace(
        &self,
        share: &str,
        path: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        Storage::replace(self, share, path, version, input, content_type)
    }
    fn mkdir(&self, share: &str, path: &str) -> Result<()> {
        Storage::mkdir(self, share, path)
    }
    fn delete(&self, share: &str, path: &str, version: &str) -> Result<()> {
        Storage::delete(self, share, path, version)
    }
}

impl<T: Storage + ?Sized> StorageTransferPort for T {
    fn copy(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        Storage::copy(self, share, path, version, target_share, target, cancel)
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
        Storage::copy_conditional(self, s, p, v, to, target, cancel)
    }
    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        Storage::move_item(self, share, path, version, target_share, target, cancel)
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
        Storage::move_conditional(self, s, p, v, to, target, cancel)
    }
}

/// Zero-cost adapter exposing any segregated [`UserStoragePort`] through [`Storage`].
#[repr(transparent)]
pub struct ComposedStorage<T>(pub T);

impl<T> ComposedStorage<T> {
    pub fn new(inner: T) -> Self {
        Self(inner)
    }

    pub fn inner(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: UserStoragePort> Storage for ComposedStorage<T> {
    fn as_collection(&self) -> Option<&dyn CollectionStorage> {
        ShareDiscoveryStorage::as_collection(&self.0)
    }
    fn as_properties(&self) -> Option<&dyn PropertyStorage> {
        ShareDiscoveryStorage::as_properties(&self.0)
    }
    fn bind(&self, share: &str) -> Result<Binding> {
        ShareDiscoveryStorage::bind(&self.0, share)
    }
    fn open_read(&self, share: &str, path: &str, version: &str) -> Result<Box<dyn Reader>> {
        StorageReadPort::open_read(&self.0, share, path, version)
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
        StorageTransferPort::copy_conditional(&self.0, s, p, v, to, target, cancel)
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
        StorageTransferPort::move_conditional(&self.0, s, p, v, to, target, cancel)
    }
    fn shares(&self) -> Vec<Share> {
        ShareDiscoveryStorage::shares(&self.0)
    }
    fn supports_mkdir(&self, share: &str) -> bool {
        ShareDiscoveryStorage::supports_mkdir(&self.0, share)
    }
    fn list(
        &self,
        share: &str,
        path: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Directory> {
        StorageReadPort::list(&self.0, share, path, after, limit)
    }
    fn stat(&self, share: &str, path: &str) -> Result<Node> {
        StorageReadPort::stat(&self.0, share, path)
    }
    fn download(
        &self,
        share: &str,
        path: &str,
        version: &str,
        output: &mut dyn Write,
    ) -> Result<()> {
        StorageReadPort::download(&self.0, share, path, version, output)
    }
    fn upload(&self, share: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
        StorageWritePort::upload(&self.0, share, path, input)
    }
    fn upload_typed(
        &self,
        share: &str,
        path: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        StorageWritePort::upload_typed(&self.0, share, path, input, content_type)
    }
    fn replace(
        &self,
        share: &str,
        path: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        StorageWritePort::replace(&self.0, share, path, version, input, content_type)
    }
    fn mkdir(&self, share: &str, path: &str) -> Result<()> {
        StorageWritePort::mkdir(&self.0, share, path)
    }
    fn delete(&self, share: &str, path: &str, version: &str) -> Result<()> {
        StorageWritePort::delete(&self.0, share, path, version)
    }
    fn copy(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        StorageTransferPort::copy(&self.0, share, path, version, target_share, target, cancel)
    }
    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        StorageTransferPort::move_item(&self.0, share, path, version, target_share, target, cancel)
    }
}

pub fn validate_path(path: &str) -> Result<()> {
    if path.len() > 4096
        || path.starts_with('/')
        || path.ends_with('/')
        || (!path.is_empty()
            && path.split('/').any(|s| {
                s.is_empty() || s == "." || s == ".." || s.len() > 255 || s.contains('\0')
            }))
    {
        return Err(Error::InvalidArgument("invalid share-relative path"));
    }
    Ok(())
}

#[derive(Clone, Copy)]
pub struct Collection<'a> {
    pub share: &'a str,
    pub source: &'a str,
    pub source_version: &'a str,
    pub target: &'a str,
    pub target_version: Option<&'a str>,
    pub epoch: u64,
    pub recursive: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn sample_share(id: &str) -> Share {
        Share {
            id: id.into(),
            name: id.into(),
            host: "127.0.0.1".into(),
            port: 2049,
            read_only: false,
            export_path: format!("/{id}"),
        }
    }

    fn sample_node(name: &str) -> Node {
        Node {
            name: name.into(),
            kind: "file".into(),
            size: 4,
            modified_unix_seconds: 1,
            mode: 0o644,
            uid: 0,
            gid: 0,
            version: "v1".into(),
        }
    }

    struct MinimalStorage;

    impl Storage for MinimalStorage {
        fn shares(&self) -> Vec<Share> {
            Vec::new()
        }
        fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<Directory> {
            Err(Error::NotFound)
        }
        fn stat(&self, _: &str, _: &str) -> Result<Node> {
            Err(Error::NotFound)
        }
        fn download(&self, _: &str, _: &str, _: &str, _: &mut dyn Write) -> Result<()> {
            Err(Error::NotFound)
        }
        fn upload(&self, _: &str, _: &str, _: &mut dyn Read) -> Result<Node> {
            Err(Error::NotFound)
        }
        fn replace(&self, _: &str, _: &str, _: &str, _: &mut dyn Read, _: &str) -> Result<Node> {
            Err(Error::NotFound)
        }
        fn mkdir(&self, _: &str, _: &str) -> Result<()> {
            Err(Error::NotFound)
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
            Err(Error::NotFound)
        }
        fn copy(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &AtomicBool,
        ) -> Result<Node> {
            Err(Error::NotFound)
        }
        fn move_item(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &AtomicBool,
        ) -> Result<MoveOutcome> {
            Err(Error::NotFound)
        }
    }

    struct SegregatedStorage;

    impl ShareDiscoveryStorage for SegregatedStorage {
        fn shares(&self) -> Vec<Share> {
            vec![sample_share("alpha")]
        }
    }

    impl StorageReadPort for SegregatedStorage {
        fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<Directory> {
            Ok(Directory {
                version: "1".into(),
                entries: vec![sample_node("doc.txt")],
                next_cursor: None,
            })
        }
        fn stat(&self, _: &str, path: &str) -> Result<Node> {
            Ok(sample_node(path))
        }
        fn download(&self, _: &str, _: &str, _: &str, output: &mut dyn Write) -> Result<()> {
            output.write_all(b"data")?;
            Ok(())
        }
    }

    impl StorageWritePort for SegregatedStorage {
        fn upload(&self, _: &str, path: &str, _: &mut dyn Read) -> Result<Node> {
            Ok(sample_node(path))
        }
        fn replace(&self, _: &str, path: &str, _: &str, _: &mut dyn Read, _: &str) -> Result<Node> {
            Ok(sample_node(path))
        }
        fn mkdir(&self, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
        fn delete(&self, _: &str, _: &str, _: &str) -> Result<()> {
            Ok(())
        }
    }

    impl StorageTransferPort for SegregatedStorage {
        fn copy(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            target: &str,
            _: &AtomicBool,
        ) -> Result<Node> {
            Ok(sample_node(target))
        }
        fn move_item(
            &self,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &str,
            _: &AtomicBool,
        ) -> Result<MoveOutcome> {
            Ok(MoveOutcome {
                source_removed: true,
            })
        }
    }

    struct ReadOnlyShares;

    impl ShareDiscoveryStorage for ReadOnlyShares {
        fn shares(&self) -> Vec<Share> {
            vec![sample_share("ro")]
        }
        fn supports_mkdir(&self, _: &str) -> bool {
            false
        }
    }

    impl StorageReadPort for ReadOnlyShares {
        fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<Directory> {
            Ok(Directory {
                version: "0".into(),
                entries: vec![],
                next_cursor: None,
            })
        }
        fn stat(&self, _: &str, path: &str) -> Result<Node> {
            Ok(sample_node(path))
        }
        fn download(&self, _: &str, _: &str, _: &str, output: &mut dyn Write) -> Result<()> {
            output.write_all(b"ro")?;
            Ok(())
        }
    }

    fn count_shares(discovery: &dyn ShareDiscoveryStorage) -> usize {
        discovery.shares().len()
    }

    fn download_bytes(reader: &dyn StorageReadPort, share: &str, path: &str) -> Vec<u8> {
        let mut out = Vec::new();
        reader.download(share, path, "v1", &mut out).unwrap();
        out
    }

    #[test]
    fn minimal_storage_declines_optional_collection_and_property_capabilities() {
        let storage = MinimalStorage;
        assert!(Storage::as_collection(&storage).is_none());
        assert!(Storage::as_properties(&storage).is_none());
        let port: Arc<dyn UserStoragePort> = Arc::new(MinimalStorage);
        assert_eq!(count_shares(&*port as &dyn ShareDiscoveryStorage), 0);
        assert!((&*port as &dyn StorageReadPort).stat("s", "p").is_err());
        assert!((&*port as &dyn StorageWritePort).mkdir("s", "p").is_err());
        assert!(
            (&*port as &dyn StorageTransferPort)
                .copy_conditional("s", "p", "v1", "dst", Some("v2"), &AtomicBool::new(false))
                .is_err()
        );
    }

    #[test]
    fn segregated_sub_traits_compose_via_blanket_and_bridge_to_storage() {
        let port: Arc<dyn UserStoragePort> = Arc::new(SegregatedStorage);
        assert_eq!(count_shares(&*port as &dyn ShareDiscoveryStorage), 1);
        assert_eq!(
            download_bytes(&*port as &dyn StorageReadPort, "alpha", "doc.txt"),
            b"data"
        );
        let cancel = AtomicBool::new(false);
        assert_eq!(
            (&*port as &dyn StorageTransferPort)
                .copy_conditional("alpha", "a", "v1", "b", None, &cancel)
                .unwrap()
                .name,
            "b"
        );

        let bridged: Arc<dyn Storage> = Arc::new(ComposedStorage::new(SegregatedStorage));
        assert_eq!(Storage::shares(&*bridged).len(), 1);
        assert_eq!(Storage::bind(&*bridged, "alpha").unwrap().id, "alpha");
        assert!(Storage::bind(&*bridged, "missing").is_err());
        let mut cursor = std::io::Cursor::new(b"hello");
        assert_eq!(
            Storage::upload_typed(&*bridged, "alpha", "u.txt", &mut cursor, "text/plain")
                .unwrap()
                .name,
            "u.txt"
        );
    }

    #[test]
    fn read_only_consumer_accepts_minimal_discovery_and_read_implementation() {
        let ro = ReadOnlyShares;
        assert_eq!(count_shares(&ro), 1);
        assert!(!ro.supports_mkdir("ro"));
        assert_eq!(download_bytes(&ro, "ro", "readme.txt"), b"ro");
    }
}
