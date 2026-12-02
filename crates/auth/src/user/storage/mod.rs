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

mod bridge;
mod ports;
mod types;

pub use bridge::ComposedStorage;
pub use contracts::FileProperty;
pub use ports::{
    CollectionStorage, PropertyStorage, Reader, ShareDiscoveryStorage, Storage, StorageReadPort,
    StorageTransferPort, StorageWritePort, UserStoragePort,
};
pub use types::{Binding, Collection, Directory, MoveOutcome, Node, Share, validate_path};

#[cfg(test)]
mod tests {
    use super::*;
    use model::{Error, Result};
    use std::{
        io::{Read, Write},
        sync::{Arc, atomic::AtomicBool},
    };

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
