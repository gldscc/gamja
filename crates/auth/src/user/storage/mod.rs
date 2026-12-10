//! File-share port. Paths are share-relative; native adapters never open host filesystem paths.

mod ports;
mod types;

pub use contracts::{FileProperty, files::PropertyChange};
pub use ports::{CollectionStorage, PropertyStorage, Reader, Storage};
pub use types::{Binding, Collection, Directory, MoveOutcome, Node, Share, validate_path};

#[cfg(test)]
mod tests {
    use super::*;
    use model::{Error, Result};
    use std::{
        io::{Cursor, Read, Write},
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

    struct MinimalStorage {
        shares: Vec<Share>,
        fail_shares: Option<&'static str>,
    }

    impl MinimalStorage {
        fn empty() -> Self {
            Self {
                shares: Vec::new(),
                fail_shares: None,
            }
        }

        fn with_share(id: &str) -> Self {
            Self {
                shares: vec![sample_share(id)],
                fail_shares: None,
            }
        }

        fn failing(message: &'static str) -> Self {
            Self {
                shares: Vec::new(),
                fail_shares: Some(message),
            }
        }
    }

    impl Storage for MinimalStorage {
        fn share(&self, id: &str) -> Result<Arc<Share>> {
            if let Some(message) = self.fail_shares {
                return Err(Error::backend_message(message));
            }
            self.shares
                .iter()
                .find(|s| s.id == id)
                .cloned()
                .map(Arc::new)
                .ok_or(Error::NotFound)
        }
        fn shares(&self) -> Result<Vec<Share>> {
            if let Some(message) = self.fail_shares {
                return Err(Error::backend_message(message));
            }
            Ok(self.shares.clone())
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
        fn upload(&self, _: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
            let mut buf = Vec::new();
            input.read_to_end(&mut buf)?;
            let mut node = sample_node(path);
            node.size = buf.len() as u64;
            Ok(node)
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
            share: &str,
            _: &str,
            _: &str,
            target_share: &str,
            target: &str,
            _: &AtomicBool,
        ) -> Result<Node> {
            assert_eq!(share, target_share);
            Ok(sample_node(target))
        }
        fn move_item(
            &self,
            share: &str,
            _: &str,
            _: &str,
            target_share: &str,
            _: &str,
            _: &AtomicBool,
        ) -> Result<MoveOutcome> {
            assert_eq!(share, target_share);
            Ok(MoveOutcome {
                source_removed: true,
            })
        }
    }

    #[test]
    fn minimal_storage_declines_optional_capabilities_and_ranged_reads() {
        let storage: Arc<dyn Storage> = Arc::new(MinimalStorage::empty());
        assert!(storage.as_collection().is_none());
        assert!(storage.as_properties().is_none());
        assert!(storage.supports_mkdir("any"));
        assert!(matches!(
            storage.open_read("s", "p", "v1"),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(storage.bind("missing"), Err(Error::NotFound)));
    }

    #[test]
    fn bind_propagates_share_discovery_errors_instead_of_not_found() {
        let storage: Arc<dyn Storage> = Arc::new(MinimalStorage::failing("catalog down"));
        assert!(matches!(storage.shares(), Err(Error::Backend(_))));
        assert!(matches!(storage.bind("alpha"), Err(Error::Backend(_))));
    }

    #[test]
    fn storage_defaults_bind_known_share_and_forward_unconditional_ops() {
        let storage: Arc<dyn Storage> = Arc::new(MinimalStorage::with_share("alpha"));
        assert_eq!(storage.shares().unwrap().len(), 1);
        assert_eq!(storage.bind("alpha").unwrap().id, "alpha");
        assert!(matches!(storage.bind("missing"), Err(Error::NotFound)));

        let mut payload = Cursor::new(b"hello");
        let uploaded = storage
            .upload_typed("alpha", "u.txt", &mut payload, "text/plain")
            .unwrap();
        assert_eq!(uploaded.name, "u.txt");
        assert_eq!(uploaded.size, 5);

        let cancel = AtomicBool::new(false);
        assert_eq!(
            storage
                .copy_conditional("alpha", "a", "v1", "b", None, &cancel)
                .unwrap()
                .name,
            "b"
        );
        assert!(
            storage
                .move_conditional("alpha", "a", "v1", "b", None, &cancel)
                .unwrap()
                .source_removed
        );
    }

    #[test]
    fn storage_conditional_defaults_reject_target_version() {
        let storage: Arc<dyn Storage> = Arc::new(MinimalStorage::with_share("alpha"));
        let cancel = AtomicBool::new(false);
        assert!(matches!(
            storage.copy_conditional("alpha", "a", "v1", "b", Some("v2"), &cancel),
            Err(Error::InvalidArgument(_))
        ));
        assert!(matches!(
            storage.move_conditional("alpha", "a", "v1", "b", Some("v2"), &cancel),
            Err(Error::InvalidArgument(_))
        ));
    }
}
