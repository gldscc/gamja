//! File-share port. Paths are share-relative; native adapters never open host filesystem paths.
pub use contracts::FileProperty;
use model::{Error, Result};
use serde::Serialize;
use std::io::{Read, Write};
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
pub trait Reader: Send + Sync {
    fn read_at(&self, offset: u64, output: &mut [u8]) -> Result<usize>;
}
/// Optional atomic directory-tree transaction capability for [`Storage`] backends.
pub trait CollectionStorage: Send + Sync {
    fn tree_epoch(&self, share: &str) -> Result<u64>;
    fn copy_collection(
        &self,
        edit: Collection<'_>,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Node>;
    fn move_collection(
        &self,
        edit: Collection<'_>,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<MoveOutcome>;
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

pub trait Storage: Send + Sync {
    fn as_collection(&self) -> Option<&dyn CollectionStorage> {
        None
    }
    fn as_properties(&self) -> Option<&dyn PropertyStorage> {
        None
    }
    fn bind(&self, share: &str) -> Result<Binding> {
        if !self.shares().iter().any(|s| s.id == share) {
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
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Node> {
        if target.is_some() {
            return Err(Error::InvalidArgument("conditional overwrite unsupported"));
        }
        self.copy(s, p, v, s, to, cancel)
    }
    fn move_conditional(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: Option<&str>,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<MoveOutcome> {
        if target.is_some() {
            return Err(Error::InvalidArgument("conditional overwrite unsupported"));
        }
        self.move_item(s, p, v, s, to, cancel)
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
        self.upload(share, path, input)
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
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Node>;
    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<MoveOutcome>;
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
            _: &std::sync::atomic::AtomicBool,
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
            _: &std::sync::atomic::AtomicBool,
        ) -> Result<MoveOutcome> {
            Err(Error::NotFound)
        }
    }

    #[test]
    fn minimal_storage_declines_optional_collection_and_property_capabilities() {
        let storage = MinimalStorage;
        assert!(storage.as_collection().is_none());
        assert!(storage.as_properties().is_none());
    }
}
