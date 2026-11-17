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
pub trait Storage: Send + Sync {
    fn tree_epoch(&self, _share: &str) -> Result<u64> {
        Err(Error::InvalidArgument(
            "collection transactions unsupported",
        ))
    }
    fn copy_collection(
        &self,
        _edit: Collection<'_>,
        _cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<Node> {
        Err(Error::InvalidArgument(
            "collection transactions unsupported",
        ))
    }
    fn move_collection(
        &self,
        _edit: Collection<'_>,
        _cancel: &std::sync::atomic::AtomicBool,
    ) -> Result<MoveOutcome> {
        Err(Error::InvalidArgument(
            "collection transactions unsupported",
        ))
    }
    fn properties(&self, _share: &str, _path: &str) -> Result<Vec<FileProperty>> {
        Err(Error::InvalidArgument("file properties unsupported"))
    }
    fn patch_properties(
        &self,
        _share: &str,
        _path: &str,
        _version: &str,
        _changes: &[(bool, FileProperty)],
    ) -> Result<Node> {
        Err(Error::InvalidArgument("file properties unsupported"))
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
