use crate::FileKind;
use auth::user::storage::Node;
use dav_server::fs::*;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
#[derive(Clone, Debug)]
pub(super) struct Metadata(pub Node, pub String);
impl DavMetaData for Metadata {
    fn len(&self) -> u64 {
        self.0.size
    }
    fn modified(&self) -> FsResult<SystemTime> {
        Ok(UNIX_EPOCH + Duration::from_secs(self.0.modified_unix_seconds.max(0) as u64))
    }
    fn is_dir(&self) -> bool {
        FileKind::of(&self.0).is_dir()
    }
    fn is_symlink(&self) -> bool {
        FileKind::of(&self.0).is_symlink()
    }
    fn etag(&self) -> Option<String> {
        Some(format!("{}-{}", self.1, self.0.version))
    }
    fn executable(&self) -> FsResult<bool> {
        Ok(self.0.mode & 0o111 != 0)
    }
}
#[derive(Debug)]
pub(super) struct Entry(pub Node, pub String);
impl DavDirEntry for Entry {
    fn name(&self) -> Vec<u8> {
        self.0.name.as_bytes().to_vec()
    }
    fn metadata(&self) -> FsFuture<'_, Box<dyn DavMetaData>> {
        Box::pin(async move {
            Ok(Box::new(Metadata(self.0.clone(), self.1.clone())) as Box<dyn DavMetaData>)
        })
    }
}
