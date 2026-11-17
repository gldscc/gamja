//! Console object operations use the same bucket bindings and storage ports as S3.
use auth::user::storage::{Directory, MoveOutcome, Node, Share, Storage};
use contracts::ObjectService;
use model::{DatasetId, Error, ObjectCondition, ObjectInfo, Result};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::Arc,
};
pub(super) struct Native {
    pub objects: Arc<dyn ObjectService>,
    pub buckets: BTreeMap<String, u64>,
    pub shared_dataset: Option<u64>,
}
fn node(o: ObjectInfo) -> Node {
    Node {
        name: o.key.rsplit('/').next().unwrap_or("download").into(),
        kind: "file".into(),
        size: o.size,
        modified_unix_seconds: o.modified_unix_seconds.unwrap_or(0).min(i64::MAX as u64) as i64,
        mode: 0,
        uid: 0,
        gid: 0,
        version: o.version.to_string(),
    }
}
impl Native {
    fn dataset(&self, bucket: &str) -> Result<DatasetId> {
        self.buckets
            .get(bucket)
            .copied()
            .map(DatasetId)
            .ok_or(Error::NotFound)
    }
    fn version(&self, bucket: &str, key: &str, version: &str) -> Result<ObjectInfo> {
        let o = self.objects.head_object(self.dataset(bucket)?, key)?;
        if o.version.to_string() != version {
            return Err(Error::Conflict("object changed".into()));
        }
        Ok(o)
    }
}
struct RangeReader<'a> {
    cancel: &'a AtomicBool,
    objects: &'a dyn ObjectService,
    object: ObjectInfo,
    offset: u64,
}
impl Read for RangeReader<'_> {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        if self.cancel.load(Ordering::Acquire) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionAborted,
                "copy canceled",
            ));
        }
        let count = (self.object.size - self.offset)
            .min(out.len() as u64)
            .min(64 * 1024) as usize;
        if count == 0 {
            return Ok(0);
        }
        let mut output = std::io::Cursor::new(&mut out[..count]);
        self.objects
            .get_range(&self.object, self.offset, count as u64, &mut output)
            .map_err(std::io::Error::other)?;
        if output.position() != count as u64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "short object read",
            ));
        }
        self.offset += count as u64;
        Ok(count)
    }
}
impl Storage for Native {
    fn supports_mkdir(&self, bucket: &str) -> bool {
        self.buckets
            .get(bucket)
            .is_some_and(|d| Some(*d) != self.shared_dataset)
    }
    fn shares(&self) -> Vec<Share> {
        self.buckets
            .keys()
            .map(|id| Share {
                id: id.clone(),
                name: id.clone(),
                host: String::new(),
                port: 0,
                read_only: false,
                export_path: "/".into(),
            })
            .collect()
    }
    fn list(&self, _: &str, _: &str, _: Option<&str>, _: usize) -> Result<Directory> {
        Err(Error::InvalidArgument("use the object catalog"))
    }
    fn stat(&self, bucket: &str, key: &str) -> Result<Node> {
        self.objects
            .head_object(self.dataset(bucket)?, key)
            .map(node)
    }
    fn download(&self, bucket: &str, key: &str, version: &str, out: &mut dyn Write) -> Result<()> {
        let o = self.version(bucket, key, version)?;
        self.objects.get_range(&o, 0, o.size, out)
    }
    fn upload(&self, bucket: &str, key: &str, input: &mut dyn Read) -> Result<Node> {
        self.upload_typed(bucket, key, input, "application/octet-stream")
    }
    fn upload_typed(
        &self,
        bucket: &str,
        key: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let attributes = s3::object::console_upload_metadata(content_type)?;
        match self.objects.head_object(self.dataset(bucket)?, key) {
            Ok(_) => return Err(Error::Conflict("object already exists".into())),
            Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }
        self.objects
            .put_object(
                self.dataset(bucket)?,
                key,
                input,
                ObjectCondition::Missing,
                &attributes,
            )
            .map(node)
    }
    fn mkdir(&self, bucket: &str, path: &str) -> Result<()> {
        if !self.supports_mkdir(bucket) {
            return Err(Error::InvalidArgument(
                "empty POSIX directories use the file-share interface",
            ));
        }
        let key = format!("{}/", path.trim_end_matches('/'));
        self.upload(bucket, &key, &mut std::io::empty())?;
        Ok(())
    }
    fn replace(
        &self,
        bucket: &str,
        key: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        let object = self.version(bucket, key, version)?;
        let attributes = s3::object::console_upload_metadata(content_type)?;
        self.objects
            .put_object(
                self.dataset(bucket)?,
                key,
                input,
                ObjectCondition::Version(object.version),
                &attributes,
            )
            .map(node)
    }
    fn delete(&self, bucket: &str, key: &str, version: &str) -> Result<()> {
        let o = self.version(bucket, key, version)?;
        self.objects
            .delete_object(o.dataset_id, key, ObjectCondition::Version(o.version))
    }
    fn copy(
        &self,
        bucket: &str,
        key: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        let o = self.version(bucket, key, version)?;
        match self
            .objects
            .head_object(self.dataset(target_share)?, target)
        {
            Ok(_) => return Err(Error::Conflict("destination already exists".into())),
            Err(Error::NotFound) => {}
            Err(e) => return Err(e),
        }
        let metadata = s3::object::console_copy_metadata(&o)?;
        let mut reader = RangeReader {
            cancel,
            objects: self.objects.as_ref(),
            object: o,
            offset: 0,
        };
        self.objects
            .put_object(
                self.dataset(target_share)?,
                target,
                &mut reader,
                ObjectCondition::Missing,
                &metadata,
            )
            .map(node)
    }
    fn move_item(
        &self,
        bucket: &str,
        key: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        self.copy(bucket, key, version, target_share, target, cancel)?;
        if cancel.load(Ordering::Acquire) {
            return Ok(MoveOutcome {
                source_removed: false,
            });
        }
        let source_removed = match self.delete(bucket, key, version) {
            Ok(()) | Err(Error::NotFound) => true,
            Err(Error::Conflict(_)) => false,
            Err(e) => return Err(e),
        };
        Ok(MoveOutcome { source_removed })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn console_objects_share_s3_versions_and_stream_cross_bucket_copy_move() {
        let dir = tempfile::tempdir().unwrap();
        let pool =
            pool::Pool::create_image(dir.path().join("pool"), 64 << 20, volume::Limits::default())
                .unwrap();
        let port = Native {
            objects: pool.objects(),
            shared_dataset: None,
            buckets: BTreeMap::from([("data".into(), 1), ("backup".into(), 2)]),
        };
        let source = port
            .upload(
                "data",
                "docs/a",
                &mut std::io::Cursor::new(vec![31; 200_000]),
            )
            .unwrap();
        let cancel = AtomicBool::new(false);
        let copied = port
            .copy("data", "docs/a", &source.version, "backup", "b", &cancel)
            .unwrap();
        let mut bytes = Vec::new();
        port.download("backup", "b", &copied.version, &mut bytes)
            .unwrap();
        assert_eq!(bytes, vec![31; 200_000]);
        assert!(
            port.copy("data", "docs/a", &source.version, "backup", "b", &cancel)
                .is_err()
        );
        let result = port
            .move_item("backup", "b", &copied.version, "data", "moved", &cancel)
            .unwrap();
        assert!(result.source_removed);
        assert!(port.stat("backup", "b").is_err());
        let object = port.objects.head_object(DatasetId(1), "docs/a").unwrap();
        port.objects
            .put_object(
                DatasetId(1),
                "docs/a",
                &mut std::io::Cursor::new(b"changed"),
                ObjectCondition::Version(object.version),
                &[],
            )
            .unwrap();
        assert!(port.delete("data", "docs/a", &source.version).is_err());
        assert!(
            port.copy(
                "data",
                "moved",
                &port.stat("data", "moved").unwrap().version,
                "data",
                "cancelled",
                &AtomicBool::new(true)
            )
            .is_err()
        );
        assert!(port.stat("data", "cancelled").is_err());
    }
}
