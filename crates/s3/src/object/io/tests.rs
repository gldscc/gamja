use super::*;
use contracts::{
    ObjectService,
    shard::{ReadBody, ReadReply},
};
use futures_util::StreamExt;
use model::{
    ChunkId, CommittedObject, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage,
    OperationId, PreparedReceipt,
};
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
const DATA: &[u8] = &[7; 32768];
struct Body {
    live: Arc<AtomicUsize>,
    late: bool,
}
impl Drop for Body {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}
impl ReadBody for Body {
    fn copy(self: Box<Self>, offset: u64, length: u64, out: &mut dyn Write) -> model::Result<()> {
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= DATA.len() as u64)
            .ok_or(Error::InvalidArgument("range"))?;
        out.write_all(&DATA[offset as usize..end as usize])?;
        if self.late {
            Err(Error::Corruption("terminal failure".into()))
        } else {
            Ok(())
        }
    }
}
struct Backend {
    live: Arc<AtomicUsize>,
    opens: AtomicUsize,
    bad_meta: AtomicBool,
    late: AtomicBool,
}
impl Backend {
    fn new() -> Self {
        Self {
            live: Arc::new(AtomicUsize::new(0)),
            opens: AtomicUsize::new(0),
            bad_meta: AtomicBool::new(false),
            late: AtomicBool::new(false),
        }
    }
}
impl ObjectService for Backend {
    fn open_read(&self, dataset: DatasetId, key: &str) -> Option<model::Result<ReadReply>> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        let n = self.live.fetch_add(1, Ordering::SeqCst) + 1;
        assert!(n <= 2, "queued GET opened a third snapshot");
        let metadata = if self.bad_meta.load(Ordering::SeqCst) {
            let mut bytes =
                crate::object::console_upload_metadata("application/octet-stream").unwrap();
            bytes.pop();
            bytes
        } else {
            crate::object::console_upload_metadata("application/octet-stream").unwrap()
        };
        let object = ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: dataset,
                key: key.into(),
                generation: 1,
                receipt: PreparedReceipt {
                    dataset_id: dataset,
                    operation_id: OperationId(1),
                    logical_bytes: DATA.len() as u64,
                    content_hash: ChunkId::from_bytes(DATA),
                },
            },
            metadata,
        )
        .unwrap();
        Some(Ok(ReadReply {
            object,
            body: Box::new(Body {
                live: self.live.clone(),
                late: self.late.load(Ordering::SeqCst),
            }),
        }))
    }
    fn head_object(&self, _: DatasetId, _: &str) -> model::Result<ObjectInfo> {
        panic!("GET must use owned open")
    }
    fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> model::Result<()> {
        panic!("GET must consume its body")
    }
    fn put_object(
        &self,
        _: DatasetId,
        _: &str,
        _: &mut dyn Read,
        _: ObjectCondition,
        _: &[u8],
    ) -> model::Result<ObjectInfo> {
        Err(Error::NotFound)
    }
    fn delete_object(&self, _: DatasetId, _: &str, _: ObjectCondition) -> model::Result<()> {
        Err(Error::NotFound)
    }
    fn list_objects(
        &self,
        _: DatasetId,
        _: &str,
        _: Option<&str>,
        _: usize,
    ) -> model::Result<ObjectPage> {
        Err(Error::NotFound)
    }
    fn rename_object(&self, _: DatasetId, _: &str, _: &str) -> model::Result<()> {
        Err(Error::NotFound)
    }
}
fn gateway() -> (tempfile::TempDir, Arc<Backend>, Gateway) {
    let dir = tempfile::tempdir().unwrap();
    let backend = Arc::new(Backend::new());
    let mut config = crate::Config::new(dir.path().join("spool"));
    config.buckets.insert("bucket".into(), DatasetId(7));
    config.credentials.push(crate::Credential {
        access_key: "key".into(),
        secret_key: "secret".into(),
        buckets: vec!["bucket".into()],
        read: true,
        write: true,
    });
    config.stream_buffer_bytes = 4096;
    let gateway = Gateway::new(backend.clone(), config).unwrap();
    (dir, backend, gateway)
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_admission_bounds_opens_drops_bad_headers_withholds_terminal_error_and_drains_cancel()
{
    let (_dir, backend, gateway) = gateway();
    let (first, _) = gateway
        .open_with_meta(DatasetId(7), "one".into())
        .await
        .unwrap();
    let (second, _) = gateway
        .open_with_meta(DatasetId(7), "two".into())
        .await
        .unwrap();
    let third = gateway.open_with_meta(DatasetId(7), "three".into());
    tokio::pin!(third);
    assert!(futures_util::poll!(&mut third).is_pending());
    assert_eq!(backend.opens.load(Ordering::SeqCst), 2);
    drop(first);
    let (third, _) = third.await.unwrap();
    assert_eq!(backend.live.load(Ordering::SeqCst), 2);
    drop((second, third));
    assert_eq!(backend.live.load(Ordering::SeqCst), 0);
    backend.bad_meta.store(true, Ordering::SeqCst);
    assert!(
        gateway
            .open_with_meta(DatasetId(7), "bad".into())
            .await
            .is_err()
    );
    assert_eq!(backend.live.load(Ordering::SeqCst), 0);
    assert_eq!(gateway.state.read_workers.available_permits(), 2);

    backend.bad_meta.store(false, Ordering::SeqCst);
    backend.late.store(true, Ordering::SeqCst);
    let (read, _) = gateway
        .open_with_meta(DatasetId(7), "late".into())
        .await
        .unwrap();
    let mut stream = gateway.stream_read_body(read, 0, 1).unwrap();
    assert!(stream.next().await.unwrap().is_err());
    drop(stream);
    backend.late.store(false, Ordering::SeqCst);
    let (read, _) = gateway
        .open_with_meta(DatasetId(7), "cancel".into())
        .await
        .unwrap();
    let stream = gateway
        .stream_read_body(read, 0, DATA.len() as u64)
        .unwrap();
    drop(stream);
    gateway.quiesce(Duration::from_secs(2)).await.unwrap();
    assert_eq!(backend.live.load(Ordering::SeqCst), 0);
    assert_eq!(gateway.state.read_workers.available_permits(), 2);

    // Content-Encoding normalization bounds and canonical metadata encoding.
    use crate::object::{ObjectMeta, encode_meta, encoding::normalize};
    use contracts::object_meta::S3_METADATA_VERSION;
    assert_eq!(
        normalize(Some("gzip, br"), false).unwrap().as_deref(),
        Some("gzip, br")
    );
    assert_eq!(
        normalize(Some("gzip, aws-chunked"), true)
            .unwrap()
            .as_deref(),
        Some("gzip")
    );
    assert_eq!(normalize(Some("aws-chunked"), true).unwrap(), None);
    for text in [
        "",
        "gzip,",
        ",gzip",
        "gzip; q=1",
        "gzip\r\nx:1",
        "aws-chunked, gzip",
        "aws-chunked, aws-chunked",
    ] {
        assert!(normalize(Some(text), true).is_err(), "{text:?}");
    }
    assert!(normalize(Some("gzip, aws-chunked"), false).is_err());
    assert!(normalize(Some(&"a".repeat(513)), false).is_err());
    assert!(normalize(Some(&vec!["gzip"; 17].join(",")), false).is_err());
    let raw_meta = serde_json::json!({"version":S3_METADATA_VERSION,"etag":"old","content_type":"application/octet-stream","metadata":{},"modified":0});
    let meta: ObjectMeta = serde_json::from_value(raw_meta).unwrap();
    assert!(meta.content_encoding.is_none());
    assert!(
        serde_json::to_value(&meta)
            .unwrap()
            .get("content_encoding")
            .is_none()
    );
    assert!(encode_meta(&meta).is_ok());
}
