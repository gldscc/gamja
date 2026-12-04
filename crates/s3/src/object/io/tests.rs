use super::*;
use contracts::{
    ObjectService,
    shard::{ReadBody, ReadReply},
};
use futures_util::StreamExt;
use model::*;
use std::{
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

const DATA: &[u8] = &[7; 32768];
struct Body(Arc<AtomicUsize>, bool);
impl Drop for Body {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}
impl ReadBody for Body {
    fn copy(self: Box<Self>, off: u64, len: u64, out: &mut dyn Write) -> model::Result<()> {
        let end = off.checked_add(len).filter(|e| *e <= DATA.len() as u64);
        let end = end.ok_or(Error::InvalidArgument("range".into()))?;
        out.write_all(&DATA[off as usize..end as usize])?;
        if self.1 {
            Err(Error::Corruption("terminal".into()))
        } else {
            Ok(())
        }
    }
}

#[derive(Default)]
struct Backend {
    live: Arc<AtomicUsize>,
    opens: AtomicUsize,
    bad_meta: AtomicBool,
    late: AtomicBool,
}
impl ObjectService for Backend {
    fn open_read(&self, ds: DatasetId, k: &str) -> Option<model::Result<ReadReply>> {
        self.opens.fetch_add(1, Ordering::SeqCst);
        assert!(self.live.fetch_add(1, Ordering::SeqCst) < 2);
        let mut meta = crate::object::console_upload_metadata("application/octet-stream").unwrap();
        if self.bad_meta.load(Ordering::SeqCst) {
            meta.pop();
        }
        let receipt = PreparedReceipt {
            dataset_id: ds,
            operation_id: OperationId(1),
            logical_bytes: DATA.len() as u64,
            content_hash: ChunkId::from_bytes(DATA),
        };
        let co = CommittedObject {
            dataset_id: ds,
            key: k.into(),
            generation: 1,
            receipt,
        };
        let object = ObjectInfo::from_blob(co, meta).unwrap();
        let body = Box::new(Body(self.live.clone(), self.late.load(Ordering::SeqCst)));
        Some(Ok(ReadReply { object, body }))
    }
    fn head_object(&self, _: DatasetId, _: &str) -> model::Result<ObjectInfo> {
        panic!()
    }
    fn get_range(&self, _: &ObjectInfo, _: u64, _: u64, _: &mut dyn Write) -> model::Result<()> {
        panic!()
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_admission_bounds_opens_bad_meta_terminal_error_and_cancel() {
    let dir = tempfile::tempdir().unwrap();
    let be = Arc::new(Backend::default());
    let mut cfg = crate::Config::new(
        dir.path().join("spool"),
        crate::test_support::in_memory_persistent_state(),
    );
    cfg.security.buckets.insert("bucket".into(), DatasetId(7));
    cfg.security.credentials.push(crate::Credential {
        access_key: "key".into(),
        secret_key: "secret".into(),
        buckets: vec!["bucket".into()],
        read: true,
        write: true,
    });
    cfg.limits.stream_buffer_bytes = 4096;
    let gw = Gateway::new(be.clone(), cfg).unwrap();

    let (r1, _) = gw.open_with_meta(DatasetId(7), "one".into()).await.unwrap();
    let (r2, _) = gw.open_with_meta(DatasetId(7), "two".into()).await.unwrap();
    let r3 = gw.open_with_meta(DatasetId(7), "three".into());
    tokio::pin!(r3);
    assert!(futures_util::poll!(&mut r3).is_pending() && be.opens.load(Ordering::SeqCst) == 2);
    drop(r1);
    let (r3, _) = r3.await.unwrap();
    assert_eq!(be.live.load(Ordering::SeqCst), 2);
    drop((r2, r3));
    assert_eq!(be.live.load(Ordering::SeqCst), 0);

    be.bad_meta.store(true, Ordering::SeqCst);
    assert!(gw.open_with_meta(DatasetId(7), "bad".into()).await.is_err());
    assert!(be.live.load(Ordering::SeqCst) == 0 && gw.state.read_workers.available_permits() == 2);

    be.bad_meta.store(false, Ordering::SeqCst);
    be.late.store(true, Ordering::SeqCst);
    let (read, _) = gw
        .open_with_meta(DatasetId(7), "late".into())
        .await
        .unwrap();
    assert!(
        gw.stream_read_body(read, 0, 1)
            .unwrap()
            .next()
            .await
            .unwrap()
            .is_err()
    );

    be.late.store(false, Ordering::SeqCst);
    let (read, _) = gw
        .open_with_meta(DatasetId(7), "cancel".into())
        .await
        .unwrap();
    drop(gw.stream_read_body(read, 0, DATA.len() as u64).unwrap());
    gw.quiesce(Duration::from_secs(2)).await.unwrap();
    assert!(be.live.load(Ordering::SeqCst) == 0 && gw.state.read_workers.available_permits() == 2);
}
