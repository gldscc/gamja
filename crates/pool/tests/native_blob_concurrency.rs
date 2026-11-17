mod native_blob_support;
use contracts::BlobPort;
use model::{DatasetId, Error, OperationId, Result};
use native_blob_support::*;
use pool::blob::NativeBlob;
use std::{
    io::{self, Read},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};
use volume::{Limits, Store, device::Group};

struct Held {
    started: mpsc::Sender<()>,
    release: mpsc::Receiver<()>,
    at: usize,
    ready: bool,
}
impl Read for Held {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if !self.ready {
            self.ready = true;
            self.started.send(()).unwrap();
            self.release.recv().unwrap();
        }
        let bytes = b"same";
        let count = output.len().min(bytes.len() - self.at);
        output[..count].copy_from_slice(&bytes[self.at..self.at + count]);
        self.at += count;
        Ok(count)
    }
}
struct Observed(Arc<AtomicBool>);
impl Read for Observed {
    fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
        self.0.store(true, Ordering::SeqCst);
        Ok(0)
    }
}

#[test]
fn slow_streams_do_not_hold_global_writer_and_operation_admission_is_bounded() -> Result<()> {
    let f = Fixture::new()?;
    let (started, receiver) = mpsc::channel();
    let mut threads = Vec::new();
    let mut releases = Vec::new();
    for op in 1..=4u128 {
        let blob = f.blob.clone();
        let started = started.clone();
        let (release, wait) = mpsc::channel();
        releases.push(release);
        threads.push(thread::spawn(move || {
            blob.prepare(
                DatasetId(7),
                OperationId(op),
                &mut Held {
                    started,
                    release: wait,
                    at: 0,
                    ready: false,
                },
            )
        }));
    }
    for _ in 0..4 {
        receiver.recv_timeout(Duration::from_secs(10)).unwrap();
    }
    f.store
        .transaction(|tx| tx.put(b"\x01metadata/while-slow", b"not blocked"))?;
    let observed = Arc::new(AtomicBool::new(false));
    assert!(matches!(
        f.blob.prepare(
            DatasetId(7),
            OperationId(5),
            &mut Observed(observed.clone())
        ),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(!observed.load(Ordering::SeqCst));
    for release in releases {
        release.send(()).unwrap();
    }
    let results: Vec<_> = threads
        .into_iter()
        .map(|task| task.join().unwrap())
        .collect();
    for (index, result) in results.into_iter().enumerate() {
        let receipt = match result {
            Ok(receipt) => receipt,
            Err(Error::ResourceExhausted(_)) => receipt(&f.blob, index as u128 + 1, b"same")?,
            Err(error) => return Err(error),
        };
        assert_eq!(read(&f.blob, &receipt)?, b"same");
    }
    let stats = f.blob.stats()?;
    assert_eq!(stats.prepared_operations, 4);
    assert_eq!(stats.unique_chunks, 1);
    assert!(f.store.budget_stats().peak_bytes <= f.store.limits().memory_bytes);
    Ok(())
}

#[test]
fn memory_pressure_rejects_before_reading_input_and_does_not_publish_success() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("pool.img");
    let limits = Limits {
        memory_bytes: 8 * 1024 * 1024,
        cache_bytes: 128 * 1024,
        max_result_bytes: 1024 * 1024,
        ..Limits::default()
    };
    let store = Arc::new(Store::new(
        Group::create_image(&path, 64 * 1024 * 1024)?,
        limits,
    )?);
    let blob = NativeBlob::initialize(store.clone())?;
    let _pressure = store.reserve_memory(5 * 1024 * 1024)?;
    let observed = Arc::new(AtomicBool::new(false));
    assert!(matches!(
        blob.prepare(
            DatasetId(7),
            OperationId(1),
            &mut Observed(observed.clone())
        ),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(!observed.load(Ordering::SeqCst));
    assert_eq!(blob.stats()?.prepared_operations, 0);
    assert!(store.budget_stats().peak_bytes <= store.limits().memory_bytes);
    Ok(())
}
