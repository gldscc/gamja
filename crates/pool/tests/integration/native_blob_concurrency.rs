use crate::native_blob_support::*;
use contracts::BlobPort;
use model::{DatasetId, Error, OperationId, Result};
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
fn stream_concurrency_and_memory_pressure_enforce_admission_without_holding_writer() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("pool.img");
    let limits = Limits {
        memory_bytes: 256 << 20,
        max_read_views: 128,
        ..Limits::default()
    };
    let group = Group::create_image(&path, 32 << 20)?;
    let store = Arc::new(Store::new(group, limits)?);
    let blob = super::native_blob_support::init_test_blob(store.clone(), &path)?;
    let (started, receiver) = mpsc::channel();
    let (mut threads, mut releases) = (Vec::new(), Vec::new());
    for op in 1..=64u128 {
        let (blob, started, (release, wait)) = (blob.clone(), started.clone(), mpsc::channel());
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
    for _ in 0..64 {
        receiver.recv_timeout(Duration::from_secs(10)).unwrap();
    }
    store.transaction(|tx| tx.put(b"\x01metadata/while-slow", b"not blocked"))?;
    let observed = Arc::new(AtomicBool::new(false));
    assert!(
        matches!(
            blob.prepare(
                DatasetId(7),
                OperationId(65),
                &mut Observed(observed.clone())
            ),
            Err(Error::ResourceExhausted(_))
        ) && !observed.load(Ordering::SeqCst)
    );
    for release in releases {
        release.send(()).unwrap();
    }
    let outcomes: Vec<_> = threads
        .into_iter()
        .map(|task| task.join().unwrap())
        .collect();
    for (index, outcome) in outcomes.into_iter().enumerate() {
        let receipt = match outcome {
            Ok(receipt) => receipt,
            Err(Error::ResourceExhausted(_)) => receipt(&blob, index as u128 + 1, b"same")?,
            Err(error) => return Err(error),
        };
        assert_eq!(read(&blob, &receipt)?, b"same");
    }
    let stats = blob.stats()?;
    assert!(
        stats.prepared_operations == 64
            && stats.unique_chunks == 1
            && store.budget_stats().peak_bytes <= store.limits().memory_bytes
    );

    let directory = tempfile::tempdir()?;
    let limits = Limits {
        memory_bytes: 8 << 20,
        cache_bytes: 128 * 1024,
        max_result_bytes: 1 << 20,
        ..Limits::default()
    };
    let pressure_path = directory.path().join("pressure.img");
    let store = Arc::new(Store::new(
        Group::create_image(&pressure_path, 64 << 20)?,
        limits,
    )?);
    let blob = super::native_blob_support::init_test_blob(store.clone(), &pressure_path)?;
    let _pressure = store.reserve_memory(5 << 20)?;
    let observed = Arc::new(AtomicBool::new(false));
    assert!(matches!(
        blob.prepare(
            DatasetId(7),
            OperationId(1),
            &mut Observed(observed.clone())
        ),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(
        !observed.load(Ordering::SeqCst)
            && blob.stats()?.prepared_operations == 0
            && store.budget_stats().peak_bytes <= store.limits().memory_bytes
    );
    Ok(())
}
