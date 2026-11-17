mod native_blob_support;
use contracts::BlobPort;
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use native_blob_support::*;
use pool::blob::{NativeBlob, StageKind};
use std::{
    io::{self, Read},
    sync::Arc,
};
use volume::{
    Limits, Store,
    device::{FaultAction, FaultInjection, Group},
};

#[test]
fn clean_eof_tail_and_prepared_proof_share_one_root_without_changing_batch_bounds() -> Result<()> {
    for length in [0, 1, 65536, 1048576, 3 * 1048576 + 1] {
        let f = Fixture::new()?;
        let source: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
        let mut batches = 0;
        let mut chunks = 0;
        let mut bytes = 0;
        blob::chunking::stream(&mut &source[..], |raw| {
            if chunks == 16 || bytes + raw.len() > 1048576 {
                batches += 1;
                chunks = 0;
                bytes = 0;
            }
            chunks += 1;
            bytes += raw.len();
            Ok(())
        })?;
        batches += usize::from(chunks != 0);
        let before = f.store.generation()?;
        let prepared = receipt(&f.blob, 1, &source)?;
        assert_eq!(
            f.store.generation()? - before,
            if length == 0 { 2 } else { 1 + batches as u64 }
        );
        assert_eq!(prepared.content_hash, ChunkId::from_bytes(&source));
        assert_eq!(read(&f.blob, &prepared)?, source);
        assert!(f.store.budget_stats().peak_bytes <= f.store.limits().memory_bytes);
        let before_retry = f.store.generation()?;
        assert_eq!(receipt(&f.blob, 1, &source)?, prepared);
        assert_eq!(f.store.generation()?, before_retry);
    }
    Ok(())
}

struct ErrorAtEof<'a>(&'a [u8]);
impl Read for ErrorAtEof<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.0.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "terminal digest failure",
            ));
        }
        self.0.read(output)
    }
}
#[test]
fn terminal_error_after_all_bytes_never_publishes_prepared_proof() -> Result<()> {
    for length in [0, 65536, 1048576] {
        let f = Fixture::new()?;
        let bytes = vec![7; length];
        assert!(matches!(
            f.blob
                .prepare(DatasetId(7), OperationId(1), &mut ErrorAtEof(&bytes)),
            Err(Error::Io(_))
        ));
        let stage = f.blob.scan_stages(None, 1)?;
        assert_eq!(stage.stages[0].kind, StageKind::Pending);
        assert!(stage.stages[0].receipt.is_none());
        drop(stage);
        let prepared = receipt(&f.blob, 1, &bytes)?;
        assert_eq!(read(&f.blob, &prepared)?, bytes);
    }
    Ok(())
}

struct ArmAtEof<'a> {
    input: &'a [u8],
    store: Arc<Store>,
    fault: Option<FaultInjection>,
}
impl Read for ArmAtEof<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if self.input.is_empty() {
            let mut tx = self.store.begin_write().map_err(io::Error::other)?;
            tx.inject_fault(self.fault.take())
                .map_err(io::Error::other)?;
            tx.abort().map_err(io::Error::other)?;
            return Ok(0);
        }
        self.input.read(output)
    }
}
#[test]
fn every_combined_final_batch_write_flush_and_torn_publication_recovers_intact_content()
-> Result<()> {
    let bytes = vec![0; 65536];
    for action in [
        FaultAction::FailBefore,
        FaultAction::FailAfter,
        FaultAction::Tear { bytes: 777 },
    ] {
        let mut uncertain = 0;
        for (failures, event) in (1..=32).enumerate() {
            let f = Fixture::new()?;
            let mut input = ArmAtEof {
                input: &bytes,
                store: f.store.clone(),
                fault: Some(FaultInjection { event, action }),
            };
            let result = f.blob.prepare(DatasetId(7), OperationId(1), &mut input);
            uncertain += usize::from(matches!(&result, Err(Error::OutcomeUnknown(_))));
            drop(input);
            if let Ok(prepared) = result {
                assert_eq!(read(&f.blob, &prepared)?, bytes);
                assert!(failures >= 7, "must cover data/root/two-witness barriers");
                assert!(
                    uncertain > 0,
                    "ambiguous publication must remain OutcomeUnknown"
                );
                break;
            }
            assert!(f.store.is_fenced());
            let Fixture {
                _directory,
                path,
                store,
                blob,
            } = f;
            drop(blob);
            drop(store);
            let store = Arc::new(Store::new(
                Group::open(std::slice::from_ref(&path))?,
                Limits::default(),
            )?);
            let blob = NativeBlob::open(store.clone())?;
            let stage = blob.scan_stages(None, 1)?;
            assert!(matches!(
                stage.stages[0].kind,
                StageKind::Pending | StageKind::Prepared
            ));
            drop(stage);
            let prepared = receipt(&blob, 1, &bytes)?;
            assert_eq!(prepared.content_hash, ChunkId::from_bytes(&bytes));
            assert_eq!(read(&blob, &prepared)?, bytes);
            drop(blob);
            drop(store);
            drop(_directory);
            assert!(
                event < 32,
                "combined finalization never reached an uninjected boundary"
            );
        }
    }
    Ok(())
}
