use crate::native_blob_support::*;
use contracts::BlobPort;
use model::{ChunkId, DatasetId, Error, OperationId, Result};
use pool::blob::StageKind;
use std::{
    io::{self, Read},
    sync::Arc,
};
use volume::{
    Limits, Store,
    device::{FaultAction, FaultInjection, Group},
};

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
    for length in [0, 65536, 1048576, 3 * 1048576 + 1] {
        let f = Fixture::new()?;
        let source: Vec<u8> = (0..length).map(|index| (index % 251) as u8).collect();
        let (mut batches, mut chunks, mut bytes) = (0, 0, 0);
        pool::blob::slice_stream(&mut &source[..], |raw| {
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
            if batches <= 1 { 1 } else { 1 + batches as u64 }
        );
        assert_eq!(
            (prepared.content_hash, read(&f.blob, &prepared)?),
            (ChunkId::from_bytes(&source), source.clone())
        );
        let before_retry = f.store.generation()?;
        assert_eq!(
            (receipt(&f.blob, 1, &source)?, f.store.generation()?),
            (prepared, before_retry)
        );
    }
    for length in [0, 65536] {
        let f = Fixture::new()?;
        let bytes = vec![7; length];
        assert!(matches!(
            f.blob
                .prepare(DatasetId(7), OperationId(1), &mut ErrorAtEof(&bytes)),
            Err(Error::Io(_))
        ));
        let stage = f.blob.scan_stages(None, 1)?;
        assert!(stage.stages.is_empty());
        drop(stage);
        assert_eq!(read(&f.blob, &receipt(&f.blob, 1, &bytes)?)?, bytes);
    }
    {
        let f = Fixture::new()?;
        let bytes = vec![7; 2 * 1048576];
        assert!(matches!(
            f.blob
                .prepare(DatasetId(7), OperationId(1), &mut ErrorAtEof(&bytes)),
            Err(Error::Io(_))
        ));
        let stage = f.blob.scan_stages(None, 1)?;
        assert!(stage.stages[0].kind == StageKind::Pending && stage.stages[0].receipt.is_none());
        drop(stage);
        assert_eq!(read(&f.blob, &receipt(&f.blob, 1, &bytes)?)?, bytes);
    }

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
                assert!(failures >= 1 && uncertain > 0);
                break;
            }
            assert!(f.store.is_fenced());
            let Fixture {
                _directory,
                path,
                store,
                blob,
            } = f;
            drop((blob, store));
            let store = Arc::new(Store::new(
                Group::open(std::slice::from_ref(&path))?,
                Limits::default(),
            )?);
            let blob = super::native_blob_support::open_test_blob(store.clone(), &path)?;
            let stage = blob.scan_stages(None, 1)?;
            assert!(stage.stages.is_empty() || stage.stages[0].kind == StageKind::Prepared);
            drop(stage);
            let prepared = receipt(&blob, 1, &bytes)?;
            assert_eq!(
                (prepared.content_hash, read(&blob, &prepared)?),
                (ChunkId::from_bytes(&bytes), bytes.clone())
            );
            drop((blob, store, _directory));
            assert!(
                event < 32,
                "combined finalization never reached an uninjected boundary"
            );
        }
    }
    Ok(())
}
