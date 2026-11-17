use super::*;
use contracts::BlobPort;
use model::{DatasetId, ObjectCondition, OperationId};
use std::{
    io::{Cursor, Read},
    time::Duration,
};
use volume::device::{FaultAction, FaultInjection};
fn input(length: usize, seed: u64) -> Vec<u8> {
    let mut value = seed;
    (0..length)
        .map(|_| {
            value ^= value << 13;
            value ^= value >> 7;
            value ^= value << 17;
            value as u8
        })
        .collect()
}
struct Partial {
    input: Cursor<Vec<u8>>,
    left: usize,
}
impl Read for Partial {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Err(std::io::Error::other("interrupted"));
        }
        let size = output.len().min(self.left);
        let count = self.input.read(&mut output[..size])?;
        self.left -= count;
        Ok(count)
    }
}

#[test]
fn typed_publication_io_failure_recovers_current_prepared_pending_and_direct_state_roots() {
    for fault in [
        FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        },
        FaultInjection {
            event: 3,
            action: FaultAction::FailAfter,
        },
    ] {
        let dir = tempfile::tempdir().unwrap();
        let image = dir.path().join("pool.img");
        let current = input(200_000, 1);
        let prepared_bytes = input(160_000, 2);
        let pending_bytes = input(2_500_000, 3);
        let state_bytes = vec![7; 80_000];
        let prepared;
        {
            let pool =
                Pool::create_image(&image, 1024 * 1024 * 1024, volume::Limits::default()).unwrap();
            pool.user_objects()
                .put_object(
                    DatasetId(1),
                    "dead",
                    &mut Cursor::new(input(3_000_000, 10)),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            pool.user_objects()
                .delete_object(DatasetId(1), "dead", ObjectCondition::Any)
                .unwrap();
            pool.user_objects()
                .put_object(
                    DatasetId(1),
                    "current",
                    &mut Cursor::new(&current),
                    ObjectCondition::Missing,
                    &[],
                )
                .unwrap();
            prepared = pool
                .blob()
                .prepare(
                    DatasetId(2),
                    OperationId(111),
                    &mut Cursor::new(&prepared_bytes),
                )
                .unwrap();
            assert!(
                pool.blob()
                    .prepare(
                        DatasetId(3),
                        OperationId(222),
                        &mut Partial {
                            input: Cursor::new(pending_bytes.clone()),
                            left: 1_800_000
                        }
                    )
                    .is_err()
            );
            let records = pool.protocol_records("gc-fault").unwrap();
            records.save("large", &state_bytes).unwrap();
            let backing = pool.protocol_objects("records-gc-fault").unwrap();
            let page = backing
                .list_objects(crate::SYSTEM_DATASET, "", None, 128)
                .unwrap();
            assert_eq!(page.objects.len(), 1);
            for object in page.objects {
                backing
                    .delete_object(crate::SYSTEM_DATASET, &object.key, ObjectCondition::Any)
                    .unwrap();
            }
            pool.drain(Duration::from_secs(2)).unwrap();
            assert!(
                collect_with_publish_hook(&pool, Options::default(), |group| group
                    .inject_fault(Some(fault)))
                .is_err()
            );
            assert!(pool.raw_store().is_fenced());
        }
        let pool = Pool::open(&[image], volume::Limits::default()).unwrap();
        let objects = pool.user_objects();
        let object = objects.head_object(DatasetId(1), "current").unwrap();
        let mut bytes = Vec::new();
        objects
            .get_range(&object, 0, object.size, &mut bytes)
            .unwrap();
        assert_eq!(bytes, current);
        let mut bytes = Vec::new();
        pool.blob()
            .read_range(&prepared, 0, prepared.logical_bytes, &mut bytes)
            .unwrap();
        assert_eq!(bytes, prepared_bytes);
        let resumed = pool
            .blob()
            .prepare(
                DatasetId(3),
                OperationId(222),
                &mut Cursor::new(&pending_bytes),
            )
            .unwrap();
        let mut bytes = Vec::new();
        pool.blob()
            .read_range(&resumed, 0, resumed.logical_bytes, &mut bytes)
            .unwrap();
        assert_eq!(bytes, pending_bytes);
        assert_eq!(
            pool.protocol_records("gc-fault")
                .unwrap()
                .load("large")
                .unwrap(),
            Some(state_bytes)
        );
    }
}
