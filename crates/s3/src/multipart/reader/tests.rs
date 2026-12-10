use super::*;
use crate::{
    Config, Gateway, PersistentState, multipart::records::build_part_item, test_support::mem_tables,
};
use contracts::{
    ObjectService,
    table::{PlatformTableClient, PutItemReq, ReturnValues, platform_specs::s3_parts_spec},
};
use md5::{Digest, Md5};
use model::{
    ChunkId, CommittedObject, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage,
    OperationId, PreparedReceipt, Result,
};
use parking_lot::Mutex;
use s3s::dto::{CompletedPart, ETag};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
};

type PartMap = BTreeMap<(u64, String), (ObjectInfo, Vec<u8>)>;

struct CountingPartsStore {
    objects: Mutex<PartMap>,
    next_op: AtomicU64,
    get_range_calls: AtomicUsize,
    max_requested_range: AtomicU64,
    truncate_last_byte: AtomicBool,
}

impl CountingPartsStore {
    fn new() -> Self {
        Self {
            objects: Mutex::new(BTreeMap::new()),
            next_op: AtomicU64::new(1),
            get_range_calls: AtomicUsize::new(0),
            max_requested_range: AtomicU64::new(0),
            truncate_last_byte: AtomicBool::new(false),
        }
    }

    fn insert_part(&self, dataset: DatasetId, key: &str, bytes: Vec<u8>) -> ObjectInfo {
        let op = OperationId(self.next_op.fetch_add(1, Ordering::Relaxed) as u128);
        let receipt = PreparedReceipt {
            dataset_id: dataset,
            operation_id: op,
            content_hash: ChunkId::from_bytes(&bytes),
            logical_bytes: bytes.len() as u64,
        };
        let info = ObjectInfo::from_blob(
            CommittedObject {
                dataset_id: dataset,
                key: key.to_owned(),
                generation: 1,
                receipt,
            },
            Vec::new(),
        )
        .unwrap();
        self.objects
            .lock()
            .insert((dataset.0, key.to_owned()), (info.clone(), bytes));
        info
    }

    fn flip_last_byte(&self, dataset: DatasetId, key: &str) {
        let mut map = self.objects.lock();
        let (_, bytes) = map.get_mut(&(dataset.0, key.to_owned())).unwrap();
        if let Some(last) = bytes.last_mut() {
            *last ^= 0xff;
        }
    }
}

impl ObjectService for CountingPartsStore {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.objects
            .lock()
            .get(&(dataset.0, key.to_owned()))
            .map(|(info, _)| info.clone())
            .ok_or(Error::NotFound)
    }

    fn put_object(
        &self,
        _dataset: DatasetId,
        _key: &str,
        _input: &mut dyn Read,
        _condition: ObjectCondition,
        _application_metadata: &[u8],
    ) -> Result<model::PutOutcome> {
        Err(Error::NotFound)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.get_range_calls.fetch_add(1, Ordering::SeqCst);
        self.max_requested_range.fetch_max(length, Ordering::SeqCst);
        let map = self.objects.lock();
        let (_, bytes) = map
            .get(&(object.dataset_id.0, object.key.clone()))
            .ok_or(Error::NotFound)?;
        let end = offset
            .checked_add(length)
            .ok_or(Error::InvalidArgument("range".into()))?;
        let mut slice = bytes
            .get(offset as usize..end as usize)
            .ok_or(Error::InvalidArgument("range".into()))?;
        if self.truncate_last_byte.load(Ordering::Relaxed) && !slice.is_empty() {
            slice = &slice[..slice.len() - 1];
        }
        output.write_all(slice)?;
        Ok(())
    }

    fn delete_object(
        &self,
        _dataset: DatasetId,
        _key: &str,
        _condition: ObjectCondition,
    ) -> Result<()> {
        Err(Error::NotFound)
    }

    fn list_objects(
        &self,
        _dataset: DatasetId,
        _prefix: &str,
        _after: Option<&str>,
        _limit: usize,
    ) -> Result<ObjectPage> {
        Err(Error::NotFound)
    }

    fn rename_object(&self, _dataset: DatasetId, _source: &str, _destination: &str) -> Result<()> {
        Err(Error::NotFound)
    }
}

fn deterministic_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn setup_parts_state(
    _dir: &std::path::Path,
    tables: PlatformTableClient,
    parts: Arc<CountingPartsStore>,
) -> Arc<crate::server::State> {
    let persistent = PersistentState {
        tables,
        parts: parts.clone(),
    };
    let cfg = Config::new(
        persistent,
        crate::test_support::StaticBucketDirectory::empty(),
    );
    Gateway::build(parts, cfg, true).unwrap().state
}

fn register_part(
    tables: &PlatformTableClient,
    parts: &CountingPartsStore,
    upload: &str,
    dataset: u64,
    number: i32,
    data_id: &str,
    bytes: Vec<u8>,
) -> CompletedPart {
    let etag = model::hex::encode(&Md5::digest(&bytes));
    let len = bytes.len() as u64;
    parts.insert_part(DatasetId(dataset), &data_key(upload, data_id), bytes);
    let record = PartRecord {
        dataset,
        part: StoredPart {
            version: 1,
            number,
            data: data_id.to_owned(),
            bytes: len,
            etag: etag.clone(),
            modified: 1_700_000_000,
            checksums: BTreeMap::new(),
        },
        refunded: RefundProgress::default(),
    };
    let tid = tables.ensure_table(&s3_parts_spec()).unwrap();
    let (item, _) = build_part_item(upload, &record, 1_800_000_000).unwrap();
    tables
        .tables()
        .put_item(&PutItemReq {
            table_id: tid,
            item,
            condition: None,
            return_values: ReturnValues::None,
        })
        .unwrap();
    CompletedPart {
        part_number: Some(number),
        e_tag: Some(ETag::Strong(etag)),
        ..Default::default()
    }
}

#[test]
fn five_mib_part_uses_at_most_three_get_range_rpcs_with_exact_bytes_and_md5() {
    let dir = tempfile::tempdir().unwrap();
    let tables = mem_tables();
    let parts = Arc::new(CountingPartsStore::new());
    let state = setup_parts_state(dir.path(), tables.clone(), parts.clone());

    let expected = deterministic_bytes(5 * 1024 * 1024, 0x5eed_1234_5678_9abc);
    let expected_md5 = model::hex::encode(&Md5::digest(&expected));
    let completed = register_part(
        &tables,
        &parts,
        "upload-5m",
        7,
        1,
        "00000000000000000000000000000001",
        expected.clone(),
    );

    let mut reader = PartsReader::new(state, "upload-5m".into(), 7, Arc::new(vec![completed]));
    let mut output = Vec::with_capacity(expected.len());
    let mut caller_buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut caller_buf).unwrap();
        if n == 0 {
            break;
        }
        output.extend_from_slice(&caller_buf[..n]);
    }

    assert_eq!(output.len(), expected.len());
    assert_eq!(output, expected);
    assert_eq!(model::hex::encode(&Md5::digest(&output)), expected_md5);
    assert!(
        parts.get_range_calls.load(Ordering::SeqCst) <= 3,
        "expected <= 3 get_range RPCs for 5 MiB part, got {}",
        parts.get_range_calls.load(Ordering::SeqCst)
    );
    assert_eq!(parts.get_range_calls.load(Ordering::SeqCst), 3);
    assert_eq!(
        parts.max_requested_range.load(Ordering::SeqCst),
        PARTS_READ_CHUNK_BYTES as u64
    );
    assert!(reader.buffer.capacity() <= PARTS_READ_CHUNK_BYTES);
}

#[test]
fn multi_part_reuses_buffer_and_detects_md5_corruption_and_truncation() {
    let dir = tempfile::tempdir().unwrap();
    let tables = mem_tables();
    let parts = Arc::new(CountingPartsStore::new());
    let state = setup_parts_state(dir.path(), tables.clone(), parts.clone());

    let p1 = deterministic_bytes(3 * 1024 * 1024, 11);
    let p2 = Vec::new();
    let p3 = deterministic_bytes(1_500_000, 33);
    const P1: &str = "00000000000000000000000000000011";
    const P2: &str = "00000000000000000000000000000022";
    const P3: &str = "00000000000000000000000000000033";
    let c1 = register_part(&tables, &parts, "upload-mp", 9, 1, P1, p1.clone());
    let c2 = register_part(&tables, &parts, "upload-mp", 9, 2, P2, p2);
    let c3 = register_part(&tables, &parts, "upload-mp", 9, 3, P3, p3.clone());
    let selected = Arc::new(vec![c1, c2, c3]);

    // Read with an unaligned 13 KiB caller buffer across 3 parts (including an empty part).
    let mut reader = PartsReader::new(state.clone(), "upload-mp".into(), 9, selected.clone());
    let mut assembled = Vec::new();
    let mut chunk = [0u8; 13 * 1024];
    loop {
        let n = reader.read(&mut chunk).unwrap();
        if n == 0 {
            break;
        }
        assembled.extend_from_slice(&chunk[..n]);
    }
    let mut expected = p1;
    expected.extend_from_slice(&p3);
    assert_eq!(assembled, expected);
    // 3 MiB -> 2 RPCs (2 MiB + 1 MiB), 0 B -> 0 RPCs, 1.5 MiB -> 1 RPC = 3 total.
    assert_eq!(parts.get_range_calls.load(Ordering::SeqCst), 3);
    assert!(reader.buffer.capacity() <= PARTS_READ_CHUNK_BYTES);

    // Corrupted final byte in part 3 fails MD5 verification before emitting corrupted tail.
    parts.flip_last_byte(DatasetId(9), &data_key("upload-mp", P3));
    let mut corrupt_reader =
        PartsReader::new(state.clone(), "upload-mp".into(), 9, selected.clone());
    let mut sink = Vec::new();
    let err = corrupt_reader.read_to_end(&mut sink).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    assert_eq!(sink.len(), 3 * 1024 * 1024);

    // Truncated get_range returns UnexpectedEof.
    parts.flip_last_byte(DatasetId(9), &data_key("upload-mp", P3));
    parts.truncate_last_byte.store(true, Ordering::Relaxed);
    let mut trunc_reader = PartsReader::new(state, "upload-mp".into(), 9, selected);
    let mut sink = Vec::new();
    let err = trunc_reader.read_to_end(&mut sink).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
}
