#![allow(clippy::unwrap_used)]
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{Cursor, Read, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

use contracts::{
    BlobPort, MAX_OBJECT_BATCH, ObjectService,
    branch::{AsOfPoint, BranchId, BranchSelector},
};
use filesystem::FileSystem;
use metadata::MetadataStore;
use model::{
    ChunkId, DatasetId, Error, ObjectCondition, ObjectInfo, ObjectPage, ObjectReference,
    OperationDecision, OperationId, PreparedReceipt, Result,
};
use objects::{
    BranchedObjectService, FileObjects, ObjectBranchStore, ObjectBranchView, ScopedBranchObjects,
    decode_branch_object_key, encode_branch_object_key,
};

#[derive(Default)]
struct MemBlob {
    data: Mutex<BTreeMap<(u64, u128), Vec<u8>>>,
}

impl BlobPort for MemBlob {
    fn prepare(
        &self,
        dataset: DatasetId,
        operation: OperationId,
        input: &mut dyn std::io::Read,
    ) -> Result<PreparedReceipt> {
        let mut buf = Vec::new();
        input.read_to_end(&mut buf)?;
        let content_hash = ChunkId::from_bytes(&buf);
        let logical_bytes = buf.len() as u64;
        self.data
            .lock()
            .unwrap()
            .insert((dataset.0, operation.0), buf);
        Ok(PreparedReceipt {
            dataset_id: dataset,
            operation_id: operation,
            content_hash,
            logical_bytes,
        })
    }

    fn read_range(
        &self,
        receipt: &PreparedReceipt,
        offset: u64,
        length: u64,
        output: &mut dyn std::io::Write,
    ) -> Result<()> {
        let guard = self.data.lock().unwrap();
        let buf = guard
            .get(&(receipt.dataset_id.0, receipt.operation_id.0))
            .ok_or(Error::NotFound)?;
        let start = offset as usize;
        let end = start + length as usize;
        output.write_all(&buf[start..end])?;
        Ok(())
    }

    fn apply_decision(&self, _decision: &OperationDecision) -> Result<()> {
        Ok(())
    }
}

type HistTagMap = Mutex<BTreeMap<(Vec<u8>, u64), Option<Vec<u8>>>>;

/// Minimal `volume::Store`-backed [`ObjectBranchStore`] using Wave 1's `\x82br/<id>\0` layout
/// and `\x82branch_ts/` + `\x82branch_hist/` time-travel pre-images.
struct StoreBranchAdapter {
    store: Arc<volume::Store>,
    /// Tracks timestamp_ms -> generation for `resolve_as_of` in unit tests.
    ts_gens: Mutex<BTreeMap<u64, u64>>,
    hist_tag: HistTagMap,
}

impl StoreBranchAdapter {
    fn new(store: Arc<volume::Store>) -> Self {
        Self {
            store,
            ts_gens: Mutex::new(BTreeMap::new()),
            hist_tag: Mutex::new(BTreeMap::new()),
        }
    }

    fn record_ts(&self, ts_ms: u64) -> Result<u64> {
        let gen_num = self.store.generation()?;
        self.ts_gens.lock().unwrap().insert(ts_ms, gen_num);
        Ok(gen_num)
    }

    fn record_hist(&self, key: &[u8], gen_num: u64, val: Option<&[u8]>) {
        self.hist_tag
            .lock()
            .unwrap()
            .insert((key.to_vec(), gen_num), val.map(<[u8]>::to_vec));
    }
}

struct StoreBranchView {
    store: Arc<volume::Store>,
    branch_id: BranchId,
    as_of_gen: u64,
    hist: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl StoreBranchView {
    fn overlay_prefix(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(4 + self.branch_id.as_bytes().len() + 1);
        p.extend_from_slice(b"\x82br/");
        p.extend_from_slice(self.branch_id.as_bytes());
        p.push(0);
        p
    }

    fn overlay_key(&self, key: &[u8]) -> Vec<u8> {
        let mut k = self.overlay_prefix();
        k.extend_from_slice(key);
        k
    }
}

impl ObjectBranchView for StoreBranchView {
    fn branch_id(&self) -> &BranchId {
        &self.branch_id
    }

    fn as_of_generation(&self) -> u64 {
        self.as_of_gen
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let snap = self.store.snapshot()?;
        if !self.branch_id.is_main() {
            let okey = self.overlay_key(key);
            if let Some(raw) = snap.get(&okey)? {
                return match raw.as_slice().split_first() {
                    Some((&0x00, _)) => Ok(None),
                    Some((&0x01, rest)) => Ok(Some(rest.to_vec())),
                    _ => Err(Error::Corruption("invalid overlay entry".into())),
                };
            }
        }
        if let Some(val) = self.hist.get(key) {
            return Ok(val.clone());
        }
        Ok(snap.get(key)?.map(|v| v.as_slice().to_vec()))
    }

    fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        if self.branch_id.is_main() {
            return Err(Error::InvalidArgument("cannot write overlay on main"));
        }
        let okey = self.overlay_key(key);
        let mut encoded = Vec::with_capacity(1 + value.len());
        encoded.push(0x01);
        encoded.extend_from_slice(value);
        self.store
            .transaction_wait(std::time::Duration::from_secs(2), |tx| {
                tx.put(&okey, &encoded)?;
                Ok(())
            })
    }

    fn put_receipt(&self, key: &[u8], receipt: &PreparedReceipt, app_meta: &[u8]) -> Result<()> {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"\x82BR_RCPT\0");
        buf.extend_from_slice(&receipt.dataset_id.0.to_be_bytes());
        buf.extend_from_slice(&receipt.operation_id.0.to_be_bytes());
        buf.extend_from_slice(&receipt.content_hash.0);
        buf.extend_from_slice(&receipt.logical_bytes.to_be_bytes());
        buf.extend_from_slice(app_meta);
        self.put(key, &buf)
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        if self.branch_id.is_main() {
            return Err(Error::InvalidArgument("cannot write overlay on main"));
        }
        let okey = self.overlay_key(key);
        self.store
            .transaction_wait(std::time::Duration::from_secs(2), |tx| {
                tx.put(&okey, &[0x00])?;
                Ok(())
            })
    }

    fn scan_prefix(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        if self.branch_id.is_main() {
            return Ok(Vec::new());
        }
        let snap = self.store.snapshot()?;
        let bp = self.overlay_prefix();
        let mut scan_p = bp.clone();
        scan_p.extend_from_slice(prefix);
        let after_k = after.map(|a| self.overlay_key(a));
        let page = snap.scan_prefix(&scan_p, after_k.as_deref(), limit.min(128))?;
        let mut out = Vec::new();
        for (k, v) in &page.entries {
            if let Some(uk) = k.strip_prefix(bp.as_slice())
                && let Some((&0x01, rest)) = v.as_slice().split_first()
            {
                out.push((uk.to_vec(), rest.to_vec()));
            }
        }
        Ok(out)
    }
}

impl ObjectBranchStore for StoreBranchAdapter {
    fn open_view(
        &self,
        branch_id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<Arc<dyn ObjectBranchView>> {
        let as_of_gen = match as_of {
            Some(point) => self.resolve_as_of(point)?,
            None => self.store.generation()?,
        };
        let mut hist = BTreeMap::new();
        for ((k, wgen), val) in self.hist_tag.lock().unwrap().iter() {
            if *wgen > as_of_gen && !hist.contains_key(k) {
                hist.insert(k.clone(), val.clone());
            }
        }
        Ok(Arc::new(StoreBranchView {
            store: Arc::clone(&self.store),
            branch_id: branch_id.clone(),
            as_of_gen,
            hist,
        }))
    }

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        match as_of {
            AsOfPoint::Latest => self.store.generation(),
            AsOfPoint::Generation(g) => Ok(g),
            AsOfPoint::TimestampMs(ts) => self
                .ts_gens
                .lock()
                .unwrap()
                .range(..=ts)
                .next_back()
                .map(|(_, &g)| g)
                .ok_or(Error::NotFound),
        }
    }
}

const DATASET: DatasetId = DatasetId(2);

fn open_file_objects(
    img: &std::path::Path,
    create: bool,
    blob: Arc<MemBlob>,
) -> (
    Arc<volume::Store>,
    Arc<StoreBranchAdapter>,
    Arc<FileObjects<MetadataStore, MemBlob>>,
) {
    let group = if create {
        volume::device::Group::create_image(img, 64 << 20).unwrap()
    } else {
        volume::device::Group::open(std::slice::from_ref(&img.to_path_buf())).unwrap()
    };
    let store = Arc::new(volume::Store::new(group, volume::Limits::default()).unwrap());
    let adapter = Arc::new(StoreBranchAdapter::new(Arc::clone(&store)));
    let meta_db = kv::Database::raw(Arc::clone(&store), b"metadata").unwrap();
    let fs_db = kv::Database::raw(Arc::clone(&store), b"filesystem").unwrap();
    let metadata = Arc::new(if create {
        MetadataStore::initialize(meta_db).unwrap()
    } else {
        MetadataStore::open_database(meta_db).unwrap()
    });
    let fs = if create {
        FileSystem::initialize(fs_db, DATASET, metadata, blob).unwrap()
    } else {
        FileSystem::open_database(fs_db, DATASET, metadata, blob).unwrap()
    };
    let fo = Arc::new(
        FileObjects::new(Arc::new(fs))
            .unwrap()
            .with_branch_store(Arc::clone(&adapter) as Arc<dyn ObjectBranchStore>),
    );
    (store, adapter, fo)
}

fn read_all(svc: &dyn ObjectService, key: &str) -> Result<Vec<u8>> {
    let info = svc.head_object(DATASET, key)?;
    let mut out = Vec::new();
    svc.get_range(&info, 0, info.size, &mut out)?;
    Ok(out)
}

#[test]
fn branch_envelope_roundtrip_and_validation() {
    let sel = BranchSelector {
        branch_name: Some("exp/v1".into()),
        as_of_ms: Some(1_700_000_000_000),
    };
    let encoded = encode_branch_object_key(&sel, "dir/file.txt").unwrap();
    let (decoded, key) = decode_branch_object_key(&encoded).unwrap().unwrap();
    assert_eq!(decoded, sel);
    assert_eq!(key, "dir/file.txt");

    assert!(decode_branch_object_key("plain/key.txt").unwrap().is_none());
    assert!(
        encode_branch_object_key(
            &BranchSelector {
                branch_name: Some("../escape".into()),
                as_of_ms: None
            },
            "a"
        )
        .is_err()
    );
    assert!(decode_branch_object_key("\x1ebr\x1e../bad\x1e\x1ea").is_err());
    assert!(decode_branch_object_key("\x1ebr\x1efeat\x1enonnum\x1ea").is_err());
}

#[test]
fn objects_branch_isolation_delete_masking_and_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("obj-branch.img");
    let feat_a = BranchSelector {
        branch_name: Some("feat/a".into()),
        as_of_ms: None,
    };
    let feat_b = BranchSelector {
        branch_name: Some("feat/b".into()),
        as_of_ms: None,
    };
    let main_sel = BranchSelector::default();

    let blob = Arc::new(MemBlob::default());
    {
        let (_store, _adapter, fo) = open_file_objects(&img, true, Arc::clone(&blob));

        // 0ns main fast-path writes
        fo.put_object_branch(
            DATASET,
            "shared.txt",
            &mut Cursor::new(b"main-v1"),
            ObjectCondition::Any,
            b"meta-main",
            None,
        )
        .unwrap();
        fo.put_object_branch(
            DATASET,
            "to-delete.txt",
            &mut Cursor::new(b"keep-on-main"),
            ObjectCondition::Any,
            b"",
            Some(&main_sel),
        )
        .unwrap();

        // Feature branch A writes & deletes
        fo.put_object_branch(
            DATASET,
            "shared.txt",
            &mut Cursor::new(b"feat-a-v1"),
            ObjectCondition::Any,
            b"meta-a",
            Some(&feat_a),
        )
        .unwrap();
        fo.put_object_branch(
            DATASET,
            "only-a.txt",
            &mut Cursor::new(b"secret-a"),
            ObjectCondition::Any,
            b"",
            Some(&feat_a),
        )
        .unwrap();
        fo.delete_object_branch(
            DATASET,
            "to-delete.txt",
            ObjectCondition::Any,
            Some(&feat_a),
        )
        .unwrap();

        // Main must remain untouched!
        assert_eq!(read_all(fo.as_ref(), "shared.txt").unwrap(), b"main-v1");
        assert_eq!(
            read_all(fo.as_ref(), "to-delete.txt").unwrap(),
            b"keep-on-main"
        );
        assert!(matches!(
            fo.head_object(DATASET, "only-a.txt"),
            Err(Error::NotFound)
        ));

        // Feature branch B sees main baseline and never sees A's changes.
        let mut buf = Vec::new();
        let info_b = fo
            .head_object_branch(DATASET, "shared.txt", Some(&feat_b))
            .unwrap();
        fo.get_range_branch(&info_b, 0, info_b.size, &mut buf, Some(&feat_b))
            .unwrap();
        assert_eq!(buf, b"main-v1");
        assert!(matches!(
            fo.head_object_branch(DATASET, "only-a.txt", Some(&feat_b)),
            Err(Error::NotFound)
        ));

        // Feature branch A sees its overrides and masked delete in both head and listing.
        let info_a = fo
            .head_object_branch(DATASET, "shared.txt", Some(&feat_a))
            .unwrap();
        assert_eq!(info_a.application_metadata, b"meta-a");
        let mut buf_a = Vec::new();
        fo.get_range_branch(&info_a, 0, info_a.size, &mut buf_a, Some(&feat_a))
            .unwrap();
        assert_eq!(buf_a, b"feat-a-v1");
        assert!(matches!(
            fo.head_object_branch(DATASET, "to-delete.txt", Some(&feat_a)),
            Err(Error::NotFound)
        ));

        let list_main = fo.list_objects_branch(DATASET, "", None, 16, None).unwrap();
        let main_keys: Vec<_> = list_main.objects.iter().map(|o| o.key.as_str()).collect();
        assert_eq!(main_keys, vec!["shared.txt", "to-delete.txt"]);

        let list_a = fo
            .list_objects_branch(DATASET, "", None, 16, Some(&feat_a))
            .unwrap();
        let a_keys: Vec<_> = list_a.objects.iter().map(|o| o.key.as_str()).collect();
        assert_eq!(a_keys, vec!["only-a.txt", "shared.txt"]);
    }

    // Reopen store and verify branch overlay durability.
    let (_store, _adapter, fo) = open_file_objects(&img, false, blob);
    assert_eq!(read_all(fo.as_ref(), "shared.txt").unwrap(), b"main-v1");
    let info_a = fo
        .head_object_branch(DATASET, "shared.txt", Some(&feat_a))
        .unwrap();
    let mut buf_a = Vec::new();
    fo.get_range_branch(&info_a, 0, info_a.size, &mut buf_a, Some(&feat_a))
        .unwrap();
    assert_eq!(buf_a, b"feat-a-v1");
    assert!(matches!(
        fo.head_object_branch(DATASET, "to-delete.txt", Some(&feat_a)),
        Err(Error::NotFound)
    ));
}

#[test]
fn objects_as_of_time_travel_and_read_only_guard() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("obj-asof.img");
    let (_store, adapter, fo) = open_file_objects(&img, true, Arc::new(MemBlob::default()));

    let branched = Arc::new(objects::BranchedObjectService::new(
        fo.clone() as Arc<dyn ObjectService>,
        adapter.clone(),
    ));
    let feat = BranchSelector {
        branch_name: Some("exp/tt".into()),
        as_of_ms: None,
    };

    let t1 = 1_000u64;
    let obj_key = {
        let mut k = Vec::from(b"\x82obj/");
        k.extend_from_slice(&DATASET.0.to_be_bytes());
        k.push(b'/');
        k.extend_from_slice(b"doc.txt");
        k
    };
    fo.put_object(
        DATASET,
        "doc.txt",
        &mut Cursor::new(b"v1-main"),
        ObjectCondition::Any,
        b"",
    )
    .unwrap();
    let gen_t1 = adapter.record_ts(t1).unwrap();

    // Simulate main overwrite at t2 recording a historical pre-image for t1.
    let v1_encoded = {
        let mut out = Vec::new();
        out.extend_from_slice(b"\x82BROBJ1\0");
        out.push(1);
        out.extend_from_slice(&7u64.to_be_bytes());
        out.push(0);
        out.extend_from_slice(&0u64.to_be_bytes());
        let h = ChunkId::from_bytes(b"v1-main");
        out.push(1);
        out.extend_from_slice(&h.0);
        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(&7u32.to_be_bytes());
        out.extend_from_slice(b"v1-main");
        out
    };
    fo.put_object(
        DATASET,
        "doc.txt",
        &mut Cursor::new(b"v2-main"),
        ObjectCondition::Any,
        b"",
    )
    .unwrap();
    adapter.record_hist(&obj_key, gen_t1 + 1, Some(&v1_encoded));

    // Historical as_of read returns v1-main even though main now holds v2-main!
    let as_of_sel = BranchSelector {
        branch_name: Some("exp/tt".into()),
        as_of_ms: Some(1_000),
    };
    let scoped_hist: ScopedBranchObjects = branched.scoped(as_of_sel.clone());
    assert_eq!(read_all(&scoped_hist, "doc.txt").unwrap(), b"v1-main");

    // Mutating an as_of view is strictly rejected.
    let write_err = scoped_hist.put_object(
        DATASET,
        "doc.txt",
        &mut Cursor::new(b"mutate"),
        ObjectCondition::Any,
        b"",
    );
    assert!(matches!(write_err, Err(Error::InvalidArgument(_))));

    // Latest feature branch sees main's current value (when not overridden), and isolates writes.
    let scoped_live = branched.scoped(feat);
    scoped_live
        .put_object(
            DATASET,
            "doc.txt",
            &mut Cursor::new(b"v3-branch"),
            ObjectCondition::Any,
            b"",
        )
        .unwrap();
    assert_eq!(read_all(&scoped_live, "doc.txt").unwrap(), b"v3-branch");
    assert_eq!(read_all(fo.as_ref(), "doc.txt").unwrap(), b"v2-main");
    let _ = ObjectReference::File(model::FileReference {
        export_id: [0; 16],
        inode: 1,
        generation: 1,
        change: 1,
    });
}

#[derive(Default)]
struct ScanMetrics {
    overlay_calls: AtomicUsize,
    overlay_rows: AtomicUsize,
    overlay_max_limit: AtomicUsize,
    base_calls: AtomicUsize,
    base_max_limit: AtomicUsize,
}

impl ScanMetrics {
    fn reset(&self) {
        self.overlay_calls.store(0, Ordering::Relaxed);
        self.overlay_rows.store(0, Ordering::Relaxed);
        self.overlay_max_limit.store(0, Ordering::Relaxed);
        self.base_calls.store(0, Ordering::Relaxed);
        self.base_max_limit.store(0, Ordering::Relaxed);
    }
}

struct CountingBranchView {
    inner: Arc<dyn ObjectBranchView>,
    metrics: Arc<ScanMetrics>,
    cap_per_scan: Option<usize>,
}

impl ObjectBranchView for CountingBranchView {
    fn branch_id(&self) -> &BranchId {
        self.inner.branch_id()
    }

    fn as_of_generation(&self) -> u64 {
        self.inner.as_of_generation()
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.inner.get(key)
    }

    fn put(&self, key: &[u8], value: &[u8]) -> Result<()> {
        self.inner.put(key, value)
    }

    fn put_receipt(&self, key: &[u8], receipt: &PreparedReceipt, app_meta: &[u8]) -> Result<()> {
        self.inner.put_receipt(key, receipt, app_meta)
    }

    fn delete(&self, key: &[u8]) -> Result<()> {
        self.inner.delete(key)
    }

    fn scan_prefix(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        self.metrics.overlay_calls.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .overlay_max_limit
            .fetch_max(limit, Ordering::Relaxed);
        let effective = self.cap_per_scan.map_or(limit, |cap| limit.min(cap));
        let rows = self.inner.scan_prefix(prefix, after, effective)?;
        self.metrics
            .overlay_rows
            .fetch_add(rows.len(), Ordering::Relaxed);
        Ok(rows)
    }
}

struct CountingBranchStore {
    inner: Arc<dyn ObjectBranchStore>,
    metrics: Arc<ScanMetrics>,
    cap_per_scan: Option<usize>,
}

impl ObjectBranchStore for CountingBranchStore {
    fn open_view(
        &self,
        branch_id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<Arc<dyn ObjectBranchView>> {
        let view = self.inner.open_view(branch_id, as_of)?;
        Ok(Arc::new(CountingBranchView {
            inner: view,
            metrics: Arc::clone(&self.metrics),
            cap_per_scan: self.cap_per_scan,
        }))
    }

    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        self.inner.resolve_as_of(as_of)
    }
}

struct CountingObjectService {
    inner: Arc<dyn ObjectService>,
    metrics: Arc<ScanMetrics>,
}

impl ObjectService for CountingObjectService {
    fn head_object(&self, dataset: DatasetId, key: &str) -> Result<ObjectInfo> {
        self.inner.head_object(dataset, key)
    }

    fn put_object(
        &self,
        dataset: DatasetId,
        key: &str,
        input: &mut dyn Read,
        condition: ObjectCondition,
        application_metadata: &[u8],
    ) -> Result<ObjectInfo> {
        self.inner
            .put_object(dataset, key, input, condition, application_metadata)
    }

    fn get_range(
        &self,
        object: &ObjectInfo,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> Result<()> {
        self.inner.get_range(object, offset, length, output)
    }

    fn delete_object(
        &self,
        dataset: DatasetId,
        key: &str,
        condition: ObjectCondition,
    ) -> Result<()> {
        self.inner.delete_object(dataset, key, condition)
    }

    fn list_objects(
        &self,
        dataset: DatasetId,
        prefix: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<ObjectPage> {
        self.metrics.base_calls.fetch_add(1, Ordering::Relaxed);
        self.metrics
            .base_max_limit
            .fetch_max(limit, Ordering::Relaxed);
        self.inner.list_objects(dataset, prefix, after, limit)
    }

    fn rename_object(&self, dataset: DatasetId, source: &str, destination: &str) -> Result<()> {
        self.inner.rename_object(dataset, source, destination)
    }
}

fn assert_paginated_parity(
    svc: &BranchedObjectService,
    prefix: &str,
    limit: usize,
    selector: &BranchSelector,
    expected: &BTreeMap<String, (Vec<u8>, u64)>,
) {
    let mut cursor: Option<String> = None;
    let mut seen = BTreeSet::new();
    let mut observed = BTreeMap::new();
    let mut prev_key: Option<String> = None;

    loop {
        let page = svc
            .list_objects_branch(DATASET, prefix, cursor.as_deref(), limit, Some(selector))
            .unwrap();
        assert!(page.objects.len() <= limit);

        for obj in &page.objects {
            assert!(obj.key.starts_with(prefix));
            if let Some(prev) = &prev_key {
                assert!(prev < &obj.key, "out-of-order key {prev} -> {}", obj.key);
            }
            assert!(seen.insert(obj.key.clone()), "duplicate key {}", obj.key);
            assert!(
                expected.contains_key(&obj.key),
                "unexpected/tombstoned key {}",
                obj.key
            );
            observed.insert(
                obj.key.clone(),
                (obj.application_metadata.clone(), obj.size),
            );
            prev_key = Some(obj.key.clone());
        }

        let truncated = page.next_cursor.is_some();
        let more_remaining = observed.len() < expected.len();
        assert_eq!(truncated, more_remaining);

        if truncated {
            assert_eq!(page.objects.len(), limit);
            assert_eq!(
                page.next_cursor.as_deref(),
                page.objects.last().map(|o| o.key.as_str())
            );
            cursor = page.next_cursor;
        } else {
            assert!(page.next_cursor.is_none());
            break;
        }
    }

    assert_eq!(&observed, expected);
}

#[test]
fn list_objects_branch_paginates_large_mixed_overlay_and_streams_bounded() {
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("obj-list-merge.img");
    let (_store, adapter, fo) = open_file_objects(&img, true, Arc::new(MemBlob::default()));
    let feat = BranchSelector {
        branch_name: Some("feat/large-list".into()),
        as_of_ms: None,
    };

    // Outside prefix to verify prefix isolation.
    fo.put_object_branch(
        DATASET,
        "other/base.txt",
        &mut Cursor::new(b"other-base"),
        ObjectCondition::Any,
        b"other",
        None,
    )
    .unwrap();
    fo.put_object_branch(
        DATASET,
        "other/branch.txt",
        &mut Cursor::new(b"other-branch"),
        ObjectCondition::Any,
        b"other",
        Some(&feat),
    )
    .unwrap();

    // Populate > 300 entries combining base objects, branch overwrites,
    // branch-only keys, and branch tombstones deleting base keys.
    let mut expected: BTreeMap<String, (Vec<u8>, u64)> = BTreeMap::new();
    for i in 0..420usize {
        let key = format!("mix/k-{i:04}");
        if i % 3 != 0 {
            let body = format!("main-body-{i:04}");
            fo.put_object_branch(
                DATASET,
                &key,
                &mut Cursor::new(body.as_bytes()),
                ObjectCondition::Any,
                b"base",
                None,
            )
            .unwrap();
            expected.insert(key.clone(), (b"base".to_vec(), body.len() as u64));
        }

        if i % 3 == 0 {
            let body = format!("branch-only-{i:04}");
            fo.put_object_branch(
                DATASET,
                &key,
                &mut Cursor::new(body.as_bytes()),
                ObjectCondition::Any,
                b"new",
                Some(&feat),
            )
            .unwrap();
            expected.insert(key, (b"new".to_vec(), body.len() as u64));
        } else if i % 6 == 1 {
            let body = format!("branch-overwrite-payload-{i:04}");
            fo.put_object_branch(
                DATASET,
                &key,
                &mut Cursor::new(body.as_bytes()),
                ObjectCondition::Any,
                b"ovr",
                Some(&feat),
            )
            .unwrap();
            expected.insert(key, (b"ovr".to_vec(), body.len() as u64));
        } else if i % 6 == 4 {
            fo.delete_object_branch(DATASET, &key, ObjectCondition::Any, Some(&feat))
                .unwrap();
            expected.remove(&key);
        }
    }

    // Add tombstones for keys absent from base, including trailing tombstones past live keys.
    for i in 9000..9012usize {
        let key = format!("mix/k-{i:04}");
        fo.delete_object_branch(DATASET, &key, ObjectCondition::Any, Some(&feat))
            .unwrap();
    }
    assert!(expected.len() > 300);

    let metrics = Arc::new(ScanMetrics::default());
    let counted = BranchedObjectService::new(
        Arc::new(CountingObjectService {
            inner: fo.clone() as Arc<dyn ObjectService>,
            metrics: Arc::clone(&metrics),
        }),
        Arc::new(CountingBranchStore {
            inner: adapter.clone() as Arc<dyn ObjectBranchStore>,
            metrics: Arc::clone(&metrics),
            cap_per_scan: None,
        }),
    );

    // A single small page must stay O(limit) instead of scanning all 350+ overlay entries.
    metrics.reset();
    let first_page = counted
        .list_objects_branch(DATASET, "mix/", None, 10, Some(&feat))
        .unwrap();
    assert_eq!(first_page.objects.len(), 10);
    assert!(first_page.next_cursor.is_some());
    assert_eq!(metrics.overlay_calls.load(Ordering::Relaxed), 1);
    assert!(metrics.overlay_rows.load(Ordering::Relaxed) <= 16);
    assert!(metrics.base_max_limit.load(Ordering::Relaxed) <= MAX_OBJECT_BATCH);

    // Full pagination parity across small and max-batch page sizes.
    assert_paginated_parity(&counted, "mix/", 13, &feat, &expected);
    assert_paginated_parity(&counted, "mix/", MAX_OBJECT_BATCH, &feat, &expected);

    // Even if an ObjectBranchView caps individual scan_prefix calls smaller than page_limit,
    // pagination must continue seamlessly without premature truncation.
    let short_capped = BranchedObjectService::new(
        fo.clone() as Arc<dyn ObjectService>,
        Arc::new(CountingBranchStore {
            inner: adapter as Arc<dyn ObjectBranchStore>,
            metrics: Arc::clone(&metrics),
            cap_per_scan: Some(7),
        }),
    );
    assert_paginated_parity(&short_capped, "mix/", 13, &feat, &expected);

    // Exact page boundary with trailing tombstones must report truncated = false.
    let mut edge_expected = BTreeMap::new();
    for i in 0..10usize {
        let key = format!("edge/k-{i:02}");
        fo.put_object_branch(
            DATASET,
            &key,
            &mut Cursor::new(b"v"),
            ObjectCondition::Any,
            b"edge",
            Some(&feat),
        )
        .unwrap();
        edge_expected.insert(key, (b"edge".to_vec(), 1));
    }
    for i in 10..15usize {
        let key = format!("edge/k-{i:02}");
        fo.put_object_branch(
            DATASET,
            &key,
            &mut Cursor::new(b"base"),
            ObjectCondition::Any,
            b"base",
            None,
        )
        .unwrap();
        fo.delete_object_branch(DATASET, &key, ObjectCondition::Any, Some(&feat))
            .unwrap();
    }
    let exact_page = counted
        .list_objects_branch(DATASET, "edge/", None, 10, Some(&feat))
        .unwrap();
    assert_eq!(exact_page.objects.len(), 10);
    assert!(exact_page.next_cursor.is_none());
    assert_paginated_parity(&counted, "edge/", 10, &feat, &edge_expected);
}
