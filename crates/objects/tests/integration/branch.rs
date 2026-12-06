#![allow(clippy::disallowed_types)]
use super::*;
use contracts::branch::{AsOfPoint, BranchId, BranchSelector};
use objects::{
    BranchedObjectService, FileObjects, ObjectBranchStore, ObjectBranchView,
    decode_branch_object_key, encode_branch_object_key,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Cursor,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

type HistMap = BTreeMap<(Vec<u8>, u64), Option<Vec<u8>>>;

struct BranchStore {
    store: Arc<volume::Store>,
    ts: Mutex<BTreeMap<u64, u64>>,
    hist: Mutex<HistMap>,
    scans: Arc<AtomicUsize>,
    rows: Arc<AtomicUsize>,
    cap: AtomicUsize,
}

impl BranchStore {
    fn new(store: Arc<volume::Store>) -> Self {
        Self {
            store,
            ts: Mutex::default(),
            hist: Mutex::default(),
            scans: Arc::default(),
            rows: Arc::default(),
            cap: AtomicUsize::new(0),
        }
    }
}

struct BranchView {
    store: Arc<volume::Store>,
    id: BranchId,
    as_of: u64,
    hist: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    scans: Arc<AtomicUsize>,
    rows: Arc<AtomicUsize>,
    cap: usize,
}

impl BranchView {
    fn pfx(&self) -> Vec<u8> {
        [b"\x82br/".as_slice(), self.id.as_bytes(), &[0]].concat()
    }
    fn okey(&self, k: &[u8]) -> Vec<u8> {
        [self.pfx().as_slice(), k].concat()
    }
}

impl ObjectBranchView for BranchView {
    fn branch_id(&self) -> &BranchId {
        &self.id
    }
    fn as_of_generation(&self) -> u64 {
        self.as_of
    }
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let snap = self.store.snapshot()?;
        if !self.id.is_main()
            && let Some(raw) = snap.get(&self.okey(key))?
        {
            return match raw.as_slice().split_first() {
                Some((&0, _)) => Ok(None),
                Some((&1, rest)) => Ok(Some(rest.to_vec())),
                _ => Err(Error::Corruption("overlay".into())),
            };
        }
        if let Some(v) = self.hist.get(key) {
            return Ok(v.clone());
        }
        Ok(snap.get(key)?.map(|v| v.as_slice().to_vec()))
    }
    fn put(&self, key: &[u8], val: &[u8]) -> Result<()> {
        if self.id.is_main() {
            return Err(Error::InvalidArgument("main write".into()));
        }
        let (ok, enc) = (self.okey(key), [&[1u8], val].concat());
        self.store
            .transaction_wait(Duration::from_secs(2), |tx| tx.put(&ok, &enc))
    }
    fn put_receipt(&self, key: &[u8], r: &PreparedReceipt, meta: &[u8]) -> Result<()> {
        let b = [
            b"\x82BR_RCPT\0".as_slice(),
            &r.dataset_id.0.to_be_bytes(),
            &r.operation_id.0.to_be_bytes(),
            &r.content_hash.0,
            &r.logical_bytes.to_be_bytes(),
            meta,
        ]
        .concat();
        self.put(key, &b)
    }
    fn delete(&self, key: &[u8]) -> Result<()> {
        if self.id.is_main() {
            return Err(Error::InvalidArgument("main delete".into()));
        }
        let ok = self.okey(key);
        self.store
            .transaction_wait(Duration::from_secs(2), |tx| tx.put(&ok, &[0]))
    }
    fn scan_prefix(
        &self,
        pfx: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        if self.id.is_main() {
            return Ok(Vec::new());
        }
        self.scans.fetch_add(1, Ordering::Relaxed);
        let eff = if self.cap > 0 {
            limit.min(self.cap)
        } else {
            limit
        }
        .min(128);
        let snap = self.store.snapshot()?;
        let bp = self.pfx();
        let sp = [bp.as_slice(), pfx].concat();
        let ak = after.map(|a| self.okey(a));
        let page = snap.scan_prefix(&sp, ak.as_deref(), eff)?;
        let out: Vec<_> = page
            .entries
            .iter()
            .filter_map(|(k, v)| {
                k.strip_prefix(bp.as_slice())
                    .zip(v.as_slice().split_first())
                    .and_then(|(uk, (&t, r))| (t == 1).then(|| (uk.to_vec(), r.to_vec())))
            })
            .collect();
        self.rows.fetch_add(out.len(), Ordering::Relaxed);
        Ok(out)
    }
}

impl ObjectBranchStore for BranchStore {
    fn open_view(
        &self,
        id: &BranchId,
        as_of: Option<AsOfPoint>,
    ) -> Result<Arc<dyn ObjectBranchView>> {
        let g = match as_of {
            Some(p) => self.resolve_as_of(p)?,
            None => self.store.generation()?,
        };
        let mut hist = BTreeMap::new();
        for ((k, wg), v) in self.hist.lock().unwrap().iter() {
            if *wg > g {
                hist.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        Ok(Arc::new(BranchView {
            store: self.store.clone(),
            id: id.clone(),
            as_of: g,
            hist,
            scans: self.scans.clone(),
            rows: self.rows.clone(),
            cap: self.cap.load(Ordering::Relaxed),
        }))
    }
    fn resolve_as_of(&self, as_of: AsOfPoint) -> Result<u64> {
        match as_of {
            AsOfPoint::Latest => self.store.generation(),
            AsOfPoint::Generation(g) => Ok(g),
            AsOfPoint::TimestampMs(ts) => self
                .ts
                .lock()
                .unwrap()
                .range(..=ts)
                .next_back()
                .map(|(_, &g)| g)
                .ok_or(Error::NotFound),
        }
    }
}

type BranchFo = Arc<FileObjects<MetadataStore, TestBlob>>;

fn open_fo(
    img: &Path,
    create: bool,
) -> (
    Arc<BranchStore>,
    Arc<TestBlob>,
    BranchFo,
    Arc<BranchedObjectService>,
) {
    let (store, meta, blob, fs) = open_fs_ports(img, create);
    let bs = Arc::new(BranchStore::new(store));
    let fo = Arc::new(FileObjects::new(fs).unwrap().with_branch_store(bs.clone()));
    let branched = Arc::new(BranchedObjectService::new(
        fo.clone(),
        bs.clone(),
        blob.clone(),
        meta,
    ));
    (bs, blob, fo, branched)
}

fn sel(name: &str, as_of_ms: Option<u64>) -> BranchSelector {
    BranchSelector {
        branch_name: Some(name.into()),
        as_of_ms,
    }
}

fn put_br(svc: &BranchedObjectService, k: &str, b: &[u8], m: &[u8], s: Option<&BranchSelector>) {
    svc.put_object_branch(DATASET, k, &mut Cursor::new(b), ObjectCondition::Any, m, s)
        .unwrap();
}

fn read_br(
    svc: &BranchedObjectService,
    k: &str,
    s: Option<&BranchSelector>,
) -> (ObjectInfo, Vec<u8>) {
    let info = svc.head_object_branch(DATASET, k, s).unwrap();
    let mut buf = Vec::new();
    svc.get_range_branch(&info, 0, info.size, &mut buf, s)
        .unwrap();
    (info, buf)
}

fn assert_paginated(
    svc: &BranchedObjectService,
    pfx: &str,
    limit: usize,
    s: &BranchSelector,
    want: &BTreeMap<String, (Vec<u8>, u64)>,
) {
    let (mut cur, mut seen, mut obs, mut prev) =
        (None, BTreeSet::new(), BTreeMap::new(), None::<String>);
    loop {
        let p = svc
            .list_objects_branch(DATASET, pfx, cur.as_deref(), limit, Some(s))
            .unwrap();
        assert!(p.objects.len() <= limit);
        for o in &p.objects {
            assert!(
                o.key.starts_with(pfx)
                    && prev.as_ref().is_none_or(|x| x < &o.key)
                    && seen.insert(o.key.clone())
            );
            obs.insert(o.key.clone(), (o.application_metadata.clone(), o.size));
            prev = Some(o.key.clone());
        }
        assert_eq!(p.next_cursor.is_some(), obs.len() < want.len());
        if p.next_cursor.is_some() {
            assert_eq!(p.objects.len(), limit);
            cur = p.next_cursor;
        } else {
            break;
        }
    }
    assert_eq!(&obs, want);
}

#[test]
fn branch_envelope_isolation_reopen_time_travel_and_bounded_pagination() {
    // 1. Envelope roundtrip & validation.
    let s = sel("exp/v1", Some(1_700_000_000_000));
    let enc = encode_branch_object_key(&s, "dir/file.txt").unwrap();
    assert_eq!(
        decode_branch_object_key(&enc).unwrap().unwrap(),
        (s, "dir/file.txt")
    );
    assert!(decode_branch_object_key("plain/key.txt").unwrap().is_none());
    assert!(encode_branch_object_key(&sel("../escape", None), "a").is_err());
    for bad in ["\x1ebr\x1e../bad\x1e\x1ea", "\x1ebr\x1efeat\x1enonnum\x1ea"] {
        assert!(decode_branch_object_key(bad).is_err());
    }

    // 2. Branch isolation, delete masking, and reopen durability.
    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("obj-branch.img");
    let (fa, fb) = (sel("feat/a", None), sel("feat/b", None));
    {
        let (_, _, fo, branched) = open_fo(&img, true);
        put_br(&branched, "shared.txt", b"main-v1", b"meta-main", None);
        put_br(
            &branched,
            "to-delete.txt",
            b"keep-on-main",
            b"",
            Some(&BranchSelector::default()),
        );
        put_br(&branched, "shared.txt", b"feat-a-v1", b"meta-a", Some(&fa));
        put_br(&branched, "only-a.txt", b"secret-a", b"", Some(&fa));
        branched
            .delete_object_branch(DATASET, "to-delete.txt", ObjectCondition::Any, Some(&fa))
            .unwrap();

        assert_eq!(read_all(fo.as_ref(), "shared.txt").unwrap(), b"main-v1");
        assert!(matches!(
            fo.head_object(DATASET, "only-a.txt"),
            Err(Error::NotFound)
        ));
        assert_eq!(read_br(&branched, "shared.txt", Some(&fb)).1, b"main-v1");
        assert!(matches!(
            branched.head_object_branch(DATASET, "only-a.txt", Some(&fb)),
            Err(Error::NotFound)
        ));
        let (ia, ba) = read_br(&branched, "shared.txt", Some(&fa));
        assert_eq!(
            (ia.application_metadata.as_slice(), ba.as_slice()),
            (b"meta-a".as_slice(), b"feat-a-v1".as_slice())
        );
        assert!(matches!(
            branched.head_object_branch(DATASET, "to-delete.txt", Some(&fa)),
            Err(Error::NotFound)
        ));
        let list = |s| {
            branched
                .list_objects_branch(DATASET, "", None, 16, s)
                .unwrap()
                .objects
                .into_iter()
                .map(|o| o.key)
                .collect::<Vec<_>>()
        };
        assert_eq!(list(None), vec!["shared.txt", "to-delete.txt"]);
        assert_eq!(list(Some(&fa)), vec!["only-a.txt", "shared.txt"]);
    }
    let (bs, blob, fo, branched) = open_fo(&img, false);
    assert_eq!(read_all(fo.as_ref(), "shared.txt").unwrap(), b"main-v1");
    assert_eq!(read_br(&branched, "shared.txt", Some(&fa)).1, b"feat-a-v1");
    assert!(matches!(
        branched.head_object_branch(DATASET, "to-delete.txt", Some(&fa)),
        Err(Error::NotFound)
    ));

    // Large (> 48 KiB) and small payloads both route through SyncBlobPort and support rename.
    let large = vec![0x5Au8; 64 * 1024];
    put_br(&branched, "large.bin", &large, b"meta-lg", Some(&fa));
    assert_eq!(read_br(&branched, "large.bin", Some(&fa)).1, large);
    branched
        .rename_object_branch(DATASET, "large.bin", "large-renamed.bin", Some(&fa))
        .unwrap();
    assert!(matches!(
        branched.head_object_branch(DATASET, "large.bin", Some(&fa)),
        Err(Error::NotFound)
    ));
    assert_eq!(read_br(&branched, "large-renamed.bin", Some(&fa)).1, large);
    branched
        .delete_object_branch(
            DATASET,
            "large-renamed.bin",
            ObjectCondition::Any,
            Some(&fa),
        )
        .unwrap();

    // 3. as_of time-travel and read-only guard.
    put_any(fo.as_ref(), "doc.txt", b"v1-main", b"");
    let g1 = bs.store.generation().unwrap();
    bs.ts.lock().unwrap().insert(1_000, g1);
    let rcpt = blob
        .prepare(DATASET, OperationId(999), &mut Cursor::new(b"v1-main"))
        .unwrap();
    let v1 = [
        contracts::branch::BRANCH_RECEIPT_MAGIC,
        &rcpt.dataset_id.0.to_be_bytes(),
        &rcpt.operation_id.0.to_be_bytes(),
        &rcpt.content_hash.0,
        &rcpt.logical_bytes.to_be_bytes(),
        &[0u8],
        &0u64.to_be_bytes(),
        &0u32.to_be_bytes(),
    ]
    .concat();
    let okey = [
        b"\x82obj/".as_slice(),
        &DATASET.0.to_be_bytes(),
        b"/doc.txt",
    ]
    .concat();
    put_any(fo.as_ref(), "doc.txt", b"v2-main", b"");
    bs.hist.lock().unwrap().insert((okey, g1 + 1), Some(v1));

    let hist_sel = sel("exp/tt", Some(1_000));
    assert_eq!(read_br(&branched, "doc.txt", Some(&hist_sel)).1, b"v1-main");
    assert!(matches!(
        branched.put_object_branch(
            DATASET,
            "doc.txt",
            &mut Cursor::new(b"m"),
            ObjectCondition::Any,
            b"",
            Some(&hist_sel),
        ),
        Err(Error::InvalidArgument(_))
    ));
    let live_sel = sel("exp/tt", None);
    put_br(&branched, "doc.txt", b"v3-branch", b"", Some(&live_sel));
    assert_eq!(
        (
            read_br(&branched, "doc.txt", Some(&live_sel)).1,
            read_all(fo.as_ref(), "doc.txt").unwrap()
        ),
        (b"v3-branch".to_vec(), b"v2-main".to_vec())
    );

    // 4. Mixed overlay (new/overwrite/tombstone) paginated parity, bounded streaming, & trailing tombstones.
    let feat = sel("feat/list", None);
    let mut want = BTreeMap::new();
    for i in 0..48usize {
        let k = format!("mix/k-{i:03}");
        if i % 3 != 0 {
            let b = format!("main-{i:03}");
            put_br(&branched, &k, b.as_bytes(), b"base", None);
            want.insert(k.clone(), (b"base".to_vec(), b.len() as u64));
        }
        if i % 3 == 0 {
            let b = format!("new-{i:03}");
            put_br(&branched, &k, b.as_bytes(), b"new", Some(&feat));
            want.insert(k, (b"new".to_vec(), b.len() as u64));
        } else if i % 6 == 1 {
            let b = format!("ovr-payload-{i:03}");
            put_br(&branched, &k, b.as_bytes(), b"ovr", Some(&feat));
            want.insert(k, (b"ovr".to_vec(), b.len() as u64));
        } else if i % 6 == 4 {
            branched
                .delete_object_branch(DATASET, &k, ObjectCondition::Any, Some(&feat))
                .unwrap();
            want.remove(&k);
        }
    }
    bs.scans.store(0, Ordering::Relaxed);
    bs.rows.store(0, Ordering::Relaxed);
    let p1 = branched
        .list_objects_branch(DATASET, "mix/", None, 5, Some(&feat))
        .unwrap();
    assert_eq!(
        (
            p1.objects.len(),
            p1.next_cursor.is_some(),
            bs.scans.load(Ordering::Relaxed)
        ),
        (5, true, 1)
    );
    assert!(bs.rows.load(Ordering::Relaxed) <= 16);
    assert_paginated(&branched, "mix/", 7, &feat, &want);
    bs.cap.store(4, Ordering::Relaxed);
    assert_paginated(&branched, "mix/", 7, &feat, &want);
    bs.cap.store(0, Ordering::Relaxed);

    let mut edge = BTreeMap::new();
    for i in 0..5usize {
        let k = format!("edge/k-{i:02}");
        put_br(&branched, &k, b"v", b"e", Some(&feat));
        edge.insert(k, (b"e".to_vec(), 1));
    }
    for i in 5..9usize {
        let k = format!("edge/k-{i:02}");
        put_br(&branched, &k, b"b", b"b", None);
        branched
            .delete_object_branch(DATASET, &k, ObjectCondition::Any, Some(&feat))
            .unwrap();
    }
    let ex = branched
        .list_objects_branch(DATASET, "edge/", None, 5, Some(&feat))
        .unwrap();
    assert_eq!((ex.objects.len(), ex.next_cursor.is_none()), (5, true));
    assert_paginated(&branched, "edge/", 5, &feat, &edge);
}

#[test]
fn rename_object_branch_is_metadata_only_zero_copy() {
    struct CountingBlob {
        inner: TestBlob,
        prepare_calls: AtomicUsize,
        read_range_calls: AtomicUsize,
    }
    impl BlobPort for CountingBlob {
        fn prepare(
            &self,
            ds: DatasetId,
            op: OperationId,
            r: &mut dyn Read,
        ) -> Result<PreparedReceipt> {
            self.prepare_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.prepare(ds, op, r)
        }
        fn read_range(
            &self,
            r: &PreparedReceipt,
            off: u64,
            len: u64,
            out: &mut dyn Write,
        ) -> Result<()> {
            self.read_range_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.read_range(r, off, len, out)
        }
        fn apply_decision(&self, dec: &OperationDecision) -> Result<()> {
            self.inner.apply_decision(dec)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let img = dir.path().join("rename_branch.img");
    let grp = volume::device::Group::create_image(&img, 64 << 20).unwrap();
    let store = Arc::new(volume::Store::new(grp, volume::Limits::default()).unwrap());
    let mdb = kv::Database::raw(store.clone(), b"metadata").unwrap();
    let fdb = kv::Database::raw(store.clone(), b"filesystem").unwrap();
    let meta = Arc::new(MetadataStore::initialize(mdb).unwrap());
    let blob = Arc::new(CountingBlob {
        inner: TestBlob(store.clone()),
        prepare_calls: AtomicUsize::new(0),
        read_range_calls: AtomicUsize::new(0),
    });
    let fs =
        Arc::new(FileSystem::initialize(fdb, DATASET, Arc::clone(&meta), blob.clone()).unwrap());
    let bs = Arc::new(BranchStore::new(store));
    let fo = Arc::new(FileObjects::new(fs).unwrap().with_branch_store(bs.clone()));
    let branched = BranchedObjectService::new(fo, bs.clone(), blob.clone(), meta);

    let selector = sel("feat/rename", None);
    let payload = vec![0x7eu8; 160 * 1024];
    branched
        .put_object_branch(
            DATASET,
            "src/large.bin",
            &mut Cursor::new(&payload),
            ObjectCondition::Missing,
            b"meta-rename",
            Some(&selector),
        )
        .unwrap();

    blob.prepare_calls.store(0, Ordering::SeqCst);
    blob.read_range_calls.store(0, Ordering::SeqCst);

    branched
        .rename_object_branch(DATASET, "src/large.bin", "dst/renamed.bin", Some(&selector))
        .unwrap();

    assert_eq!(blob.prepare_calls.load(Ordering::SeqCst), 0);
    assert_eq!(blob.read_range_calls.load(Ordering::SeqCst), 0);
    assert!(matches!(
        branched.head_object_branch(DATASET, "src/large.bin", Some(&selector)),
        Err(Error::NotFound)
    ));
    let info = branched
        .head_object_branch(DATASET, "dst/renamed.bin", Some(&selector))
        .unwrap();
    assert_eq!(info.application_metadata, b"meta-rename");
    let mut got = Vec::new();
    branched
        .get_range_branch(&info, 0, info.size, &mut got, Some(&selector))
        .unwrap();
    assert_eq!(got, payload);
}
