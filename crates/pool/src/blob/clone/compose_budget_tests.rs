use super::*;
use bytes::Bytes;
use contracts::{
    BlobPort,
    slab::{CompactReport, ExtentPtr, SlabPort},
};
use model::{DatasetId, Error, OperationId, Result};
use std::sync::{
    Arc,
    atomic::{AtomicU64, AtomicUsize, Ordering},
};

struct ObservingSlab {
    inner: Arc<dyn SlabPort>,
    store: Arc<volume::Store>,
    pin_calls: Arc<AtomicUsize>,
    pinned_extents: Arc<AtomicUsize>,
    released_extents: Arc<AtomicUsize>,
    used_at_pin: Arc<AtomicU64>,
    used_at_release: Arc<AtomicU64>,
    last_pin_ptr: Arc<AtomicUsize>,
    last_pin_cap: Arc<AtomicUsize>,
}

impl ObservingSlab {
    fn new(inner: Arc<dyn SlabPort>, store: Arc<volume::Store>) -> Self {
        Self {
            inner,
            store,
            pin_calls: Arc::new(AtomicUsize::new(0)),
            pinned_extents: Arc::new(AtomicUsize::new(0)),
            released_extents: Arc::new(AtomicUsize::new(0)),
            used_at_pin: Arc::new(AtomicU64::new(0)),
            used_at_release: Arc::new(AtomicU64::new(0)),
            last_pin_ptr: Arc::new(AtomicUsize::new(0)),
            last_pin_cap: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn reset_observations(&self) {
        self.pin_calls.store(0, Ordering::SeqCst);
        self.pinned_extents.store(0, Ordering::SeqCst);
        self.released_extents.store(0, Ordering::SeqCst);
        self.used_at_pin.store(0, Ordering::SeqCst);
        self.used_at_release.store(0, Ordering::SeqCst);
        self.last_pin_ptr.store(0, Ordering::SeqCst);
        self.last_pin_cap.store(0, Ordering::SeqCst);
    }
}

impl SlabPort for ObservingSlab {
    fn put(&self, raw: &[u8]) -> Result<ExtentPtr> {
        self.inner.put(raw)
    }

    fn put_batch(&self, chunks: &[(&[u8], model::cdc::Sketch)]) -> Result<Vec<ExtentPtr>> {
        self.inner.put_batch(chunks)
    }

    fn put_stream(&self, input: &mut dyn std::io::Read) -> Result<Vec<ExtentPtr>> {
        self.inner.put_stream(input)
    }

    fn put_aligned(&self, raw: &[u8], frame_bytes: usize) -> Result<Vec<ExtentPtr>> {
        self.inner.put_aligned(raw, frame_bytes)
    }

    fn pin(&self, ptr: &ExtentPtr) -> Result<ExtentPtr> {
        let pinned = self.inner.pin(ptr)?;
        self.pinned_extents.fetch_add(1, Ordering::SeqCst);
        Ok(pinned)
    }

    fn pin_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<ExtentPtr>> {
        self.pin_calls.fetch_add(1, Ordering::SeqCst);
        self.used_at_pin.store(
            self.store.memory_telemetry().budget.used_bytes,
            Ordering::SeqCst,
        );
        let pinned = self.inner.pin_batch(ptrs)?;
        self.last_pin_ptr
            .store(pinned.as_ptr() as usize, Ordering::SeqCst);
        self.last_pin_cap.store(pinned.capacity(), Ordering::SeqCst);
        self.pinned_extents
            .fetch_add(pinned.len(), Ordering::SeqCst);
        Ok(pinned)
    }

    fn get(&self, ptr: &ExtentPtr) -> Result<Bytes> {
        self.inner.get(ptr)
    }

    fn get_batch(&self, ptrs: &[ExtentPtr]) -> Result<Vec<Bytes>> {
        self.inner.get_batch(ptrs)
    }

    fn release(&self, ptr: &ExtentPtr) -> Result<()> {
        self.used_at_release.store(
            self.store.memory_telemetry().budget.used_bytes,
            Ordering::SeqCst,
        );
        self.inner.release(ptr)?;
        self.released_extents.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn release_batch(&self, ptrs: &[ExtentPtr]) -> Result<()> {
        self.used_at_release.store(
            self.store.memory_telemetry().budget.used_bytes,
            Ordering::SeqCst,
        );
        self.inner.release_batch(ptrs)?;
        self.released_extents
            .fetch_add(ptrs.len(), Ordering::SeqCst);
        Ok(())
    }

    fn compact(&self) -> Result<CompactReport> {
        self.inner.compact()
    }
}

fn pseudo_bytes(seed: u64, size: usize) -> Vec<u8> {
    let mut state = seed;
    (0..size)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect()
}

fn pin_headroom(store: &volume::Store, headroom_bytes: usize) -> MemoryLease {
    let mut lease = store.reserve_memory(0).unwrap();
    loop {
        let tel = store.memory_telemetry();
        let avail =
            (tel.budget.budget_bytes as usize).saturating_sub(tel.budget.used_bytes as usize);
        if avail <= headroom_bytes {
            break;
        }
        let step = avail - headroom_bytes;
        if lease.resize(lease.bytes() + step).is_err() {
            let mut delta = step / 2;
            while delta > 0 {
                if lease.resize(lease.bytes() + delta).is_ok() {
                    break;
                }
                delta /= 2;
            }
            if delta == 0 {
                break;
            }
        }
    }
    lease
}

#[test]
fn compose_receipts_budgets_capacity_pin_scratch_ownership_transfer_and_rollback() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("compose_budget.img");
    let limits = volume::Limits::for_memory_budget(4 << 20)?;
    let store = Arc::new(volume::Store::new(
        volume::device::Group::create_image(&path, 64 << 20)?,
        limits,
    )?);
    let base = NativeBlob::initialize(store.clone())?;
    let fabric = base.fabric().cloned().expect("native blob has SlabFabric");
    let observer = Arc::new(ObservingSlab::new(base.slab().clone(), store.clone()));
    let blob = NativeBlob::open_with_slab(store.clone(), observer.clone(), Some(fabric))?;

    let dataset = DatasetId(41);
    let body_a = pseudo_bytes(11, 256 * 1024);
    let body_b = pseudo_bytes(23, 256 * 1024);
    let body_c = pseudo_bytes(37, 256 * 1024);
    let r_a = blob.prepare(dataset, OperationId(101), &mut &body_a[..])?;
    let r_b = blob.prepare(dataset, OperationId(102), &mut &body_b[..])?;
    let r_c = blob.prepare(dataset, OperationId(103), &mut &body_c[..])?;
    let receipts = [r_a, r_b, r_c];

    // 1. Success path: verify peak accounting during `pin_batch`, zero-copy ownership transfer
    //    into `ComposedPins`, lease retention across publication, and clean release on drop.
    observer.reset_observations();
    let mut tx = store.begin_write()?;
    let tx_baseline = store.memory_telemetry().budget.used_bytes;
    let mut pins = ComposedPins::default();
    let composed = blob.compose_receipts_kv(&mut tx, &receipts, &mut pins)?;

    let total_extents = pins.ptrs().len();
    assert!(total_extents >= 6, "expected multi-extent compose");
    let ptr_bytes = std::mem::size_of::<ExtentPtr>();
    assert_eq!(observer.pin_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        observer.pinned_extents.load(Ordering::SeqCst),
        total_extents
    );
    // Zero-copy transfer: `ComposedPins` owns the exact Vec allocation returned by `pin_batch`.
    assert_eq!(
        pins.ptrs().as_ptr() as usize,
        observer.last_pin_ptr.load(Ordering::SeqCst),
        "ComposedPins must take ownership of pin_batch output without copying"
    );
    let expected_peak_delta = (total_extents * 2 * ptr_bytes + COMPOSE_SCRATCH_BYTES) as u64;
    assert!(
        observer.used_at_pin.load(Ordering::SeqCst) >= tx_baseline + expected_peak_delta,
        "pin_batch must run with both source extent buffer and pin output admitted"
    );
    let expected_guard_bytes = observer.last_pin_cap.load(Ordering::SeqCst) * ptr_bytes;
    assert_eq!(pins.leased_bytes(), expected_guard_bytes);
    assert!(
        store.memory_telemetry().budget.used_bytes >= tx_baseline + expected_guard_bytes as u64,
        "rollback pin lease must remain live across namespace publication"
    );

    tx.commit()?;
    let after_commit_with_pins = store.memory_telemetry().budget.used_bytes;
    assert!(after_commit_with_pins >= expected_guard_bytes as u64);
    drop(pins);
    let after_drop_pins = store.memory_telemetry().budget.used_bytes;
    assert!(
        after_commit_with_pins - after_drop_pins >= expected_guard_bytes as u64,
        "dropping ComposedPins must release its MemoryLease"
    );

    let mut out = Vec::new();
    blob.read_range(&composed, 0, composed.logical_bytes, &mut out)?;
    let mut expected_body = Vec::with_capacity(body_a.len() + body_b.len() + body_c.len());
    expected_body.extend_from_slice(&body_a);
    expected_body.extend_from_slice(&body_b);
    expected_body.extend_from_slice(&body_c);
    assert_eq!(out, expected_body);

    // 2. Tight budget rejection BEFORE `pin_batch`: enough headroom for `ptrs` collection + scratch,
    //    but NOT enough for `ptrs` + `pinned` output buffer concurrently. Must reject cleanly
    //    with zero calls to `pin_batch` and zero leaked pins.
    observer.reset_observations();
    {
        let mut tx = store.begin_write()?;
        let collection_only = total_extents
            .saturating_mul(ptr_bytes)
            .saturating_add(COMPOSE_SCRATCH_BYTES + ptr_bytes);
        let _cap_lease = pin_headroom(&store, collection_only);
        let mut pins = ComposedPins::default();
        let err = blob
            .compose_receipts_kv(&mut tx, &receipts, &mut pins)
            .expect_err("compose must reject when pin output buffer exceeds budget");
        assert!(
            matches!(err, Error::ResourceExhausted(_)),
            "expected ResourceExhausted, got {err:?}"
        );
        assert_eq!(
            observer.pin_calls.load(Ordering::SeqCst),
            0,
            "must reject before calling pin_batch"
        );
        assert_eq!(observer.pinned_extents.load(Ordering::SeqCst), 0);
        assert!(pins.is_empty());
        assert_eq!(pins.leased_bytes(), 0);
        tx.abort()?;
    }

    // 3. Rollback failure path: simulate namespace publication abort after `compose_receipts_kv`
    //    succeeds, releasing pinned extents while `ComposedPins` still holds its `MemoryLease`.
    observer.reset_observations();
    {
        let mut tx = store.begin_write()?;
        let mut pins = ComposedPins::default();
        let _staged = blob.compose_receipts_kv(&mut tx, &receipts, &mut pins)?;
        let leased = pins.leased_bytes() as u64;
        assert!(leased >= std::mem::size_of_val(pins.ptrs()) as u64);
        tx.abort()?;
        let pre_release_used = store.memory_telemetry().budget.used_bytes;
        blob.release_extents(pins.ptrs());
        assert!(
            observer.used_at_release.load(Ordering::SeqCst) >= leased,
            "MemoryLease must remain live while rollback releases pinned extents"
        );
        assert_eq!(
            observer.released_extents.load(Ordering::SeqCst),
            observer.pinned_extents.load(Ordering::SeqCst),
            "rollback must release every pinned extent"
        );
        drop(pins);
        let post_drop_used = store.memory_telemetry().budget.used_bytes;
        assert!(
            pre_release_used.saturating_sub(post_drop_used) >= leased,
            "dropping ComposedPins after rollback must release its MemoryLease"
        );
    }

    Ok(())
}
