//! Overlay WAL routing by formatted lane geometry, header-rotation crash recovery through the
//! Store, and in-place frame encoding parity.

use super::*;
use crate::{
    Limits, Store,
    block_container::HeaderFault,
    test_support::{create_store, open_store},
    transaction::delta_overlay::{DEFAULT_KV_COMMIT_TIMEOUT, KvGuard},
};

type Owned = Vec<(Vec<u8>, Vec<u8>)>;

/// Owned puts under `prefix` whose encoded WAL body is exactly `body` bytes.
fn puts_with_body(prefix: &str, body: usize) -> Owned {
    const CHUNK: usize = 60_000;
    let mut out = Vec::new();
    let mut remaining = body;
    loop {
        let key = format!("{prefix}/{:04}", out.len()).into_bytes();
        let overhead = 9 + key.len();
        let value_len = if remaining >= overhead + CHUNK + overhead {
            CHUNK
        } else {
            remaining - overhead
        };
        remaining -= overhead + value_len;
        out.push((key, vec![(out.len() % 251) as u8; value_len]));
        if remaining == 0 {
            return out;
        }
    }
}

fn as_ops(owned: &Owned) -> Vec<KvOp<'_>> {
    owned.iter().map(|(k, v)| KvOp::Put(k, v)).collect()
}

fn body_len(ops: &[KvOp<'_>]) -> usize {
    ops.iter().map(|&op| wal_op_bytes(op).unwrap()).sum()
}

fn assert_present(store: &Store, owned: &Owned) -> Result<()> {
    for (key, value) in owned {
        assert_eq!(store.get(key)?.as_deref(), Some(value.as_slice()));
    }
    Ok(())
}

#[test]
fn kv_batches_route_by_formatted_lane_capacity_and_survive_reopen() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let store = create_store(dir.path(), "route.img", 32 << 20, limits.clone());
    let limit = max_batch_body_len(store.block_container());
    let ring = store.block_container().ring_wal(RingLane::OverlayWal);
    assert_eq!(limit + OP_COUNT_BYTES, ring.max_payload_len());
    // Issue #751 reproduction: 32 one-byte keys with 64 KiB values overflow the lane.
    let issue_batch: Owned = (0..32u8).map(|i| (vec![i], vec![i; 64 * 1024])).collect();
    assert!(body_len(&as_ops(&issue_batch)) > limit);

    let fits = puts_with_body("fit", limit);
    let over = puts_with_body("over", limit + 1);
    assert_eq!(body_len(&as_ops(&fits)), limit);
    assert_eq!(body_len(&as_ops(&over)), limit + 1);

    // Empty-ring boundary: exactly the lane bound uses one WAL frame; one byte more takes CoW.
    store.flush_delta_overlay()?;
    let syncs = store.overlay_wal_sync_count()?;
    store.commit_kv_ops(&as_ops(&fits), DEFAULT_KV_COMMIT_TIMEOUT)?;
    assert_eq!(store.overlay_wal_sync_count()?, syncs + 1);
    store.commit_kv_ops(&as_ops(&over), DEFAULT_KV_COMMIT_TIMEOUT)?;
    assert_eq!(store.overlay_wal_sync_count()?, syncs + 1);
    store.commit_kv_ops(&as_ops(&issue_batch), DEFAULT_KV_COMMIT_TIMEOUT)?;

    // Checked commits upgrade oversized batches to CoW and still evaluate guards.
    let checked = puts_with_body("checked", limit + 4096);
    let sentinel = [KvGuard::Absent(b"checked/sentinel")];
    assert!(store.commit_kv_ops_checked(
        &sentinel,
        &as_ops(&checked),
        DEFAULT_KV_COMMIT_TIMEOUT
    )?);
    store.put_kv(b"checked/sentinel", b"set")?;
    let rejected = puts_with_body("rejected", limit + 4096);
    assert!(!store.commit_kv_ops_checked(
        &sentinel,
        &as_ops(&rejected),
        DEFAULT_KV_COMMIT_TIMEOUT
    )?);

    // Guarded writes: the consuming guard upgrades; a borrowed guard rejects explicitly.
    let guarded = puts_with_body("guarded", limit + 1);
    let guard = store.begin_overlay_write_wait(DEFAULT_KV_COMMIT_TIMEOUT)?;
    assert!(matches!(
        store.commit_kv_ops_with_guard(&guard, &as_ops(&guarded), DEFAULT_KV_COMMIT_TIMEOUT),
        Err(Error::InvalidArgument(_))
    ));
    guard
        .commit_kv_ops(&as_ops(&guarded), DEFAULT_KV_COMMIT_TIMEOUT)
        .map_err(KvCommitFailure::into_error)?;

    // Aggregate coalescing never assembles an epoch beyond the formatted lane.
    let per_writer: Vec<Owned> = (0..4)
        .map(|t| puts_with_body(&format!("gc{t}"), limit * 3 / 5))
        .collect();
    let barrier = Arc::new(std::sync::Barrier::new(per_writer.len()));
    let handles: Vec<_> = per_writer
        .iter()
        .cloned()
        .map(|owned| {
            let (s, b) = (Arc::clone(&store), Arc::clone(&barrier));
            std::thread::spawn(move || {
                b.wait();
                s.commit_kv_ops(&as_ops(&owned), DEFAULT_KV_COMMIT_TIMEOUT)
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("coalesced writer panicked")?;
    }
    drop(store);

    let reopened = open_store(dir.path(), "route.img", limits);
    for owned in [&fits, &over, &issue_batch, &checked, &guarded]
        .into_iter()
        .chain(per_writer.iter())
    {
        assert_present(&reopened, owned)?;
    }
    assert!(reopened.get(b"rejected/0000")?.is_none());
    Ok(())
}

#[test]
fn store_reopens_after_interrupted_first_and_later_overlay_checkpoints() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let mut expected: Owned = Vec::new();
    fn put(expected: &mut Owned, store: &Store, key: String) -> Result<()> {
        let value = key.clone().into_bytes();
        store.put_kv(key.as_bytes(), &value)?;
        expected.push((key.into_bytes(), value));
        Ok(())
    }
    let store = create_store(dir.path(), "rotate.img", 32 << 20, limits.clone());
    for i in 0..4 {
        put(&mut expected, &store, format!("first/{i}"))?;
    }
    // Crash inside the first checkpoint: the torn write must hit the cleared slot.
    store
        .block_container()
        .ring_wal(RingLane::OverlayWal)
        .inject_next_header_fault(HeaderFault::TornWrite);
    assert!(store.flush_delta_overlay().is_err());
    drop(store);

    let store = open_store(dir.path(), "rotate.img", limits.clone());
    assert_present(&store, &expected)?;
    for round in 0..3 {
        put(&mut expected, &store, format!("later/{round}"))?;
        store.flush_delta_overlay()?;
    }
    put(&mut expected, &store, "torn/later".into())?;
    store
        .block_container()
        .ring_wal(RingLane::OverlayWal)
        .inject_next_header_fault(HeaderFault::TornWrite);
    assert!(store.flush_delta_overlay().is_err());
    drop(store);

    let store = open_store(dir.path(), "rotate.img", limits.clone());
    assert_present(&store, &expected)?;
    store.flush_delta_overlay()?;
    drop(store);
    let store = open_store(dir.path(), "rotate.img", limits);
    assert_present(&store, &expected)?;
    Ok(())
}

#[test]
fn ring_ops_encode_in_place_with_reference_layout() -> Result<()> {
    let ops = [
        KvOp::Put(b"alpha", b"one"),
        KvOp::Delete(b"beta"),
        KvOp::Put(b"g", &[]),
    ];
    // Reference: the overlay payload layout written by the previous staging encoder.
    let mut reference = (ops.len() as u32).to_le_bytes().to_vec();
    for op in ops {
        match op {
            KvOp::Put(k, v) => {
                reference.push(1);
                reference.extend_from_slice(&(k.len() as u32).to_le_bytes());
                reference.extend_from_slice(k);
                reference.extend_from_slice(&(v.len() as u32).to_le_bytes());
                reference.extend_from_slice(v);
            }
            KvOp::Delete(k) => {
                reference.push(0);
                reference.extend_from_slice(&(k.len() as u32).to_le_bytes());
                reference.extend_from_slice(k);
            }
        }
    }
    let body = body_len(&ops);
    let mut frame = RingFrameBuf::default();
    let payload = frame.prepare(OP_COUNT_BYTES + body)?;
    overlay_wal_ring::encode_ring_ops(payload, ops, 3)?;
    assert_eq!(&*payload, reference.as_slice());

    let mut decoded = Vec::new();
    decode_wal_ops_each(&payload[OP_COUNT_BYTES..], 3, |k, v| {
        decoded.push((k.to_vec(), v.map(<[u8]>::to_vec)));
        Ok(())
    })?;
    assert_eq!(decoded[1], (b"beta".to_vec(), None));

    // Measured size or op count mismatches fail closed instead of writing a short frame.
    let payload = frame.prepare(OP_COUNT_BYTES + body + 1)?;
    assert!(overlay_wal_ring::encode_ring_ops(payload, ops, 3).is_err());
    let payload = frame.prepare(OP_COUNT_BYTES + body - 1)?;
    assert!(overlay_wal_ring::encode_ring_ops(payload, ops, 3).is_err());
    let payload = frame.prepare(OP_COUNT_BYTES + body)?;
    assert!(overlay_wal_ring::encode_ring_ops(payload, ops, 2).is_err());
    Ok(())
}

#[test]
fn multi_mib_epoch_uses_one_exact_frame_buffer_and_replays() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits::default();
    let store = create_store(dir.path(), "multi.img", 64 << 20, limits.clone());
    store.set_overlay_flush_threshold_bytes(usize::MAX / 2)?;
    let limit = max_batch_body_len(store.block_container());
    let body = 3 << 20;
    assert!(limit >= body, "lane too small: {limit}");
    let owned = puts_with_body("mib", body);
    store.commit_kv_ops(&as_ops(&owned), DEFAULT_KV_COMMIT_TIMEOUT)?;
    let padded = RingWal::padded_frame_len(OP_COUNT_BYTES + body)? as usize;
    assert_eq!(store.overlay_wal_frame_capacity()?, padded);
    assert_eq!(store.overlay_wal_used_bytes()?, padded as u64);
    drop(store);

    let reopened = open_store(dir.path(), "multi.img", limits);
    assert_present(&reopened, &owned)?;
    Ok(())
}
