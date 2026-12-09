//! Embedded Region-2 `RingLane::OverlayWal` write-ahead log for RPO=0 recovery of buffered delta overlays.

use std::{collections::BTreeMap, sync::Arc};

use model::binary::ByteCursor;

use super::{
    delta_overlay::{KvCommitFailure, KvOp},
    overlay_wal_ring,
};
use crate::{
    Error, PAGE_BYTES, Result,
    block_container::{BlockContainer, RingLane, RingWal},
    tree,
};

pub(super) const MAX_WAL_FRAME_BODY: usize = 64 * 1024 * 1024;

pub(super) fn wal_op_bytes(op: KvOp<'_>) -> Option<usize> {
    match op {
        KvOp::Put(key, value) => 1usize
            .checked_add(4)?
            .checked_add(key.len())?
            .checked_add(4)?
            .checked_add(value.len()),
        KvOp::Delete(key) => 1usize.checked_add(4)?.checked_add(key.len()),
    }
}

pub(super) type OverlayEntries = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

pub(super) struct OverlayWal {
    ring: Arc<RingWal>,
    ring_last_seq: u64,
    ring_buf: Vec<u8>,
    #[cfg(any(test, feature = "test-fast-sync"))]
    fail_next_checkpoint: bool,
    #[cfg(test)]
    syncs: usize,
}

impl OverlayWal {
    pub(super) fn ring_capacity(&self) -> u64 {
        self.ring.data_capacity()
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub(super) fn ring_used_bytes(&self) -> u64 {
        self.ring.used_bytes()
    }

    pub(super) fn needs_ring_flush(&self, body_len: usize) -> bool {
        let padded = (64 + 4 + body_len).next_multiple_of(PAGE_BYTES) as u64;
        self.ring
            .used_bytes()
            .saturating_add(padded + PAGE_BYTES as u64)
            >= self.ring.data_capacity()
    }

    pub(super) fn open_and_replay(
        container: &Arc<BlockContainer>,
    ) -> Result<(Self, OverlayEntries)> {
        let ring = Arc::clone(container.ring_wal(RingLane::OverlayWal));
        let (recovered, ring_last_seq) = overlay_wal_ring::replay_ring(&ring)?;
        Ok((
            Self {
                ring,
                ring_last_seq,
                ring_buf: Vec::new(),
                #[cfg(any(test, feature = "test-fast-sync"))]
                fail_next_checkpoint: false,
                #[cfg(test)]
                syncs: 0,
            },
            recovered,
        ))
    }

    pub(super) fn append_batch(
        &mut self,
        ops: &[KvOp<'_>],
    ) -> std::result::Result<(), KvCommitFailure> {
        let mut body_len = 0usize;
        for &op in ops {
            let op_bytes = wal_op_bytes(op).ok_or_else(|| {
                KvCommitFailure::RejectedBeforeDurability(Error::InvalidArgument(
                    "delta overlay WAL batch exceeds frame limit".into(),
                ))
            })?;
            body_len = body_len.checked_add(op_bytes).ok_or_else(|| {
                KvCommitFailure::RejectedBeforeDurability(Error::InvalidArgument(
                    "delta overlay WAL batch exceeds frame limit".into(),
                ))
            })?;
        }
        self.append_batch_iter(ops.iter().copied(), ops.len(), body_len)
    }

    pub(super) fn append_batch_iter<'a, I>(
        &mut self,
        ops: I,
        op_len: usize,
        body_len: usize,
    ) -> std::result::Result<(), KvCommitFailure>
    where
        I: IntoIterator<Item = KvOp<'a>>,
    {
        if body_len > MAX_WAL_FRAME_BODY {
            return Err(KvCommitFailure::RejectedBeforeDurability(
                Error::InvalidArgument("delta overlay WAL batch exceeds frame limit".into()),
            ));
        }
        let op_count = u32::try_from(op_len).map_err(|_| {
            KvCommitFailure::RejectedBeforeDurability(Error::InvalidArgument(
                "overlay batch op count overflow".into(),
            ))
        })?;
        overlay_wal_ring::encode_ring_ops(&mut self.ring_buf, ops, op_count, body_len)
            .map_err(KvCommitFailure::RejectedBeforeDurability)?;
        let seq = self.ring.append_frame(&self.ring_buf).map_err(|error| {
            if matches!(error, Error::OutcomeUnknown(_)) {
                KvCommitFailure::MayBeDurable(error)
            } else {
                KvCommitFailure::RejectedBeforeDurability(error)
            }
        })?;
        #[cfg(test)]
        {
            self.syncs += 1;
        }
        self.ring_last_seq = seq;
        Ok(())
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub(super) fn inject_next_checkpoint_failure(&mut self) {
        self.fail_next_checkpoint = true;
    }

    #[cfg(any(test, feature = "test-fast-sync"))]
    pub(super) fn inject_next_sync_failure_after_write(&self) {
        self.ring.inject_next_sync_failure_after_write();
    }

    #[cfg(test)]
    pub(super) fn syncs(&self) -> usize {
        self.syncs
    }

    pub(super) fn checkpoint(&mut self) -> Result<()> {
        #[cfg(any(test, feature = "test-fast-sync"))]
        if std::mem::take(&mut self.fail_next_checkpoint) {
            return Err(Error::Io(std::io::Error::other(
                "injected overlay WAL checkpoint failure",
            )));
        }
        if self.ring_buf.capacity() > 256 * 1024 {
            self.ring_buf = Vec::new();
        }
        if self.ring_last_seq > self.ring.checkpoint_seq() {
            self.ring.checkpoint(self.ring_last_seq, None)?;
        }
        Ok(())
    }
}

pub(super) fn decode_wal_ops(
    body: &[u8],
    op_count: usize,
    out: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<()> {
    let mut cursor = ByteCursor::new(body);
    for _ in 0..op_count {
        let kind = cursor.read_u8()?;
        let key_len = cursor.read_u32_le()? as usize;
        if key_len > tree::MAX_KEY_BYTES {
            return Err(Error::Corruption("overlay WAL key exceeds limit".into()));
        }
        let key = cursor.read_slice(key_len)?.to_vec();
        let value = match kind {
            0 => None,
            1 => {
                let val_len = cursor.read_u32_le()? as usize;
                if val_len > tree::MAX_VALUE_BYTES {
                    return Err(Error::Corruption("overlay WAL value exceeds limit".into()));
                }
                Some(cursor.read_slice(val_len)?.to_vec())
            }
            _ => return Err(Error::Corruption("invalid overlay WAL op tag".into())),
        };
        out.insert(key, value);
    }
    cursor.finish()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Limits, Store,
        test_support::{create_store, open_store},
        transaction::delta_overlay::DEFAULT_KV_COMMIT_TIMEOUT,
    };
    use std::fs;

    #[test]
    fn embedded_ring_wal_recovery_and_corruption_detection() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let limits = Limits::default();
        let store = create_store(dir.path(), "wal-unit.img", 32 << 20, limits.clone());
        let ring_bounds = store
            .block_container()
            .layout()
            .lane_bounds(RingLane::OverlayWal);
        store.commit_kv_ops(
            &[KvOp::Put(b"k1", b"v1"), KvOp::Put(b"k2", b"v2")],
            DEFAULT_KV_COMMIT_TIMEOUT,
        )?;
        store.put_kv(b"k3", b"v3")?;
        drop(store);

        let img_path = dir.path().join("wal-unit.img");
        for entry in fs::read_dir(dir.path())? {
            let name = entry?.file_name().to_string_lossy().into_owned();
            assert!(
                !name.ends_with(".overlay.wal") && !name.ends_with(".wal"),
                "unexpected external WAL sidecar created: {name}"
            );
        }
        let reopened = open_store(dir.path(), "wal-unit.img", limits.clone());
        assert_eq!(
            (
                reopened.get(b"k1")?.unwrap().as_slice(),
                reopened.get(b"k2")?.unwrap().as_slice(),
                reopened.get(b"k3")?.unwrap().as_slice(),
            ),
            (b"v1".as_slice(), b"v2".as_slice(), b"v3".as_slice())
        );
        drop(reopened);

        // Flip a byte inside the embedded RingWal header and confirm fail-closed recovery.
        {
            use std::os::unix::fs::FileExt;
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&img_path)?;
            let corrupt_off = ring_bounds.offset + 24;
            let mut byte = [0u8];
            file.read_exact_at(&mut byte, corrupt_off)?;
            byte[0] ^= 0xFF;
            file.write_all_at(&byte, corrupt_off)?;
            file.sync_all()?;
        }
        assert!(matches!(
            Store::open(std::slice::from_ref(&img_path), limits),
            Err(Error::Corruption(_))
        ));
        Ok(())
    }

    #[test]
    fn group_commit_coalesces_concurrent_writers_and_recovers_all_epochs() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store = create_store(
            dir.path(),
            "wal-group-commit.img",
            64 << 20,
            Limits::default(),
        );
        let (threads, ops_per_thread) = (8usize, 12usize);
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(threads));
        let syncs_before = store.overlay_wal_sync_count()?;
        let handles: Vec<_> = (0..threads)
            .map(|tid| {
                let (s, b) = (store.clone(), barrier.clone());
                std::thread::spawn(move || {
                    b.wait();
                    for step in 0..ops_per_thread {
                        let key = format!("gc/{tid:02}/{step:03}");
                        if step % 5 == 4 {
                            let victim = format!("gc/{tid:02}/{:03}", step - 1);
                            s.commit_kv_ops(
                                &[
                                    KvOp::Put(key.as_bytes(), b"live"),
                                    KvOp::Delete(victim.as_bytes()),
                                ],
                                DEFAULT_KV_COMMIT_TIMEOUT,
                            )
                            .unwrap();
                        } else {
                            s.put_kv(
                                key.as_bytes(),
                                &vec![(tid * 13 + step) as u8; 128 + (step % 3) * 2048],
                            )
                            .unwrap();
                        }
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap();
        }
        // Put unrelated syncs inside the measurement window so a global counter
        // would exceed the upper bound even if the tested writers coalesce.
        let unrelated_store =
            create_store(dir.path(), "wal-unrelated.img", 32 << 20, Limits::default());
        let max_syncs = threads * ops_per_thread;
        for _ in 0..max_syncs {
            unrelated_store.put_kv(b"unrelated", b"value")?;
        }
        assert_eq!(unrelated_store.overlay_wal_sync_count()?, max_syncs);
        drop(unrelated_store);

        let total_syncs = store.overlay_wal_sync_count()? - syncs_before;
        assert!(
            (1..=max_syncs).contains(&total_syncs),
            "expected 1..={max_syncs} syncs, observed {total_syncs}"
        );
        drop(store);

        let reopened = open_store(dir.path(), "wal-group-commit.img", Limits::default());
        for tid in 0..threads {
            for step in 0..ops_per_thread {
                let key = format!("gc/{tid:02}/{step:03}");
                if step % 5 == 3 {
                    assert!(
                        reopened.get(key.as_bytes())?.is_none(),
                        "deleted key {key} should stay deleted"
                    );
                } else if step % 5 == 4 {
                    assert_eq!(reopened.get(key.as_bytes())?.unwrap().as_slice(), b"live");
                } else {
                    assert_eq!(
                        reopened.get(key.as_bytes())?.unwrap().as_slice(),
                        vec![(tid * 13 + step) as u8; 128 + (step % 3) * 2048].as_slice()
                    );
                }
            }
        }

        reopened.flush_delta_overlay()?;
        let barrier2 = std::sync::Arc::new(std::sync::Barrier::new(4));
        let handles2: Vec<_> = (0..4usize)
            .map(|tid| {
                let (s, b) = (reopened.clone(), barrier2.clone());
                std::thread::spawn(move || {
                    b.wait();
                    s.put_kv(format!("gc2/{tid:02}").as_bytes(), b"epoch2-ok")
                        .unwrap();
                })
            })
            .collect();
        for h in handles2 {
            h.join().unwrap();
        }
        drop(reopened);

        let reopened2 = open_store(dir.path(), "wal-group-commit.img", Limits::default());
        for tid in 0..4usize {
            assert_eq!(
                reopened2
                    .get(format!("gc2/{tid:02}").as_bytes())?
                    .unwrap()
                    .as_slice(),
                b"epoch2-ok"
            );
        }
        assert_eq!(
            reopened2.get(b"gc/00/000")?.unwrap().as_slice(),
            vec![0u8; 128].as_slice()
        );
        Ok(())
    }
}
