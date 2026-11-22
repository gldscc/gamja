//! Native adapter for the experimental pipeline sector layout.
use super::{Access, NativeBlockShard, SECTOR_BYTES, SECTOR_KEY_BYTES, checked_end, journal};
use contracts::block::ReadySectorWrite;
use contracts::routing::ShardId;
use model::{Error, Result, io::PairApproval};
use std::{
    path::Path,
    sync::{
        Arc, RwLock, RwLockWriteGuard, TryLockError,
        atomic::{AtomicU64, Ordering},
    },
};
use volume::{
    Store,
    budget::WriteCost,
    journal::{PipelinePageIndex, PipelineReuseStatus, PipelineShard, Shard},
};

const PIPELINE_MAX_FILE_BYTES: u64 = 256 << 20;

fn validate_path(path: &Path) -> Result<()> {
    if !path.is_absolute() {
        return Err(Error::InvalidArgument(
            "block journal directory must be absolute",
        ));
    }
    Ok(())
}

pub(super) struct Journal {
    request_gate: RwLock<()>,
    pub(super) index: RwLock<PipelinePageIndex>,
    grouped: bool,
    pub(super) background_checkpoint: bool,
    transitions: AtomicU64,
}

impl Journal {
    pub(super) fn open(store: Arc<Store>, shard: ShardId, path: &Path) -> Result<Self> {
        validate_path(path)?;
        let bound = journal::validate_owner(&store, shard)?;
        if Shard::has_binding(&store, journal::LINEAR_BINDING)? {
            return Err(Error::Conflict(
                "Pool already has a linear sector journal".into(),
            ));
        }
        let binding = journal::SEGMENTED_BINDING;
        let index = if Shard::has_binding(&store, binding)? {
            let index = PipelinePageIndex::open(path, store.clone(), binding)?;
            if !bound {
                journal::bind_store(&store, shard)?;
            }
            index
        } else {
            let grouped = PipelinePageIndex::supports_grouped_checkpoints(store.limits());
            PipelinePageIndex::new(PipelineShard::create_bounded(
                path,
                store,
                binding,
                PIPELINE_MAX_FILE_BYTES,
                grouped,
                |tx| journal::bind_owner(tx, shard),
            )?)?
        };
        Ok(Self {
            request_gate: RwLock::new(()),
            grouped: index.uses_grouped_approvals(),
            background_checkpoint: false,
            index: RwLock::new(index),
            transitions: AtomicU64::new(0),
        })
    }

    pub(super) fn uses_grouped_approvals(&self) -> bool {
        self.grouped
    }

    pub(super) fn transitions(&self) -> u64 {
        self.transitions.load(Ordering::Relaxed)
    }

    pub(super) fn reuse_status(&self) -> Option<PipelineReuseStatus> {
        self.index.read().ok().map(|index| index.reuse_status())
    }

    pub(super) fn background_checkpoint_due(&self) -> bool {
        self.index.try_read().is_ok_and(|index| {
            index.background_checkpoint_due() || index.reuse_scan_due() || index.reuse_read_due()
        })
    }

    pub(super) fn checkpoint_background(&self) -> Result<()> {
        let (checkpoint, scan, read) = {
            let index = match self.index.try_read() {
                Ok(index) => index,
                Err(TryLockError::WouldBlock) => return Ok(()),
                Err(TryLockError::Poisoned(_)) => return Err(poisoned()),
            };
            let checkpoint = index.prepare_background_checkpoint()?;
            // Finish a pressured checkpoint first. Scan only while there is no
            // queued checkpoint plan and foreground retains its writer budget.
            let scan = if checkpoint.is_none() {
                index.prepare_reuse_scan()?
            } else {
                None
            };
            let read = if checkpoint.is_none() && scan.is_none() {
                index.prepare_reuse_read()?
            } else {
                None
            };
            (checkpoint, scan, read)
        };
        if let Some(plan) = checkpoint {
            plan.commit()?;
        }
        if let Some(scan) = scan {
            let window = scan.scan()?;
            if let Ok(mut index) = self.index.try_write() {
                index.install_reuse_window(window);
            }
        }
        if let Some(read) = read
            && let Ok(prepared) = read.read()
            && let Ok(mut index) = self.index.try_write()
        {
            index.install_reuse_read(prepared);
        }
        Ok(())
    }

    pub(super) fn write_gate(&self) -> Result<RwLockWriteGuard<'_, ()>> {
        self.request_gate.write().map_err(|_| poisoned())
    }

    pub(super) fn read(
        &self,
        owner: &NativeBlockShard,
        access: Access,
        offset: u64,
        out: &mut [u8],
    ) -> Result<()> {
        owner.check_transfer(out.len())?;
        let _request = self.request_gate.read().map_err(|_| poisoned())?;
        let (scope, capacity) = owner.checked_journal_scope(access)?;
        checked_end(capacity, offset, out.len())?;
        let index = self.index.read().map_err(|_| poisoned())?;
        let first = offset / SECTOR_BYTES as u64;
        for (i, page) in out.as_chunks_mut().0.iter_mut().enumerate() {
            index.read_page(&scope.sector(first + i as u64), page)?;
        }
        Ok(())
    }

    pub(super) fn mutate(
        &self,
        owner: &NativeBlockShard,
        access: Access,
        offset: u64,
        bytes: usize,
        input: Option<&[u8]>,
    ) -> Result<()> {
        owner.check_transfer(bytes)?;
        let _request = self.write_gate()?;
        let (scope, capacity) = owner.checked_journal_scope(access)?;
        checked_end(capacity, offset, bytes)?;
        let first = offset / SECTOR_BYTES as u64;
        let mut index = self.index.write().map_err(|_| poisoned())?;
        let key_bytes = PipelinePageIndex::key_overhead() + SECTOR_KEY_BYTES;
        if bytes == SECTOR_BYTES {
            let key = scope.sector(first);
            if let Some(page) = input.and_then(nonzero_page) {
                index.reserve_approvals(1)?;
                index.stage(&key, page)?;
                return index.finish().inspect_err(|_| index.cancel());
            }
            return index.update_pages(
                WriteCost {
                    operations: 1,
                    bytes: key_bytes,
                },
                |put| put(&key, None),
            );
        }
        if self.grouped
            && bytes == 2 * SECTOR_BYTES
            && let Some(input) = input
            && let Some(a) = nonzero_page(&input[..SECTOR_BYTES])
            && let Some(b) = nonzero_page(&input[SECTOR_BYTES..])
        {
            let a_key = scope.sector(first);
            let b_key = scope.sector(first + 1);
            return match index.approve_pair([(&a_key, a), (&b_key, b)], || {})? {
                PairApproval::BothApproved => Ok(()),
                _ => Err(Error::OutcomeUnknown(
                    "grouped Block write needs its durable decision".into(),
                )),
            };
        }
        let sectors = bytes / SECTOR_BYTES;
        let cost = WriteCost {
            operations: sectors,
            bytes: sectors * key_bytes + input.map_or(0, <[u8]>::len),
        };
        index.update_pages(cost, |put| {
            for i in 0..sectors {
                let page = input
                    .and_then(|input| nonzero_page(&input[i * SECTOR_BYTES..][..SECTOR_BYTES]));
                put(&scope.sector(first + i as u64), page)?;
            }
            Ok(())
        })
    }

    pub(super) fn pair(
        &self,
        owner: &NativeBlockShard,
        [first, second]: [ReadySectorWrite<'_>; 2],
        first_done: &mut dyn FnMut(),
    ) -> Result<PairApproval> {
        let (Some(first_page), Some(second_page)) =
            (nonzero_page(first.bytes), nonzero_page(second.bytes))
        else {
            return Ok(PairApproval::Declined);
        };
        let same_access = first.access == second.access;
        if (same_access && first.offset == second.offset)
            || (!same_access
                && (!self.grouped
                    || first.access.volume == second.access.volume
                    || first.access.shard != owner.shard
                    || second.access.shard != owner.shard))
        {
            return Ok(PairApproval::Declined);
        }
        if let Err(error) = owner.check_transfer(SECTOR_BYTES) {
            return if same_access {
                Err(error)
            } else {
                Ok(PairApproval::Declined)
            };
        }
        let _request = self.write_gate()?;
        let keys = if same_access {
            let (scope, capacity) = owner.checked_journal_scope(first.access)?;
            if [first.offset, second.offset]
                .into_iter()
                .any(|offset| checked_end(capacity, offset, SECTOR_BYTES).is_err())
            {
                return Ok(PairApproval::Declined);
            }
            [
                scope.sector(first.offset / SECTOR_BYTES as u64),
                scope.sector(second.offset / SECTOR_BYTES as u64),
            ]
        } else {
            // Both attachments are read from one root under this owner's existing write gate.
            let authorize = || -> Result<_> {
                let view = owner.store.snapshot()?;
                let key = |write: ReadySectorWrite<'_>| -> Result<_> {
                    let scope = owner.access_scope(write.access)?;
                    let state = owner.load_state(view.get(scope.key())?)?;
                    state.check_access(write.access)?;
                    checked_end(state.bytes, write.offset, SECTOR_BYTES)?;
                    Ok(scope.sector(write.offset / SECTOR_BYTES as u64))
                };
                Ok([key(first)?, key(second)?])
            };
            let Ok(keys) = authorize() else {
                return Ok(PairApproval::Declined);
            };
            keys
        };
        let mut index = self.index.write().map_err(|_| poisoned())?;
        index.approve_pair([(&keys[0], first_page), (&keys[1], second_page)], || {
            self.transitions.fetch_add(1, Ordering::Relaxed);
            first_done();
        })
    }

    pub(super) fn flush(&self, owner: &NativeBlockShard, access: Access) -> Result<()> {
        let _request = self.request_gate.read().map_err(|_| poisoned())?;
        owner.checked_journal_scope(access)?;
        self.index.read().map_err(|_| poisoned())?.healthy()
    }
}

fn nonzero_page(bytes: &[u8]) -> Option<&[u8; SECTOR_BYTES]> {
    let page = <&[u8; SECTOR_BYTES]>::try_from(bytes).ok()?;
    page.iter().any(|&byte| byte != 0).then_some(page)
}

pub(super) fn poisoned() -> Error {
    Error::Corruption("pipeline sector owner lock poisoned".into())
}
