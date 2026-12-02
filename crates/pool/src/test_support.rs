#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use crate::{
    Pool,
    approval::{Owner, Runtime},
    block::NativeBlockShard,
};
use bytes::Bytes;
use contracts::files::{FileKind, FileSetAttributes};
use contracts::{
    block::{Access, Attachment, VolumeId},
    frames::{FrameCredit, FrameSink},
    replication::{ReplicaGroupId, ReplicaId, SegmentId},
    routing::{OwnerEpoch, ShardId},
};

use model::{DatasetId, Error, Result};
use placement::{MediaClass, TierRole, default_primary_affinity, replication::ReplicaTarget};
use std::{
    collections::BTreeMap,
    io::{Cursor, Read},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};
use volume::Limits;

pub(crate) fn id16(n: u8) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[15] = n;
    b
}
pub(crate) fn rep_id(n: u8) -> ReplicaId {
    ReplicaId(id16(n))
}
pub(crate) fn grp_id(n: u8) -> ReplicaGroupId {
    ReplicaGroupId(id16(n))
}
pub(crate) fn seg_id(n: u8) -> SegmentId {
    SegmentId(id16(n))
}

pub(crate) fn pattern_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.max(1);
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect()
}

pub(crate) fn create_image(dir: &Path, name: &str, bytes: u64, limits: Limits) -> Result<PathBuf> {
    let path = dir.join(name);
    drop(Pool::create_image(&path, bytes, limits)?);
    Ok(path)
}

pub(crate) fn open_shared_runtime(image: &Path) -> Result<Arc<Runtime>> {
    Ok(Owner::open_for_serving(&[image.to_path_buf()], None, Limits::default())?.into_runtime())
}

pub(crate) fn make_target_ex(
    idx: u8,
    node: &str,
    rack: Option<&str>,
    devices: &[&str],
    media_class: MediaClass,
    tier_role: TierRole,
) -> ReplicaTarget {
    ReplicaTarget {
        replica: rep_id(idx),
        pool: format!("{idx:032x}"),
        node: node.to_owned(),
        zone: None,
        rack: rack.map(str::to_owned),
        backing_devices: devices.iter().map(|d| (*d).to_owned()).collect(),
        capacity_bytes: 100 << 30,
        unavailable_bytes: 0,
        weight: 1,
        media_class,
        tier_role,
        labels: BTreeMap::new(),
        primary_affinity: default_primary_affinity(),
        draining: false,
        unhealthy: false,
    }
}

pub(crate) fn make_target(idx: u8, rack: &str) -> ReplicaTarget {
    make_target_ex(
        idx,
        &format!("node-{idx:02}"),
        Some(rack),
        &[&format!("nvme-{idx:02}")],
        MediaClass::default(),
        TierRole::default(),
    )
}

pub(crate) struct DispatchWorkers {
    runtime: Arc<Runtime>,
    handles: Vec<thread::JoinHandle<Result<()>>>,
}

impl DispatchWorkers {
    pub(crate) fn start(runtime: &Arc<Runtime>, count: usize) -> Self {
        let handles = (0..count)
            .map(|_| {
                let rt = runtime.clone();
                thread::spawn(move || -> Result<()> {
                    while !rt.is_closed_and_idle()? {
                        match rt.dispatch_batch(Duration::from_millis(10)) {
                            Ok(_) => {}
                            Err(Error::OutcomeUnknown(_)) => break,
                            Err(e) => return Err(e),
                        }
                    }
                    Ok(())
                })
            })
            .collect();
        Self {
            runtime: runtime.clone(),
            handles,
        }
    }

    pub(crate) fn shutdown(self) -> Result<()> {
        let _ = self.runtime.close_admission();
        for h in self.handles {
            let _ = h.join().expect("worker panicked");
        }
        Ok(())
    }
}

pub(crate) struct ManualClock(pub(crate) AtomicU64);

impl ManualClock {
    pub(crate) fn new(start_ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(start_ms)))
    }
    pub(crate) fn now(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }
    pub(crate) fn advance_ms(&self, delta_ms: u64) {
        self.0.fetch_add(delta_ms, Ordering::AcqRel);
    }
    pub(crate) fn advance_secs(&self, secs: u64) {
        self.advance_ms(secs * 1000);
    }
    pub(crate) fn rewind_ms(&self, target_ms: u64) {
        self.0.store(target_ms, Ordering::Release);
    }
}

impl crate::replication::Clock for ManualClock {
    fn now_ms(&self) -> u64 {
        self.now()
    }
}

pub(crate) struct PartialRead {
    pub(crate) input: Cursor<Vec<u8>>,
    pub(crate) left: usize,
}

impl Read for PartialRead {
    fn read(&mut self, output: &mut [u8]) -> std::io::Result<usize> {
        if self.left == 0 {
            return Err(std::io::Error::other("interrupted"));
        }
        let max_len = output.len().min(self.left);
        let n = self.input.read(&mut output[..max_len])?;
        self.left -= n;
        Ok(n)
    }
}

#[derive(Default)]
pub(crate) struct CollectingSink(pub(crate) Vec<u8>);

impl FrameSink for CollectingSink {
    fn frame_bytes(&self) -> usize {
        65536
    }
    fn reserve_credit(&mut self) -> Result<FrameCredit> {
        Ok(Box::new(()))
    }
    fn push(&mut self, _: FrameCredit, frame: Bytes) -> Result<()> {
        self.0.extend_from_slice(&frame);
        Ok(())
    }
}

pub(crate) fn setup_block_vol(
    pool: &Pool,
    shard: ShardId,
    vol: u8,
    epoch: u64,
    generation: u64,
    writer: u8,
    bytes: u64,
) -> Result<(NativeBlockShard, Access)> {
    let access = Access {
        volume: VolumeId([vol; 16]),
        shard,
        owner_epoch: OwnerEpoch(epoch),
        attachment: Attachment {
            generation,
            writer: [writer; 16],
        },
    };
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    owner.create_volume(access.volume, access.owner_epoch, bytes)?;
    owner.attach(access.volume, access.owner_epoch, access.attachment)?;
    Ok((owner, access))
}

pub(crate) fn create_file_inode(pool: &Pool, dataset: DatasetId, name: &str) -> Result<u64> {
    let fs = pool.filesystem(dataset, true)?;
    fs.create_node(
        fs.root(),
        name,
        FileKind::File,
        &FileSetAttributes::default(),
        None,
    )
    .map_err(|e| Error::Backend(Box::new(e)))
}
