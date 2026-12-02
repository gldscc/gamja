use super::{ClusterSnapshot, MAX_IN_MEMORY_HEAL_BYTES};
use contracts::replication::{ReplicaId, ShardKey, StripeManifest};
use model::{Error, Result, STRIPE_CHUNK_BYTES};
use placement::replication::ReplicaTarget;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
};
use volume::{Store, budget::MemoryLease};

pub(super) struct StripeProbe {
    pub(super) present: Vec<bool>,
    pub(super) corrupt_online: Vec<u8>,
    pub(super) missing_or_unreachable: Vec<u8>,
    pub(super) not_found_online: BTreeSet<u8>,
}

pub(super) fn probe_stripe(
    manifest: &StripeManifest,
    cluster: &ClusterSnapshot,
    verify_checksums: bool,
) -> StripeProbe {
    let total = manifest.scheme.total_shards();
    let target_by_replica: BTreeMap<ReplicaId, &ReplicaTarget> =
        cluster.targets.iter().map(|t| (t.replica, t)).collect();
    let mut present = vec![false; total];
    let mut corrupt_online = Vec::new();
    let mut missing_or_unreachable = Vec::new();
    let mut not_found_online = BTreeSet::new();

    for (idx, placement) in manifest.shards.iter().enumerate() {
        let target_unhealthy = target_by_replica
            .get(&placement.replica)
            .is_some_and(|t| t.unhealthy);
        if target_unhealthy {
            missing_or_unreachable.push(idx as u8);
            continue;
        }
        let Some(client) = cluster.stores.get(&placement.replica) else {
            missing_or_unreachable.push(idx as u8);
            continue;
        };
        let key = ShardKey {
            segment: manifest.segment,
            shard_index: idx as u8,
        };
        match client.head_shard(key, verify_checksums) {
            Ok(meta) if meta.len == manifest.shard_bytes && meta.digest == placement.digest => {
                present[idx] = true;
            }
            Ok(_) | Err(Error::Corruption(_)) => {
                corrupt_online.push(idx as u8);
            }
            Err(Error::NotFound) => {
                not_found_online.insert(idx as u8);
                missing_or_unreachable.push(idx as u8);
            }
            Err(_) => {
                missing_or_unreachable.push(idx as u8);
            }
        }
    }

    StripeProbe {
        present,
        corrupt_online,
        missing_or_unreachable,
        not_found_online,
    }
}

pub(super) fn count_cluster_nodes(targets: &[ReplicaTarget]) -> (usize, usize) {
    let mut nodes = BTreeMap::<&str, bool>::new();
    for target in targets {
        let entry = nodes.entry(target.node.as_str()).or_insert(false);
        if target.unhealthy {
            *entry = true;
        }
    }
    let total = nodes.len();
    let unhealthy = nodes.values().filter(|&&bad| bad).count();
    (unhealthy, total)
}

pub(super) enum HealBuffer {
    Memory { bytes: Vec<u8>, _lease: MemoryLease },
    TempFile { file: File, path: PathBuf },
}

impl HealBuffer {
    pub(super) fn new(store: &Store, shard_bytes: u64) -> Result<Self> {
        if shard_bytes <= MAX_IN_MEMORY_HEAL_BYTES
            && let Ok(lease) = store.reserve_memory(shard_bytes as usize)
        {
            return Ok(Self::Memory {
                bytes: Vec::with_capacity(shard_bytes as usize),
                _lease: lease,
            });
        }
        let mut nonce = [0u8; 8];
        getrandom::fill(&mut nonce).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))?;
        let path = std::env::temp_dir().join(format!(
            "gamja-tier2-heal-{:016x}.tmp",
            u64::from_be_bytes(nonce)
        ));
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        Ok(Self::TempFile { file, path })
    }

    pub(super) fn into_reader(self) -> Result<HealReader> {
        match self {
            Self::Memory { bytes, _lease } => Ok(HealReader::Memory {
                cursor: std::io::Cursor::new(bytes),
                _lease,
            }),
            Self::TempFile { mut file, path } => {
                file.flush()?;
                file.seek(SeekFrom::Start(0))?;
                Ok(HealReader::TempFile { file, path })
            }
        }
    }
}

impl Write for HealBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Memory { bytes, .. } => {
                bytes.extend_from_slice(buf);
                Ok(buf.len())
            }
            Self::TempFile { file, .. } => file.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Memory { .. } => Ok(()),
            Self::TempFile { file, .. } => file.flush(),
        }
    }
}

pub(super) enum HealReader {
    Memory {
        cursor: std::io::Cursor<Vec<u8>>,
        _lease: MemoryLease,
    },
    TempFile {
        file: File,
        path: PathBuf,
    },
}

impl Read for HealReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let cap = buf.len().min(STRIPE_CHUNK_BYTES);
        match self {
            Self::Memory { cursor, .. } => cursor.read(&mut buf[..cap]),
            Self::TempFile { file, .. } => file.read(&mut buf[..cap]),
        }
    }
}

impl Drop for HealReader {
    fn drop(&mut self) {
        if let Self::TempFile { path, .. } = self {
            let _ = fs::remove_file(path);
        }
    }
}
