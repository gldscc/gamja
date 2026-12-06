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

pub(crate) struct TempHealFile {
    file: Option<File>,
    path: PathBuf,
}

impl TempHealFile {
    fn create() -> Result<Self> {
        let nonce = crate::sealer::random_nonce_u64()?;
        let path = std::env::temp_dir().join(format!("gamja-tier2-heal-{nonce:016x}.tmp"));
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        Ok(Self {
            file: Some(file),
            path,
        })
    }

    fn file_mut(&mut self) -> std::io::Result<&mut File> {
        self.file
            .as_mut()
            .ok_or_else(|| std::io::Error::other("heal temp file closed"))
    }
}

impl Drop for TempHealFile {
    fn drop(&mut self) {
        let _ = self.file.take();
        let _ = fs::remove_file(&self.path);
    }
}

pub(crate) enum HealBuffer {
    Memory { bytes: Vec<u8>, _lease: MemoryLease },
    TempFile(TempHealFile),
}

impl HealBuffer {
    #[cfg(test)]
    pub(crate) fn temp_path_for_test(&self) -> Option<&std::path::Path> {
        match self {
            Self::TempFile(temp) => Some(temp.path.as_path()),
            Self::Memory { .. } => None,
        }
    }

    pub(crate) fn new(store: &Store, shard_bytes: u64) -> Result<Self> {
        if shard_bytes <= MAX_IN_MEMORY_HEAL_BYTES
            && let Ok(lease) = store.reserve_memory(shard_bytes as usize)
        {
            return Ok(Self::Memory {
                bytes: Vec::with_capacity(shard_bytes as usize),
                _lease: lease,
            });
        }
        Ok(Self::TempFile(TempHealFile::create()?))
    }

    pub(super) fn into_reader(mut self) -> Result<HealReader> {
        match &mut self {
            Self::Memory { .. } => {
                let Self::Memory { bytes, _lease } = self else {
                    unreachable!();
                };
                Ok(HealReader::Memory {
                    cursor: std::io::Cursor::new(bytes),
                    _lease,
                })
            }
            Self::TempFile(temp) => {
                let file = temp.file_mut()?;
                file.flush()?;
                file.seek(SeekFrom::Start(0))?;
                let Self::TempFile(temp) = self else {
                    unreachable!();
                };
                Ok(HealReader::TempFile(temp))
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
            Self::TempFile(temp) => temp.file_mut()?.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Memory { .. } => Ok(()),
            Self::TempFile(temp) => temp.file_mut()?.flush(),
        }
    }
}

pub(super) enum HealReader {
    Memory {
        cursor: std::io::Cursor<Vec<u8>>,
        _lease: MemoryLease,
    },
    TempFile(TempHealFile),
}

impl Read for HealReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let cap = buf.len().min(STRIPE_CHUNK_BYTES);
        match self {
            Self::Memory { cursor, .. } => cursor.read(&mut buf[..cap]),
            Self::TempFile(temp) => temp.file_mut()?.read(&mut buf[..cap]),
        }
    }
}
