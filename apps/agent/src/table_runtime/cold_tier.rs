//! Cold Tier 2 `LRC(12,2,2)` / erasure-coded adapter implementing `ColdVectorTierPort`
//! over `replication::{SegmentSealer, ErasureReader, ManifestStore}`.

use contracts::replication::{
    ErasureScheme, ReplicaGroupId, ReplicaId, SegmentId, ShardStore, StripeManifest,
};
use model::Result;
use parking_lot::{Mutex, MutexGuard};
use placement::replication::ReplicaTarget;
use replication::{ErasureReader, ManifestStore, SealRequest, SegmentSealer};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::PathBuf,
    sync::Arc,
};
use table::engine::vector_tiering::ColdVectorTierPort;
use volume::Store;

/// In-memory [`ManifestStore`] for standalone or test-wired Cold Tier 2 vector segments.
#[derive(Debug, Default)]
pub struct InMemoryManifestStore {
    manifests: Mutex<BTreeMap<SegmentId, StripeManifest>>,
}

impl InMemoryManifestStore {
    fn lock_manifests(&self) -> MutexGuard<'_, BTreeMap<SegmentId, StripeManifest>> {
        self.manifests.lock()
    }
}

impl ManifestStore for InMemoryManifestStore {
    fn get_manifest(&self, segment: SegmentId) -> Result<Option<StripeManifest>> {
        Ok(self.lock_manifests().get(&segment).cloned())
    }

    fn list_manifests(
        &self,
        after: Option<SegmentId>,
        limit: usize,
    ) -> Result<Vec<StripeManifest>> {
        let guard = self.lock_manifests();
        Ok(guard
            .iter()
            .filter(|&(seg, _)| after.is_none_or(|a| *seg > a))
            .take(limit)
            .map(|(_, m)| m.clone())
            .collect())
    }

    fn commit_manifest(
        &self,
        manifest: &StripeManifest,
        expected_epoch: Option<u64>,
    ) -> Result<()> {
        manifest.validate()?;
        let mut guard = self.lock_manifests();
        if let Some(expected) = expected_epoch {
            let current = guard.get(&manifest.segment).map_or(0, |m| m.manifest_epoch);
            if current != expected {
                return Err(model::Error::Conflict(
                    "ColdVectorTier manifest epoch mismatch".into(),
                ));
            }
        }
        guard.insert(manifest.segment, manifest.clone());
        Ok(())
    }

    fn delete_manifest(&self, segment: SegmentId, expected_epoch: Option<u64>) -> Result<bool> {
        let mut guard = self.lock_manifests();
        if let Some(expected) = expected_epoch
            && let Some(cur) = guard.get(&segment)
            && cur.manifest_epoch != expected
        {
            return Err(model::Error::Conflict(
                "ColdVectorTier manifest epoch mismatch".into(),
            ));
        }
        Ok(guard.remove(&segment).is_some())
    }

    fn count_manifests(&self) -> Result<u64> {
        Ok(self.lock_manifests().len() as u64)
    }
}

/// Cold Tier 2 adapter backing SPFresh vector segments with `replication` erasure coding.
///
/// Automatically selects `ErasureScheme::LRC_12_2_2` when at least 16 eligible failure-domain
/// targets are supplied and no explicit scheme override is provided.
pub struct PoolColdVectorTier {
    sealer: Arc<SegmentSealer>,
    reader: ErasureReader<'static>,
    group: ReplicaGroupId,
    scheme: ErasureScheme,
    targets: Vec<ReplicaTarget>,
    stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
    manifests: Arc<dyn ManifestStore>,
}

/// Construction parameters for [`PoolColdVectorTier::new`].
pub struct ColdTierArgs {
    pub store: Arc<Store>,
    pub scratch_root: PathBuf,
    pub group: ReplicaGroupId,
    pub configured_scheme: Option<ErasureScheme>,
    pub targets: Vec<ReplicaTarget>,
    pub stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>>,
    pub manifests: Option<Arc<dyn ManifestStore>>,
}

impl PoolColdVectorTier {
    /// Creates a new `PoolColdVectorTier` backed by `SegmentSealer` and `ErasureReader`.
    pub fn new(args: ColdTierArgs) -> Result<Self> {
        args.group.validate()?;
        let eligible_domains = count_eligible_domains(&args.targets);
        let scheme = match args.configured_scheme {
            Some(s) => s,
            None if eligible_domains >= ErasureScheme::LRC_12_2_2.total_shards() => {
                ErasureScheme::LRC_12_2_2
            }
            None if eligible_domains >= ErasureScheme::RS_4_2.total_shards() => {
                ErasureScheme::RS_4_2
            }
            None => ErasureScheme::RS_2_1,
        };
        scheme.validate()?;
        let sealer = Arc::new(SegmentSealer::new(args.store.clone(), args.scratch_root)?);
        let reader = ErasureReader::new(args.store, args.stores.clone());
        let manifests = args
            .manifests
            .unwrap_or_else(|| Arc::new(InMemoryManifestStore::default()));
        Ok(Self {
            sealer,
            reader,
            group: args.group,
            scheme,
            targets: args.targets,
            stores: args.stores,
            manifests,
        })
    }

    /// Returns a reference to the underlying [`ManifestStore`].
    pub fn manifests(&self) -> &Arc<dyn ManifestStore> {
        &self.manifests
    }

    /// Returns a reference to the underlying [`ErasureReader`].
    pub fn reader(&self) -> &ErasureReader<'static> {
        &self.reader
    }
}

fn count_eligible_domains(targets: &[ReplicaTarget]) -> usize {
    let mut nodes = BTreeSet::new();
    for t in targets {
        if !t.draining && !t.unhealthy {
            nodes.insert(t.node.as_str());
        }
    }
    nodes.len()
}

impl ColdVectorTierPort for PoolColdVectorTier {
    fn scheme(&self) -> ErasureScheme {
        self.scheme
    }

    fn seal_segment(&self, segment_id: SegmentId, bytes: &[u8]) -> Result<StripeManifest> {
        self.sealer.seal_bytes(
            bytes,
            SealRequest {
                group: self.group,
                segment: segment_id,
                scheme: self.scheme,
                targets: &self.targets,
                exclude_replicas: &BTreeSet::new(),
                stores: &self.stores,
                manifests: self.manifests.as_ref(),
            },
        )
    }

    fn read_range_direct(
        &self,
        manifest: &StripeManifest,
        offset: u64,
        length: u64,
        expected_digest: Option<[u8; 32]>,
        output: &mut dyn Write,
    ) -> Result<u64> {
        let report =
            self.reader
                .read_range_direct(manifest, offset, length, expected_digest, output)?;
        Ok(if report.range_bytes_fetched > 0 {
            report.range_bytes_fetched
        } else {
            length
        })
    }
}
