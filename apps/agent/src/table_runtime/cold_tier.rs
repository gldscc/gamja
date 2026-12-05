//! Cold Tier 2 `LRC(12,2,2)` / erasure-coded adapter implementing `ColdVectorTierPort`
//! over `replication::{SegmentSealer, ErasureReader, ManifestStore}`.

use contracts::replication::{
    ErasureScheme, ReplicaGroupId, ReplicaId, SegmentId, ShardStore, StripeManifest,
};
use model::Result;
use placement::{ClusterMap, replication::ReplicaTarget};
use replication::{ErasureReader, ManifestStore, SealRequest, SegmentSealer};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::PathBuf,
    sync::Arc,
};
use table::engine::vector_tiering::ColdVectorTierPort;
use volume::Store;

/// Test-only in-memory [`ManifestStore`] for unit-testing Cold Tier 2 vector segments.
#[cfg(test)]
#[derive(Debug, Default)]
pub struct InMemoryManifestStore {
    manifests: parking_lot::Mutex<BTreeMap<SegmentId, StripeManifest>>,
}

#[cfg(test)]
impl InMemoryManifestStore {
    fn lock_manifests(&self) -> parking_lot::MutexGuard<'_, BTreeMap<SegmentId, StripeManifest>> {
        self.manifests.lock()
    }
}

#[cfg(test)]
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
                return Err(contracts::table::TableConflict::ColdTierManifestEpochMismatch.into());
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
            return Err(contracts::table::TableConflict::ColdTierManifestEpochMismatch.into());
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
    cluster_map: Option<ClusterMap>,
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
    pub manifests: Arc<dyn ManifestStore>,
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
        let cluster_map = ClusterMap::build(1, args.targets.clone(), BTreeMap::new()).ok();
        Ok(Self {
            sealer,
            reader,
            group: args.group,
            scheme,
            targets: args.targets,
            cluster_map,
            stores: args.stores,
            manifests: args.manifests,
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
            }
            .with_cluster_map(self.cluster_map.as_ref()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use replication::{LocalShardStore, ReplState};
    use volume::Limits;

    type ShardStoreMap = BTreeMap<ReplicaId, Arc<dyn ShardStore>>;

    fn make_targets_and_stores(
        root: &std::path::Path,
        store: &Arc<Store>,
    ) -> Result<(Vec<ReplicaTarget>, ShardStoreMap)> {
        let mut targets = Vec::new();
        let mut stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = BTreeMap::new();
        for i in 1..=3u8 {
            let mut id = [0u8; 16];
            id[15] = i;
            let rid = ReplicaId(id);
            let local = Arc::new(LocalShardStore::open(
                rid,
                root.join(format!("shard-{i}")),
                store.clone(),
            )?);
            targets.push(ReplicaTarget {
                replica: rid,
                pool: format!("{i:032x}"),
                node: format!("node-{i:02}"),
                zone: None,
                rack: Some(format!("rack-{i}")),
                backing_devices: vec![format!("nvme-{i:02}")],
                capacity_bytes: 100 << 30,
                unavailable_bytes: 0,
                weight: 1,
                media_class: Default::default(),
                tier_role: Default::default(),
                labels: BTreeMap::new(),
                primary_affinity: placement::default_primary_affinity(),
                draining: false,
                unhealthy: false,
            });
            stores.insert(rid, local);
        }
        Ok((targets, stores))
    }

    #[test]
    fn cold_tier_uses_explicit_durable_and_test_manifest_stores() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let store =
            pool::Pool::create_image(dir.path().join("cold.img"), 16 << 20, Limits::default())?
                .raw_store();
        let (targets, stores) = make_targets_and_stores(dir.path(), &store)?;
        let durable: Arc<dyn ManifestStore> = Arc::new(ReplState::new(store.clone()));
        let tier = PoolColdVectorTier::new(ColdTierArgs {
            store: store.clone(),
            scratch_root: dir.path().join("scratch-durable"),
            group: ReplicaGroupId([7; 16]),
            configured_scheme: Some(ErasureScheme::RS_2_1),
            targets: targets.clone(),
            stores: stores.clone(),
            manifests: durable.clone(),
        })?;
        let seg = SegmentId([42; 16]);
        let manifest = tier.seal_segment(seg, &[0x5a; 8192])?;
        assert_eq!(
            ReplState::new(store.clone()).get_manifest(seg)?,
            Some(manifest.clone())
        );
        assert_eq!(tier.manifests().count_manifests()?, 1);

        let mem = Arc::new(InMemoryManifestStore::default());
        let mem_tier = PoolColdVectorTier::new(ColdTierArgs {
            store,
            scratch_root: dir.path().join("scratch-mem"),
            group: ReplicaGroupId([8; 16]),
            configured_scheme: Some(ErasureScheme::RS_2_1),
            targets,
            stores,
            manifests: mem.clone(),
        })?;
        let seg2 = SegmentId([99; 16]);
        let m2 = mem_tier.seal_segment(seg2, &[0xa5; 4096])?;
        assert_eq!(mem.get_manifest(seg2)?, Some(m2));
        assert_eq!(mem.list_manifests(None, 8)?.len(), 1);
        assert!(mem.delete_manifest(seg2, Some(1))?);
        assert_eq!(mem.count_manifests()?, 0);
        Ok(())
    }
}
