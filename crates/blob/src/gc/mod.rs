mod compact;
mod mark;
mod publish;
mod stats;
pub use stats::{BlobStats, GcStats};

use crate::{index::DiskIndex, recovery::Generation, service::BlobStore};
use model::{Error, PreparedReceipt, Result};
use std::fs;

impl BlobStore {
    /// Caller must hold a complete authoritative live-root snapshot under a mutation/read-view barrier.
    /// Prepared manifests are additionally retained; active Blob operations prevent maintenance admission.
    pub fn collect_garbage(
        &self,
        live: &mut dyn Iterator<Item = Result<PreparedReceipt>>,
    ) -> Result<GcStats> {
        let _maintenance = self.maintenance()?;
        let old = self.generation()?;
        let before = self.inspect(&old)?;
        let id = old
            .id
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("data generations exhausted".into()))?;
        let buildpath = self.root.join("data").join(format!("{id:016x}"));
        if buildpath.try_exists()? {
            fs::remove_dir_all(&buildpath)?;
        }
        let new = Generation::create(&self.root, id)?;
        let markpath = new.root.join("marks");
        fs::create_dir(&markpath)?;
        let marks = DiskIndex::new(markpath.clone());
        let mut live_bytes = [0u64; 256];
        let build = (|| {
            mark::collect(self, &old, &marks, live, &mut live_bytes)?;
            let compact = compact::materialize(&old, &new, &marks, &live_bytes)?;
            fs::remove_dir_all(&markpath)?;
            Ok(compact)
        })();
        let compact = match build {
            Ok(stats) => stats,
            Err(error) => {
                let _ = fs::remove_dir_all(&buildpath);
                return Err(error);
            }
        };
        publish::publish(self, &old, &new)?;
        let after = self.inspect(&new)?;
        Ok(GcStats {
            reclaimed_pack_bytes: before.pack_bytes.saturating_sub(after.pack_bytes),
            retained_chunks: after.unique_chunks,
            reused_pack_bytes: compact.reused_pack_bytes,
            rewritten_chunk_bytes: compact.rewritten_chunk_bytes,
            before,
            after,
        })
    }
}
