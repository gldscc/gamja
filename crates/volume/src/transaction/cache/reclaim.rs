//! Elastic `Reclaimer` implementation yielding resident pages in strict ROI order.

use std::sync::{Arc, atomic::Ordering};

use crate::budget::Reclaimer;

use super::{
    Cache,
    shard::{CachedPage, ENTRY_BYTES, ReclaimTier},
};

const RECLAIM_ORDER: [ReclaimTier; 4] = [
    ReclaimTier::Small,
    ReclaimTier::MainColdRegular,
    ReclaimTier::MainWarmRegular,
    ReclaimTier::Branch,
];

impl Cache {
    fn reclaim_tier_pass(
        &self,
        tier: ReclaimTier,
        pass: usize,
        deficit_bytes: usize,
        freed_bytes: &mut usize,
        victims: &mut Vec<Arc<CachedPage>>,
    ) -> usize {
        let shard_count = self.shards.len();
        let remaining_pages = (deficit_bytes - *freed_bytes).div_ceil(ENTRY_BYTES);
        let per_shard = if pass == 0 {
            remaining_pages.div_ceil(shard_count)
        } else {
            remaining_pages
        };
        let start = self.reclaim_cursor.fetch_add(1, Ordering::Relaxed) & self.shard_mask;
        let mut tier_freed = 0usize;

        for offset in 0..shard_count {
            if *freed_bytes >= deficit_bytes {
                break;
            }
            let still_needed = (deficit_bytes - *freed_bytes).div_ceil(ENTRY_BYTES);
            let want = per_shard.min(still_needed);
            let idx = (start + offset) & self.shard_mask;
            let evicted_count = {
                let mut guard = self.shards[idx].lock.write();
                guard.reclaim_tier(tier, want, victims)
            };
            if evicted_count > 0 && matches!(tier, ReclaimTier::Branch) {
                self.clear_epoch.fetch_add(1, Ordering::SeqCst);
            }
            // Drop evicted leases strictly outside every shard lock.
            for victim in victims.drain(..) {
                if let Some(owned) = Arc::into_inner(victim) {
                    drop(owned);
                    *freed_bytes = freed_bytes.saturating_add(ENTRY_BYTES);
                    tier_freed = tier_freed.saturating_add(ENTRY_BYTES);
                }
            }
        }
        tier_freed
    }
}

impl Reclaimer for Cache {
    fn reclaim(&self, deficit_bytes: usize) -> usize {
        if deficit_bytes == 0 || self.shards.is_empty() {
            return 0;
        }
        let mut freed_bytes = 0usize;
        let mut victims: Vec<Arc<CachedPage>> = Vec::new();

        for tier in RECLAIM_ORDER {
            for pass in 0..2 {
                if freed_bytes >= deficit_bytes {
                    return freed_bytes;
                }
                let tier_freed = self.reclaim_tier_pass(
                    tier,
                    pass,
                    deficit_bytes,
                    &mut freed_bytes,
                    &mut victims,
                );
                if tier_freed == 0 {
                    break;
                }
            }
        }
        freed_bytes
    }
}
