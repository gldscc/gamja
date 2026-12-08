//! Multi-disk (`K = 4`) multi-stripe `(VolumeId, ShardId)` block routing plus background
//! cold-frame tiering (`Sweep::convert`) and reclamation (`Sweep::step`) through
//! `MicroStoreBlockRouter::checkpoint_background`.

use super::*;

const FRAME: usize = SECTOR_BYTES * 4;
const FRAMES: usize = 2;
const STRIPE_BASE: u32 = 10;

fn cold_router(fx: &MultiDiskFixture) -> Result<Arc<MicroStoreBlockRouter>> {
    Ok(Arc::new(MicroStoreBlockRouter::new(
        Arc::clone(&fx.router),
        MicroStoreBlockRouterConfig {
            pool_id: fx.owner.raw_store().id(),
            cold: Some(pool::block::ColdConfig::new(FRAME, 0)?),
            standalone_attachment_recovery: false,
        },
    )))
}

fn drive_until(
    router: &MicroStoreBlockRouter,
    done: impl Fn(pool::block::ColdStats) -> bool,
) -> Result<pool::block::ColdStats> {
    for _ in 0..4096 {
        if let Some(stats) = router.cold_stats()
            && done(stats)
        {
            return Ok(stats);
        }
        router.checkpoint_background()?;
    }
    Ok(router.cold_stats().unwrap_or_default())
}

#[test]
fn k4_multistripe_routing_and_background_cold_tiering_reclaims_across_all_shards() -> Result<()> {
    let fx = MultiDiskFixture::open(4)?;
    let router = cold_router(&fx)?;
    assert!(router.has_background_checkpoint());
    assert_eq!(
        router.background_checkpoint_interval(),
        Some(pool::block::COLD_SCAN_INTERVAL)
    );
    let shards = fx.router.shards();
    let expected_io = shards
        .iter()
        .map(|ms| pool::block::max_io_bytes_for(ms.store.limits()))
        .min()
        .unwrap();
    assert_eq!(router.max_io_bytes(), expected_io);

    let epoch = OwnerEpoch(1);
    let att = Attachment {
        generation: 1,
        writer: [0xc1; 16],
    };
    // Volume `s` lives on MicroStoreShard `s` under its own block stripe `STRIPE_BASE + s`.
    let mut accesses = Vec::new();
    for s in 0..4u32 {
        let stripe = ShardId(STRIPE_BASE + s);
        let volume = fx.find_volume_id_for_shard(s, 0x60 + s as u8);
        let admin = router.stripe_admin(stripe);
        admin.create(volume, epoch, (FRAME * FRAMES) as u64)?;
        admin.grant(volume, epoch, att)?;
        let access = Access {
            volume,
            shard: stripe,
            owner_epoch: epoch,
            attachment: att,
        };
        for f in 0..FRAMES {
            router.write_and_flush(access, (f * FRAME) as u64, &vec![s as u8 + 1; FRAME])?;
        }
        accesses.push(access);
    }
    for (s, access) in accesses.iter().enumerate() {
        for (i, ms) in shards.iter().enumerate() {
            let stored =
                pool::block::get_block_volume(&ms.store, Some(access.shard), access.volume)?;
            assert_eq!(
                stored.is_some(),
                i == s,
                "volume {s} must live only on shard {s}"
            );
        }
        assert_eq!(
            pool::block::active_block_shards(&shards[s].store)?,
            vec![access.shard]
        );
        // A stripe mismatch never reaches another stripe's owner state.
        let wrong = Access {
            shard: ShardId(STRIPE_BASE + 99),
            ..*access
        };
        assert!(router.read(wrong, 0, &mut vec![0; SECTOR_BYTES]).is_err());
    }

    let total = (4 * FRAMES) as u64;
    let published = drive_until(&router, |s| s.frames_published >= total)?;
    assert_eq!(published.frames_published, total, "every shard tiers cold");
    for (s, access) in accesses.iter().enumerate() {
        let mut out = vec![0; FRAME * FRAMES];
        router.read(*access, 0, &mut out)?;
        assert!(out.iter().all(|b| *b == s as u8 + 1));
    }

    // Overwriting frame 0 on every volume unreferences its cold frame; the background loop
    // reclaims it on every shard.
    for (s, access) in accesses.iter().enumerate() {
        router.write_and_flush(*access, 0, &vec![0xe0 + s as u8; FRAME])?;
    }
    let reclaimed = drive_until(&router, |s| s.frames_reclaimed >= 4)?;
    assert!(reclaimed.frames_reclaimed >= 4, "every shard reclaims");
    for (s, access) in accesses.iter().enumerate() {
        let mut out = vec![0; FRAME * FRAMES];
        router.read(*access, 0, &mut out)?;
        assert!(out[..FRAME].iter().all(|b| *b == 0xe0 + s as u8));
        assert!(out[FRAME..].iter().all(|b| *b == s as u8 + 1));
    }
    Ok(())
}
