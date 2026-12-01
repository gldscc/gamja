use super::*;
use contracts::block::VolumeId;
use pool::{Pool, block::NativeBlockShard};
use std::path::Path;
use volume::Limits;

const VOLUME: VolumeId = VolumeId([4; 16]);
const FIRST: ShardId = ShardId(3);
const SECOND: ShardId = ShardId(17);
const EPOCH: OwnerEpoch = OwnerEpoch(12);
const ATT: Attachment = Attachment {
    generation: 1,
    writer: [1; 16],
};
const BYTES: usize = 4 * SECTOR_BYTES;

fn layout() -> Result<VolumeLayout> {
    VolumeLayout::new(
        VOLUME,
        BYTES as u64,
        (2 * SECTOR_BYTES) as u64,
        vec![FIRST, SECOND],
    )
}

fn owner(path: &Path, shard: ShardId) -> Result<Arc<NativeBlockShard>> {
    let pool = Pool::create_image(path, 128 << 20, Limits::default())?;
    let o = NativeBlockShard::new(pool.raw_store(), shard);
    o.create_volume(VOLUME, EPOCH, layout()?.shard_bytes(shard).unwrap())?;
    o.attach(VOLUME, EPOCH, ATT)?;
    Ok(Arc::new(o))
}

fn routes(
    a: Arc<NativeBlockShard>,
    b: Arc<NativeBlockShard>,
    b_epoch: OwnerEpoch,
) -> Result<Arc<OwnerMap<BlockRoute>>> {
    Ok(Arc::new(OwnerMap::new(
        11,
        [
            (
                FIRST,
                BlockRoute {
                    owner_epoch: EPOCH,
                    owner: a,
                },
            ),
            (
                SECOND,
                BlockRoute {
                    owner_epoch: b_epoch,
                    owner: b,
                },
            ),
        ],
    )?))
}

#[test]
fn direct_stripe_dispatch_reopens_and_a_partial_mutation_is_never_retried() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (p1, p2) = (dir.path().join("first.img"), dir.path().join("second.img"));
    let (first, second) = (owner(&p1, FIRST)?, owner(&p2, SECOND)?);
    let missing = Arc::new(OwnerMap::new(
        1,
        [(
            FIRST,
            BlockRoute {
                owner_epoch: EPOCH,
                owner: first.clone(),
            },
        )],
    )?);
    assert!(BlockFrontend::new(layout()?, missing, ATT).is_err());

    let fe = BlockFrontend::new(
        layout()?,
        routes(first.clone(), second.clone(), EPOCH)?,
        ATT,
    )?;
    let input = vec![0x7B; 2 * SECTOR_BYTES];
    fe.write(SECTOR_BYTES as u64, &input)?;
    fe.flush()?;

    let stale = BlockFrontend::new(
        layout()?,
        routes(first, second, OwnerEpoch(EPOCH.0 + 1))?,
        ATT,
    )?;
    let next = vec![0x9A; 2 * SECTOR_BYTES];
    assert!(matches!(
        stale.write(SECTOR_BYTES as u64, &next),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(matches!(
        stale.write_and_flush(SECTOR_BYTES as u64, &next[..SECTOR_BYTES]),
        Err(Error::OutcomeUnknown(_))
    ));
    drop((fe, stale));

    let (s1, s2) = (
        Pool::open(&[p1], Limits::default())?,
        Pool::open(&[p2], Limits::default())?,
    );
    let fe = BlockFrontend::new(
        layout()?,
        routes(
            Arc::new(NativeBlockShard::new(s1.raw_store(), FIRST)),
            Arc::new(NativeBlockShard::new(s2.raw_store(), SECOND)),
            EPOCH,
        )?,
        ATT,
    )?;
    let mut out = vec![0xFF; BYTES];
    fe.read(0, &mut out)?;
    assert!(
        out[..SECTOR_BYTES].iter().all(|&b| b == 0)
            && out[3 * SECTOR_BYTES..].iter().all(|&b| b == 0)
    );
    assert_eq!(&out[SECTOR_BYTES..2 * SECTOR_BYTES], &next[..SECTOR_BYTES]);
    assert_eq!(
        &out[2 * SECTOR_BYTES..3 * SECTOR_BYTES],
        &input[..SECTOR_BYTES]
    );
    Ok(())
}
