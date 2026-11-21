use super::*;
use contracts::block::VolumeId;
use pool::{Pool, block::NativeBlockShard};
use std::path::Path;
use volume::Limits;

const VOLUME: VolumeId = VolumeId([4; 16]);
const FIRST: ShardId = ShardId(3);
const SECOND: ShardId = ShardId(17);
const OWNER_EPOCH: OwnerEpoch = OwnerEpoch(12);
const ATTACHMENT: Attachment = Attachment {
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
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    owner.create_volume(VOLUME, OWNER_EPOCH, layout()?.shard_bytes(shard).unwrap())?;
    owner.attach(VOLUME, OWNER_EPOCH, ATTACHMENT)?;
    Ok(Arc::new(owner))
}

fn routes(
    first: Arc<NativeBlockShard>,
    second: Arc<NativeBlockShard>,
    second_epoch: OwnerEpoch,
) -> Result<Arc<OwnerMap<BlockRoute>>> {
    Ok(Arc::new(OwnerMap::new(
        11,
        [
            (
                FIRST,
                BlockRoute {
                    owner_epoch: OWNER_EPOCH,
                    owner: first,
                },
            ),
            (
                SECOND,
                BlockRoute {
                    owner_epoch: second_epoch,
                    owner: second,
                },
            ),
        ],
    )?))
}

#[test]
fn direct_stripe_dispatch_reopens_and_a_partial_mutation_is_never_retried() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let source = dir.path().join("first.img");
    let target = dir.path().join("second.img");
    let first = owner(&source, FIRST)?;
    let second = owner(&target, SECOND)?;
    let missing = Arc::new(OwnerMap::new(
        1,
        [(
            FIRST,
            BlockRoute {
                owner_epoch: OWNER_EPOCH,
                owner: first.clone(),
            },
        )],
    )?);
    assert!(BlockFrontend::new(layout()?, missing, ATTACHMENT).is_err());

    let frontend = BlockFrontend::new(
        layout()?,
        routes(first.clone(), second.clone(), OWNER_EPOCH)?,
        ATTACHMENT,
    )?;
    let input = vec![0x7B; 2 * SECTOR_BYTES];
    frontend.write(SECTOR_BYTES as u64, &input)?;
    frontend.flush()?;

    let stale = BlockFrontend::new(
        layout()?,
        routes(first, second, OwnerEpoch(OWNER_EPOCH.0 + 1))?,
        ATTACHMENT,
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
    drop((frontend, stale));

    let source = Pool::open(&[source], Limits::default())?;
    let target = Pool::open(&[target], Limits::default())?;
    let frontend = BlockFrontend::new(
        layout()?,
        routes(
            Arc::new(NativeBlockShard::new(source.raw_store(), FIRST)),
            Arc::new(NativeBlockShard::new(target.raw_store(), SECOND)),
            OWNER_EPOCH,
        )?,
        ATTACHMENT,
    )?;
    let mut output = vec![0xFF; BYTES];
    frontend.read(0, &mut output)?;
    assert!(output[..SECTOR_BYTES].iter().all(|&byte| byte == 0));
    assert_eq!(
        &output[SECTOR_BYTES..2 * SECTOR_BYTES],
        &next[..SECTOR_BYTES]
    );
    assert_eq!(
        &output[2 * SECTOR_BYTES..3 * SECTOR_BYTES],
        &input[..SECTOR_BYTES]
    );
    assert!(output[3 * SECTOR_BYTES..].iter().all(|&byte| byte == 0));
    Ok(())
}
