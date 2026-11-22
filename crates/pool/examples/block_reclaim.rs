//! Overwrite beyond the sector payload cap through the native owner.
use contracts::{
    block::{Access, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use model::{Error, Result};
use pool::{Pool, block::NativeBlockShard};
use std::{os::unix::fs::MetadataExt, path::Path, time::Instant};
use volume::{Limits, SEGMENT_BYTES};

const WRITES: usize = 74_000;
const CAPACITY: u64 = 16 << 30;
const WINDOW: usize = 1024;
const SHARD: ShardId = ShardId(0);
const VOLUME: VolumeId = VolumeId([1; 16]);
const FENCE: Access = Access {
    volume: VOLUME,
    shard: SHARD,
    owner_epoch: OwnerEpoch(1),
    attachment: Attachment {
        generation: 1,
        writer: [2; 16],
    },
};

fn resident(path: &Path) -> Result<(usize, u64, u64)> {
    let mut count = 0;
    let mut bytes = 0;
    let mut newest = 0;
    for row in std::fs::read_dir(path)? {
        let row = row?;
        let name = row.file_name();
        if let Some(n) = name.to_str().and_then(|name| name.strip_prefix("payload-")) {
            count += 1;
            bytes += row.metadata()?.len();
            newest = newest.max(u64::from_str_radix(n, 16).expect("segment ordinal"));
        }
    }
    Ok((count, bytes, newest))
}

fn offset(seq: usize) -> u64 {
    ((seq * 583 % WINDOW + 1) * SECTOR_BYTES) as u64
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let usage = "usage: block_reclaim <fixture parent> [resident]";
    let parent = args.next().ok_or(Error::InvalidArgument(usage))?;
    if args.next().is_some_and(|mode| mode != "resident") || args.next().is_some() {
        return Err(Error::InvalidArgument(usage));
    }
    let dir = tempfile::tempdir_in(parent)?;
    let image = dir.path().join("pool.img");
    let path = dir.path().join("block-journal");
    let pool = Pool::create_image(&image, CAPACITY, Limits::default())?;
    let store = pool.raw_store();
    store.enable_device_queue()?;
    let owner = NativeBlockShard::new(store.clone(), SHARD).with_sector_journal(&path)?;
    owner.create_volume(
        VOLUME,
        FENCE.owner_epoch,
        ((WINDOW + 1) * SECTOR_BYTES) as u64,
    )?;
    owner.attach(VOLUME, FENCE.owner_epoch, FENCE.attachment)?;
    owner.write(FENCE, 0, &[0x5a; SECTOR_BYTES])?;
    owner.flush(FENCE)?;
    let charge = WRITES * size_of::<u64>() + SECTOR_BYTES;
    let budget = store.reserve_memory(charge)?;
    let mut samples = Vec::with_capacity(WRITES);
    let mut page = [7; SECTOR_BYTES];
    let mut peak_files = 0;
    let mut peak_payload_bytes = 0;
    let start = Instant::now();
    for seq in 0..WRITES {
        page[..8].copy_from_slice(&(seq as u64).to_be_bytes());
        let submitted = Instant::now();
        owner.write(FENCE, offset(seq), &page)?;
        owner.flush(FENCE)?;
        samples.push(submitted.elapsed().as_nanos() as u64);
        if seq % 128 == 0 {
            let (count, bytes, _) = resident(&path)?;
            peak_files = peak_files.max(count);
            peak_payload_bytes = peak_payload_bytes.max(bytes);
            assert!(peak_files <= 4);
            assert!(peak_payload_bytes <= 4 * SEGMENT_BYTES);
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    samples.sort_unstable();
    let writes = samples.len();
    assert!(writes >= WINDOW);
    let p99 = samples[(writes * 99 - 1) / 100];
    let max = samples[writes - 1];
    let (_, bytes, newest) = resident(&path)?;
    assert!(bytes <= 4 * SEGMENT_BYTES && newest >= 4);
    let peak_store = store.budget_stats().peak_bytes;
    let pool_allocated_bytes = std::fs::metadata(&image)?.blocks() * 512;
    drop((samples, budget, owner, store, pool));
    let pool = Pool::open(&[image], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), SHARD).with_sector_journal(&path)?;
    owner.read(FENCE, 0, &mut page)?;
    assert_eq!(page, [0x5a; SECTOR_BYTES]);
    for seq in writes - WINDOW..writes {
        owner.read(FENCE, offset(seq), &mut page)?;
        assert_eq!(&page[..8], &(seq as u64).to_be_bytes());
        assert!(page[8..].iter().all(|&byte| byte == 7));
    }
    println!(
        "{{\"mode\":\"resident\",\"writes\":{writes},\"seconds\":{seconds},\"success_p99_ns\":{p99},\"success_max_ns\":{max},\"peak_store_bytes\":{peak_store},\"payload_bytes\":{bytes},\"sampled_peak_payload_bytes\":{peak_payload_bytes},\"peak_segment_files\":{peak_files},\"pool_allocated_bytes\":{pool_allocated_bytes},\"pool_capacity_bytes\":{CAPACITY},\"newest_segment\":{newest},\"verified_sectors\":{}}}",
        WINDOW + 1
    );
    Ok(())
}
