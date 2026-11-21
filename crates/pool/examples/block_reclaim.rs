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
const COMPACTION_INTERVAL: usize = 8192;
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
    let parent = args.next().ok_or(Error::InvalidArgument(
        "usage: block_reclaim <fixture parent> [sweep|repack]",
    ))?;
    let mode = args.next().unwrap_or_else(|| "resident".into());
    let capacity = match (mode.as_str(), args.next().as_deref()) {
        ("resident", None) => 16 << 30,
        ("sweep" | "repack", Some("128")) => 128 << 20,
        ("sweep" | "repack", None | Some("192")) => 192 << 20,
        _ => {
            return Err(Error::InvalidArgument(
                "invalid raw Pool maintenance mode or fixture size",
            ));
        }
    };
    let dir = tempfile::tempdir_in(parent)?;
    let image = dir.path().join("pool.img");
    let path = dir.path().join("block-journal");
    let mut pool = Pool::create_image(&image, capacity, Limits::default())?;
    let mut store = pool.raw_store();
    store.enable_device_queue()?;
    let mut owner = NativeBlockShard::new(store.clone(), SHARD).with_sector_journal(&path)?;
    owner.create_volume(
        VOLUME,
        FENCE.owner_epoch,
        ((WINDOW + 1) * SECTOR_BYTES) as u64,
    )?;
    owner.attach(VOLUME, FENCE.owner_epoch, FENCE.attachment)?;
    owner.write(FENCE, 0, &[0x5a; SECTOR_BYTES])?;
    owner.flush(FENCE)?;
    let charge = WRITES * size_of::<u64>() + SECTOR_BYTES;
    let mut budget = store.reserve_memory(charge)?;
    let mut samples = Vec::with_capacity(WRITES);
    let mut page = [7; SECTOR_BYTES];
    let mut peak_files = 0;
    let mut peak_payload_bytes = 0;
    let mut peak_store = 0;
    let mut maintenance = 0;
    let mut maintenance_ns = 0;
    let mut max_maintenance_ns = 0;
    let mut peak_free_segments = 0;
    let mut exhausted = false;
    let mut stop_reason = "complete";
    let start = Instant::now();
    for seq in 0..WRITES {
        page[..8].copy_from_slice(&(seq as u64).to_be_bytes());
        let submitted = Instant::now();
        match owner.write(FENCE, offset(seq), &page) {
            Err(Error::Io(error))
                if mode != "resident"
                    && error.kind() == std::io::ErrorKind::StorageFull
                    && error.to_string().contains("no segment capacity") =>
            {
                exhausted = true;
                stop_reason = "raw_pool_full";
                break;
            }
            result => result?,
        }
        owner.flush(FENCE)?;
        samples.push(submitted.elapsed().as_nanos() as u64);
        if seq % 128 == 0 {
            let (count, bytes, _) = resident(&path)?;
            peak_files = peak_files.max(count);
            peak_payload_bytes = peak_payload_bytes.max(bytes);
            assert!(peak_files <= 4);
            assert!(peak_payload_bytes <= 4 * SEGMENT_BYTES);
        }
        if mode != "resident" && (seq + 1) % COMPACTION_INTERVAL == 0 {
            let started = Instant::now();
            drop(owner);
            peak_store = peak_store.max(store.budget_stats().peak_bytes);
            pool.drain(std::time::Duration::from_secs(10))?;
            let stats = if mode == "sweep" {
                pool::gc::sweep_indexed(&pool)
            } else {
                pool::gc::repack_indexed(&pool)
            };
            match stats {
                Ok(stats) => peak_free_segments = peak_free_segments.max(stats.free_segments),
                Err(Error::ResourceExhausted(reason))
                    if reason == "insufficient empty extents for index repack" =>
                {
                    exhausted = true;
                    stop_reason = "repack_headroom";
                }
                Err(error) => return Err(error),
            }
            peak_store = peak_store.max(store.budget_stats().peak_bytes);
            drop((budget, store, pool));
            pool = Pool::open(std::slice::from_ref(&image), Limits::default())?;
            store = pool.raw_store();
            store.enable_device_queue()?;
            budget = store.reserve_memory(charge)?;
            owner = NativeBlockShard::new(store.clone(), SHARD).with_sector_journal(&path)?;
            owner.read(FENCE, offset(seq), &mut page)?;
            assert_eq!(&page[..8], &(seq as u64).to_be_bytes());
            let ns = started.elapsed().as_nanos() as u64;
            maintenance += 1;
            maintenance_ns += ns;
            max_maintenance_ns = max_maintenance_ns.max(ns);
            if exhausted {
                break;
            }
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    samples.sort_unstable();
    let writes = samples.len();
    assert!(writes >= WINDOW);
    let p99 = samples[(writes * 99 - 1) / 100];
    let max = samples[writes - 1];
    let (_, bytes, newest) = resident(&path)?;
    assert!(bytes <= 4 * SEGMENT_BYTES && (exhausted || newest >= 4));
    let peak_store = peak_store.max(store.budget_stats().peak_bytes);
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
        "{{\"mode\":\"{mode}\",\"writes\":{writes},\"exhausted\":{exhausted},\"stop_reason\":\"{stop_reason}\",\"seconds\":{seconds},\"success_p99_ns\":{p99},\"success_max_ns\":{max},\"maintenance_cycles\":{maintenance},\"maintenance_ns\":{maintenance_ns},\"max_maintenance_ns\":{max_maintenance_ns},\"peak_free_segments\":{peak_free_segments},\"peak_store_bytes\":{peak_store},\"payload_bytes\":{bytes},\"sampled_peak_payload_bytes\":{peak_payload_bytes},\"peak_segment_files\":{peak_files},\"pool_allocated_bytes\":{pool_allocated_bytes},\"pool_capacity_bytes\":{capacity},\"newest_segment\":{newest},\"verified_sectors\":{}}}",
        WINDOW + 1
    );
    Ok(())
}
