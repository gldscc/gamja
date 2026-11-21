//! Isolate the approval and checkpoint costs of pre-ready 4 KiB requests.
use std::{path::Path, sync::Arc, time::Instant};
use volume::{
    Error, Limits, PAGE_BYTES, Result, Store,
    device::{Group, IoOp},
    journal::{Index, Shard},
};

const WRITES: usize = 8192;
const WINDOW: usize = 1024;
const CHECKPOINT_WRITES: usize = 32;
const SHARD_BYTES: u64 = 64 << 20;

fn main() -> Result<()> {
    let [parent, mode]: [String; 2] = std::env::args()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| {
            Error::InvalidArgument("usage: paired_index <parent> <single|pair|pair-live>")
        })?;
    let width = match mode.as_str() {
        "single" => 1,
        "pair" | "pair-live" => 2,
        _ => return Err(Error::InvalidArgument("unknown approval mode")),
    };
    let projected = mode == "pair-live";
    let fixture = tempfile::tempdir_in(parent)?;
    let pool = fixture.path().join("pool.img");
    let path = fixture.path().join("shard");
    let store = Arc::new(Store::new(
        Group::create_image(&pool, 64 << 20)?,
        Limits::default(),
    )?);
    let index = open_index(
        Shard::create(&path, store.clone(), 0, SHARD_BYTES)?,
        projected,
    )?;
    store.enable_device_queue()?;
    let budget = store.reserve_memory(WRITES * size_of::<u64>() + 2 * PAGE_BYTES)?;
    let mut latency = Vec::with_capacity(WRITES);
    let mut first = [7; PAGE_BYTES];
    let mut second = [9; PAGE_BYTES];
    let mut checkpoints = 0;
    let start = Instant::now();
    for seq in 0..WRITES / 2 {
        let offset = ((seq * 583 + 37) % WINDOW) as u64;
        let keys = [offset.to_be_bytes(), (offset + WINDOW as u64).to_be_bytes()];
        fill(&mut first, seq);
        fill(&mut second, seq);
        if width == 2 {
            let submitted = Instant::now();
            index.put_pair([(&keys[0], &first), (&keys[1], &second)])?;
            latency.extend([submitted.elapsed().as_nanos() as u64; 2]);
        } else {
            for (key, value) in keys.iter().zip([&first, &second]) {
                let submitted = Instant::now();
                index.put(key, value)?;
                latency.push(submitted.elapsed().as_nanos() as u64);
            }
        }
        if (seq + 1) * 2 % CHECKPOINT_WRITES == 0 {
            let records = CHECKPOINT_WRITES / width;
            assert_eq!(index.checkpoint(records)?, records);
            checkpoints += 1;
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    latency.sort_unstable();
    let mut counts = [0; IoOp::ALL.len()];
    let mut write_bytes = 0;
    for device in store.device_io_stats()? {
        for (op, count) in IoOp::ALL.into_iter().zip(&mut counts) {
            let entry = device.by_op[op as usize];
            *count += entry.operations;
            if matches!(op, IoOp::Write | IoOp::DurableWrite) {
                write_bytes += entry.completed_bytes;
            }
        }
    }
    let peak = store.budget_stats().peak_bytes;
    let payload_file_bytes = std::fs::metadata(path.join("payload"))?.len();
    let p99 = latency[(WRITES * 99 - 1) / 100];
    drop((latency, budget, index, store));
    let verified = verify(&pool, &path, projected)?;
    println!(
        "{{\"mode\":\"{mode}\",\"writes\":{WRITES},\"checkpoints\":{checkpoints},\"seconds\":{seconds},\"ops_s\":{},\"p99_ns\":{},\"flush_calls\":{},\"durable_writes\":{},\"completed_write_bytes\":{write_bytes},\"payload_file_bytes\":{payload_file_bytes},\"peak_store_bytes\":{peak},\"verified_keys\":{verified}}}",
        WRITES as f64 / seconds,
        p99,
        counts[IoOp::Flush as usize],
        counts[IoOp::DurableWrite as usize],
    );
    Ok(())
}

fn fill(bytes: &mut [u8], sequence: usize) {
    bytes[..8].copy_from_slice(&(sequence as u64).to_be_bytes());
}

fn open_index(shard: Shard, projected: bool) -> Result<Index> {
    if projected {
        Index::with_live_projection(shard)
    } else {
        Ok(Index::new(shard))
    }
}

fn verify(pool: &Path, path: &Path, projected: bool) -> Result<usize> {
    let store = Arc::new(Store::new(
        Group::open(&[pool.to_path_buf()])?,
        Limits::default(),
    )?);
    let index = open_index(Shard::open(path, store, 0)?, projected)?;
    let mut output = [0; PAGE_BYTES];
    let last = WRITES / 2;
    for seq in last - WINDOW..last {
        let offset = ((seq * 583 + 37) % WINDOW) as u64;
        for (key, byte) in [(offset, 7), (offset + WINDOW as u64, 9)] {
            let extent = index
                .get(&key.to_be_bytes())?
                .expect("checkpoint omitted a write");
            index.read(extent, &mut output)?;
            assert_eq!(&output[..8], &(seq as u64).to_be_bytes());
            assert!(output[8..].iter().all(|&v| v == byte));
        }
    }
    Ok(2 * WINDOW)
}
