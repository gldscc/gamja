//! Compare two ordered sync calls with a lookahead publication in the same journal layout.
use std::{path::Path, sync::Arc, time::Instant};
use volume::{
    Error, Limits, PAGE_BYTES, Result, Store,
    device::{Group, IoOp},
    journal::{Extent, PipelineShard},
};

const WRITES: usize = 16_384;
const WINDOW: usize = 1024;
const CHECKPOINT: usize = 32;
const SHARD: u16 = 7;

fn main() -> Result<()> {
    let [parent, mode]: [String; 2] = std::env::args()
        .skip(1)
        .collect::<Vec<_>>()
        .try_into()
        .map_err(|_| {
            Error::InvalidArgument(
                "usage: pipeline_index <parent> <separate|pipeline|crash-seed|crash-verify>",
            )
        })?;
    let pipelined = match mode.as_str() {
        "pipeline" => true,
        "separate" => false,
        "crash-seed" => return seed_crash(Path::new(&parent)),
        "crash-verify" => return verify_crash(Path::new(&parent)),
        _ => return Err(Error::InvalidArgument("unknown pipeline index mode")),
    };
    let fixture = tempfile::tempdir_in(parent)?;
    let pool = fixture.path().join("pool.img");
    let path = fixture.path().join("journal");
    let store = Arc::new(Store::new(
        Group::create_image(&pool, 64 << 20)?,
        Limits::default(),
    )?);
    store.enable_device_queue()?;
    let mut journal = PipelineShard::create(&path, store.clone(), SHARD, WRITES as u64)?;
    let memory = store.reserve_memory(2 * WRITES * size_of::<u64>() + PAGE_BYTES)?;
    let mut latency = Vec::with_capacity(WRITES);
    let mut intervals = Vec::with_capacity(WRITES);
    let mut page = [0; PAGE_BYTES];
    for (i, byte) in page.iter_mut().enumerate() {
        *byte = i.wrapping_mul(151).wrapping_add(i / 5) as u8;
    }
    let seed = page;
    let initial = counts(&store)?;
    let start = Instant::now();
    let mut ready_since = start;
    let mut previous_ack = start;
    if pipelined {
        page[..8].copy_from_slice(&0u64.to_be_bytes());
        journal.stage(&page, &key(0))?;
    }
    for seq in 0..WRITES {
        let submitted = Instant::now();
        let approved = if pipelined {
            if seq + 1 < WRITES {
                page[..8].copy_from_slice(&((seq + 1) as u64).to_be_bytes());
                journal.advance(&page, &key(seq + 1))?
            } else {
                journal.finish()?
            }
        } else {
            page[..8].copy_from_slice(&(seq as u64).to_be_bytes());
            journal.stage(&page, &key(seq))?;
            journal.finish()?
        };
        assert_eq!(approved.sequence(), seq as u64 + 1);
        assert_eq!(approved.mutation(), &key(seq));
        let ack = Instant::now();
        // Both modes start with one ready lookahead. Charge the next request
        // from the start of the previous operation, including intervening checkpoints.
        latency.push((ack - ready_since).as_nanos() as u64);
        intervals.push((ack - previous_ack).as_nanos() as u64);
        ready_since = submitted;
        previous_ack = ack;
        drop(approved);
        if (seq + 1).is_multiple_of(CHECKPOINT) && seq + 1 < WRITES {
            assert_eq!(
                journal.checkpoint(CHECKPOINT, |tx, record| {
                    tx.put(record.mutation(), &record.extent().encode())
                })?,
                CHECKPOINT
            );
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    latency.sort_unstable();
    let p99 = latency[(WRITES * 99 - 1) / 100];
    intervals.sort_unstable();
    let interval_p99 = intervals[(WRITES * 99 - 1) / 100];
    let final_counts = counts(&store)?;
    let peak = store.budget_stats().peak_bytes;
    drop((latency, intervals, memory, journal, store));
    let verified = verify(&pool, &path, &seed)?;
    println!(
        r#"{{"mode":"{mode}","writes":{WRITES},"seconds":{seconds},"ops_s":{},"request_p99_ns":{p99},"ack_interval_p99_ns":{interval_p99},"durable_writes":{},"flush_calls":{},"device_reads":{},"completed_write_bytes":{},"peak_store_bytes":{peak},"verified_keys":{verified},"peak_rss_kib":{}}}"#,
        WRITES as f64 / seconds,
        final_counts[0] - initial[0],
        final_counts[1] - initial[1],
        final_counts[2] - initial[2],
        final_counts[3] - initial[3],
        peak_rss_kib(),
    );
    Ok(())
}

fn seed_crash(parent: &Path) -> Result<()> {
    use std::io::Write;

    let root = parent.join("crash");
    std::fs::create_dir(&root)?;
    let store = Arc::new(Store::new(
        Group::create_image(root.join("pool.img"), 64 << 20)?,
        Limits::default(),
    )?);
    store.enable_device_queue()?;
    let mut journal = PipelineShard::create(&root.join("journal"), store, SHARD, 64)?;
    journal.stage(&[7; PAGE_BYTES], b"a")?;
    assert_eq!(journal.advance(&[8; PAGE_BYTES], b"b")?.sequence(), 1);
    assert_eq!(journal.advance(&[9; PAGE_BYTES], b"c")?.sequence(), 2);
    assert_eq!(
        journal.checkpoint(1, |tx, record| {
            tx.put(record.mutation(), &record.extent().encode())
        })?,
        1
    );
    assert_eq!(journal.pending_approvals(), 1);
    println!("pipeline crash ready");
    std::io::stdout().flush()?;
    loop {
        std::thread::park();
    }
}

fn verify_crash(parent: &Path) -> Result<()> {
    let root = parent.join("crash");
    let store = Arc::new(Store::new(
        Group::open(&[root.join("pool.img")])?,
        Limits::default(),
    )?);
    let journal = PipelineShard::open(&root.join("journal"), store.clone(), SHARD)?;
    let mut data = [0; PAGE_BYTES];
    let checkpointed = Extent::decode(store.get(b"a")?.ok_or(Error::NotFound)?.as_ref())?;
    journal.read_payload(checkpointed, &mut data)?;
    assert_eq!(data, [7; PAGE_BYTES]);
    assert_eq!(journal.pending_approvals(), 1);
    journal.visit_pending(|record| {
        assert_eq!(record.sequence(), 2);
        assert_eq!(record.mutation(), b"b");
        journal.read_payload(record.extent(), &mut data)?;
        assert_eq!(data, [8; PAGE_BYTES]);
        Ok(())
    })?;
    assert!(store.get(b"c")?.is_none());
    println!(
        r#"{{"checkpointed_acks_verified":1,"uncheckpointed_acks_verified":1,"unapproved_body_visible":false}}"#
    );
    Ok(())
}

fn key(sequence: usize) -> [u8; 8] {
    ((sequence * 583 % WINDOW) as u64).to_be_bytes()
}

fn counts(store: &Store) -> Result<[u64; 4]> {
    let mut counts = [0; 4];
    for device in store.device_io_stats()? {
        counts[0] += device.by_op[IoOp::DurableWrite as usize].operations;
        counts[1] += device.by_op[IoOp::Flush as usize].operations;
        counts[2] += device.by_op[IoOp::Read as usize].operations;
        counts[3] += device.by_op[IoOp::DurableWrite as usize].completed_bytes
            + device.by_op[IoOp::Write as usize].completed_bytes;
    }
    Ok(counts)
}

fn verify(pool: &Path, path: &Path, seed: &[u8; PAGE_BYTES]) -> Result<usize> {
    let store = Arc::new(Store::new(
        Group::open(&[pool.to_path_buf()])?,
        Limits::default(),
    )?);
    let journal = PipelineShard::open(path, store.clone(), SHARD)?;
    assert_eq!(journal.pending_approvals(), CHECKPOINT as u64);
    let _memory = store.reserve_memory(WINDOW * size_of::<Option<Extent>>() + PAGE_BYTES)?;
    let mut suffix = vec![None; WINDOW];
    journal.visit_pending(|record| {
        let index = u64::from_be_bytes(
            record
                .mutation()
                .try_into()
                .map_err(|_| Error::Corruption("invalid pipeline key width".into()))?,
        ) as usize;
        let entry = suffix
            .get_mut(index)
            .ok_or_else(|| Error::Corruption("pipeline key exceeds window".into()))?;
        *entry = Some(record.extent());
        Ok(())
    })?;
    let mut output = [0; PAGE_BYTES];
    for seq in WRITES - WINDOW..WRITES {
        let key = key(seq);
        let index = u64::from_be_bytes(key) as usize;
        let extent = match suffix[index] {
            Some(extent) => extent,
            None => Extent::decode(store.get(&key)?.ok_or(Error::NotFound)?.as_ref())?,
        };
        journal.read_payload(extent, &mut output)?;
        assert_eq!(&output[..8], &(seq as u64).to_be_bytes());
        assert_eq!(&output[8..], &seed[8..]);
    }
    Ok(WINDOW)
}

fn peak_rss_kib() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("VmHWM:")
                    .and_then(|value| value.split_whitespace().next())
                    .and_then(|value| value.parse().ok())
            })
        })
        .unwrap_or(0)
}
