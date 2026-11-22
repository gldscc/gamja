use super::super::{NativeBlockShard, Scope};
use super::{ColdConfig, FRAME_FLAG, ReadFrames};
use crate::Pool;
use contracts::{
    block::{Access, Attachment, BlockOwner, SECTOR_BYTES, VolumeId},
    routing::{OwnerEpoch, ShardId},
};
use model::Result;
use std::{
    fs,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use volume::{
    Limits,
    device::{FaultAction, FaultInjection},
};

const ACCESS: Access = Access {
    volume: VolumeId([4; 16]),
    shard: ShardId(1),
    owner_epoch: OwnerEpoch(1),
    attachment: Attachment {
        generation: 1,
        writer: [5; 16],
    },
};
const CAPACITY: u64 = 1 << 30;

fn fixture(path: &Path, bytes: usize) -> Result<(Pool, NativeBlockShard, Scope)> {
    let pool = Pool::create_image(path, CAPACITY, Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), ACCESS.shard);
    owner.create_volume(ACCESS.volume, ACCESS.owner_epoch, bytes as u64)?;
    owner.attach(ACCESS.volume, ACCESS.owner_epoch, ACCESS.attachment)?;
    Ok((pool, owner, Scope::new(ACCESS.shard, ACCESS.volume)?))
}

#[test]
fn cold_switch_checks_racing_writes_and_preserves_pinned_roots() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let frame_size = SECTOR_BYTES * 4;
    let (_, owner, scope) = fixture(&dir.path().join("image"), frame_size)?;
    let owner = owner.with_cold_storage(ColdConfig::new(frame_size, 0)?)?;
    let frame = scope.sector(FRAME_FLAG);
    let mut raw = vec![7; frame_size];
    owner.write_and_flush(ACCESS, 0, &raw)?;
    let old = owner.store.snapshot()?;
    owner.checkpoint_background()?; // volume state
    owner.checkpoint_background()?; // observe raw sectors
    let patch = [9; SECTOR_BYTES];
    owner.write_and_flush(ACCESS, 0, &patch)?;
    owner.checkpoint_background()?; // stale fingerprint
    assert!(owner.store.get(&frame)?.is_none());
    raw[..SECTOR_BYTES].copy_from_slice(&patch);
    for _ in 0..4 {
        owner.checkpoint_background()?;
    }
    assert!(owner.store.get(&frame)?.is_some());
    assert_eq!(
        old.get(&scope.sector(0))?.unwrap().as_ref(),
        vec![7; SECTOR_BYTES]
    );
    drop(old);

    let pinned = owner.store.snapshot()?;
    let stored = pinned.get(&frame)?.unwrap();
    let before = owner.store.telemetry().commit.io.write_completed_bytes;
    let mut output = vec![0; frame_size];
    owner.read(ACCESS, 0, &mut output)?;
    assert_eq!(output, raw);
    assert_eq!(
        owner.store.telemetry().commit.io.write_completed_bytes,
        before
    );
    owner.discard(ACCESS, 0, SECTOR_BYTES)?;
    owner.write_and_flush(ACCESS, SECTOR_BYTES as u64, &[8; SECTOR_BYTES])?;
    owner.read(ACCESS, 0, &mut output)?;
    assert_eq!(&output[..SECTOR_BYTES], &vec![0; SECTOR_BYTES]);
    assert_eq!(
        &output[SECTOR_BYTES..2 * SECTOR_BYTES],
        &vec![8; SECTOR_BYTES]
    );
    assert_eq!(&output[2 * SECTOR_BYTES..], &vec![7; 2 * SECTOR_BYTES]);
    assert_eq!(owner.store.get(&frame)?.unwrap().as_ref(), stored.as_ref());

    owner.discard(ACCESS, 0, frame_size)?;
    for _ in 0..5 {
        owner.checkpoint_background()?;
    }
    assert!(owner.store.get(&frame)?.is_none());
    let mut pinned_output = [0; SECTOR_BYTES];
    ReadFrames::default().sector(
        &pinned,
        &scope,
        0,
        4,
        &pinned.get(&scope.sector(0))?.unwrap(),
        &mut pinned_output,
    )?;
    assert_eq!(pinned_output, patch);
    Ok(())
}

#[test]
#[ignore = "child entry point for SIGKILL during Cold frame publication"]
fn cold_crash_child() -> Result<()> {
    let Some(dir) = std::env::var_os("GAMJA_COLD_CRASH_FIXTURE") else {
        return Ok(());
    };
    let dir = Path::new(&dir);
    let stage = std::env::var("GAMJA_COLD_CRASH_STAGE").unwrap();
    let size = 16 * 1024;
    let (pool, owner, scope) = fixture(&dir.join("image"), size)?;
    let owner = owner.with_cold_storage(ColdConfig::new(size, 0)?)?;
    owner.write_and_flush(ACCESS, 0, &vec![7; size])?;
    owner.write_and_flush(ACCESS, SECTOR_BYTES as u64, &[9; SECTOR_BYTES])?;
    owner.checkpoint_background()?;
    owner.checkpoint_background()?;
    if stage == "conversion-io" {
        let mut tx = owner.store.begin_write()?;
        tx.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        tx.abort()?;
        assert!(owner.checkpoint_background().is_err());
    } else {
        owner.checkpoint_background()?;
        assert!(owner.store.get(&scope.sector(FRAME_FLAG))?.is_some());
        owner.write_and_flush(ACCESS, 0, &[8; SECTOR_BYTES])?;
    }
    if stage.starts_with("gc-") {
        drop(owner);
        pool.drain(Duration::from_secs(5))?;
        let options = crate::gc::Options::default();
        if stage == "gc-publish" {
            crate::gc::collect_with_publish_hook(&pool, options, |_| {
                fs::write(dir.join("ready"), b"ready")?;
                loop {
                    std::thread::park();
                }
            })?;
        } else {
            crate::gc::collect(&pool, options)?;
        }
    }
    fs::write(dir.join("ready"), b"ready")?;
    loop {
        std::thread::park();
    }
}

#[test]
fn cold_frame_crash_recovers_latest_acknowledged_data() -> Result<()> {
    for stage in ["conversion-io", "converted", "gc-publish", "gc-complete"] {
        let dir = tempfile::tempdir()?;
        let mut child = Command::new(std::env::current_exe()?);
        child
            .args([
                "--exact",
                "block::cold::tests::cold_crash_child",
                "--ignored",
            ])
            .env("GAMJA_COLD_CRASH_FIXTURE", dir.path())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        child.env("GAMJA_COLD_CRASH_STAGE", stage);
        let mut child = child.spawn()?;
        let deadline = Instant::now() + Duration::from_secs(15);
        while !dir.path().join("ready").exists() {
            if child.try_wait()?.is_some() || Instant::now() > deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("Cold Block crash fixture failed to reach its publication boundary");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        child.kill()?;
        assert!(!child.wait()?.success());
        let pool = Pool::open(&[dir.path().join("image")], Limits::default())?;
        let owner = NativeBlockShard::new(pool.raw_store(), ACCESS.shard);
        let mut actual = vec![0; 16 * 1024];
        owner.read(ACCESS, 0, &mut actual)?;
        assert_eq!(
            &actual[..SECTOR_BYTES],
            &vec![if stage == "conversion-io" { 7 } else { 8 }; SECTOR_BYTES]
        );
        assert_eq!(
            &actual[SECTOR_BYTES..2 * SECTOR_BYTES],
            &vec![9; SECTOR_BYTES]
        );
        assert_eq!(&actual[2 * SECTOR_BYTES..], &vec![7; 2 * SECTOR_BYTES]);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "Linux sparse-SSD Hot/Cold comparison"]
fn cold_frames_on_ssd() -> Result<()> {
    use std::{
        os::unix::fs::MetadataExt,
        sync::atomic::{AtomicBool, Ordering},
    };

    const REGION: usize = 512 * 1024;
    const SECOND: usize = volume::SEGMENT_BYTES as usize;
    const COLD_BYTES: usize = REGION * 2;
    const ADAPTIVE: usize = usize::MAX;
    const HOT_WRITES: usize = 512;
    const HOT_SECTORS: usize = 16;
    const HOT_START: usize = SECOND * 2;
    const READ_SAMPLES: usize = 32;
    let p = |values: &mut [u64], percentile: usize| {
        values.sort_unstable();
        values[(values.len() * percentile).div_ceil(100) - 1]
    };
    for (round, sizes) in [
        [0, 4096, 16384, 65536, ADAPTIVE],
        [ADAPTIVE, 65536, 16384, 4096, 0],
    ]
    .into_iter()
    .enumerate()
    {
        for size in sizes {
            let dir = tempfile::tempdir()?;
            let path = dir.path().join("block.img");
            let (pool, owner, scope) = fixture(&path, HOT_START + HOT_SECTORS * SECTOR_BYTES)?;
            let owner = match size {
                0 => owner,
                ADAPTIVE => owner.with_cold_storage(ColdConfig::adaptive(0)?)?,
                size => owner.with_cold_storage(ColdConfig::new(size, 0)?)?,
            };
            let store = pool.raw_store();
            let initial = store.telemetry().commit.io.write_completed_bytes;
            let mut original = vec![0; COLD_BYTES];
            for (i, sector) in original.chunks_exact_mut(SECTOR_BYTES).enumerate() {
                sector.fill((i % 247 + 1) as u8);
                sector[..8].copy_from_slice(&(i as u64).to_le_bytes());
            }
            for (index, bytes) in original.chunks_exact(65536).enumerate() {
                let logical = index * 65536;
                let position = if logical < REGION {
                    logical
                } else {
                    SECOND + logical - REGION
                };
                owner.write_and_flush(ACCESS, position as u64, bytes)?;
            }
            // The first region learns nonadjacent 4 KiB reads. The second learns
            // 64 KiB reads. Every mode sees the same accesses before conversion.
            let mut small = [0; SECTOR_BYTES];
            let mut large = vec![0; 65536];
            for index in 0..8 {
                owner.read(ACCESS, (index * 11 * SECTOR_BYTES) as u64, &mut small)?;
                owner.read(ACCESS, (SECOND + index * 65536) as u64, &mut large)?;
            }
            let baseline_occupied = fs::metadata(&path)?.blocks() * 512;
            let stop = AtomicBool::new(false);
            let mut hot = Vec::with_capacity(HOT_WRITES);
            let request = |operation| match operation {
                Err(model::Error::ResourceExhausted(_)) => Ok(()),
                result => result,
            };
            std::thread::scope(|threads| -> Result<()> {
                let work = threads.spawn(|| -> Result<()> {
                    while !stop.load(Ordering::Acquire) {
                        if size != 0 {
                            request(owner.checkpoint_background())?;
                        }
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Ok(())
                });
                let run = (|| -> Result<()> {
                    let start = Instant::now();
                    for index in 0..HOT_WRITES {
                        let due = start + Duration::from_millis(index as u64 * 3);
                        std::thread::sleep(due.saturating_duration_since(Instant::now()));
                        let payload = [(index % 251 + 1) as u8; SECTOR_BYTES];
                        let offset = (HOT_START + index % HOT_SECTORS * SECTOR_BYTES) as u64;
                        let started = Instant::now();
                        owner.write_and_flush(ACCESS, offset, &payload)?;
                        hot.push(started.elapsed().as_nanos() as u64);
                    }
                    Ok(())
                })();
                stop.store(true, Ordering::Release);
                run.and(work.join().expect("Cold benchmark worker"))
            })?;
            if size != 0 {
                // Drain the same format's bounded maintenance steps after the timed Hot requests.
                let smallest = if size == ADAPTIVE { SECTOR_BYTES } else { size };
                for _ in 0..(COLD_BYTES / smallest * 3 + 160) {
                    request(owner.checkpoint_background())?;
                }
            }
            let mut frames = 0u64;
            let mut frame_payload = 0u64;
            let mut frame_logical_bytes = 0usize;
            let mut by_size = [0u64; 3];
            let mut values = 0u64;
            let mut rows = store.export(Some(scope.key()))?;
            while let Some(row) = rows
                .next_row()?
                .filter(|row| row.key().starts_with(scope.key()))
            {
                let index = u64::from_be_bytes(row.key()[scope.key().len()..].try_into().unwrap());
                values += row.value().len() as u64;
                if index & FRAME_FLAG != 0 {
                    frames += 1;
                    frame_payload += row.value().len() as u64;
                    let logical = super::frame_bytes(row.value())?;
                    frame_logical_bytes += logical;
                    let bin = match logical {
                        4096 => 0,
                        16384 => 1,
                        65536 => 2,
                        _ => unreachable!(),
                    };
                    by_size[bin] += 1;
                }
            }
            drop(rows);
            assert!(size == 0 || frame_logical_bytes >= COLD_BYTES);
            if size == ADAPTIVE {
                assert!(
                    by_size[0] >= (REGION / SECTOR_BYTES) as u64
                        && by_size[2] >= (REGION / 65536) as u64
                );
            }
            let hot_p99_ns = p(&mut hot, 99);
            let physical_before_gc = fs::metadata(&path)?.blocks() * 512;
            let pre_gc_writes = store.telemetry().commit.io.write_completed_bytes - initial;
            drop(owner);
            pool.drain(Duration::from_secs(5))?;
            let gc = crate::gc::collect(&pool, crate::gc::Options::default())?;
            let physical_after_gc = fs::metadata(&path)?.blocks() * 512;
            let all_writes = store.telemetry().commit.io.write_completed_bytes - initial;
            drop((store, pool));

            let file = fs::File::open(&path)?;
            let mut random_reads = Vec::with_capacity(READ_SAMPLES);
            let mut sequential_reads = Vec::with_capacity(READ_SAMPLES);
            for (offset, read_bytes, timings) in [
                (0, SECTOR_BYTES, &mut random_reads),
                (SECOND, 65536, &mut sequential_reads),
            ] {
                let mut output = vec![0; read_bytes];
                for i in 0..READ_SAMPLES {
                    let index = ((i * 67) % (REGION / read_bytes)) * read_bytes;
                    let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
                    let owner = NativeBlockShard::new(pool.raw_store(), ACCESS.shard);
                    rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed)
                        .map_err(std::io::Error::from)?;
                    let start = Instant::now();
                    owner.read(ACCESS, (offset + index) as u64, &mut output)?;
                    timings.push(start.elapsed().as_nanos() as u64);
                    let source = if offset == 0 { index } else { REGION + index };
                    assert_eq!(output, original[source..source + read_bytes]);
                }
            }
            let denominator = COLD_BYTES + HOT_WRITES * SECTOR_BYTES;
            let mode = if size == ADAPTIVE {
                "adaptive".into()
            } else {
                size.to_string()
            };
            println!(
                "cold_ssd round={round} mode={mode} files_bytes_after_seed={baseline_occupied} files_bytes_before_gc={physical_before_gc} files_bytes_after_gc={physical_after_gc} live_value_bytes={values} frame_value_bytes={frame_payload} frame_count={frames} frames_4k={} frames_16k={} frames_64k={} reusable_segments={} host_write_bytes_before_gc={pre_gc_writes} host_write_bytes_total={all_writes} ack_bytes={denominator} hot_p99_ns={hot_p99_ns} random_first_p50_ns={} random_first_p95_ns={} sequential_first_p50_ns={} sequential_first_p95_ns={}",
                by_size[0],
                by_size[1],
                by_size[2],
                gc.physical.free_segments,
                p(&mut random_reads, 50),
                p(&mut random_reads, 95),
                p(&mut sequential_reads, 50),
                p(&mut sequential_reads, 95)
            );
        }
    }
    Ok(())
}

#[test]
fn block_move_preserves_cold_data_and_hot_overlay_under_the_new_epoch() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let frame = SECTOR_BYTES * 4;
    let (_, source, scope) = fixture(&directory.path().join("source"), frame)?;
    let source = source.with_cold_storage(ColdConfig::new(frame, 0)?)?;
    let mut expected = vec![3; frame];
    source.write_and_flush(ACCESS, 0, &expected)?;
    for _ in 0..3 {
        source.checkpoint_background()?;
    }
    assert!(source.store.get(&scope.sector(FRAME_FLAG))?.is_some());
    expected[SECTOR_BYTES..2 * SECTOR_BYTES].fill(7);
    source.write_and_flush(
        ACCESS,
        SECTOR_BYTES as u64,
        &expected[SECTOR_BYTES..2 * SECTOR_BYTES],
    )?;
    let pool = Pool::create_image(directory.path().join("target"), CAPACITY, Limits::default())?;
    let target = NativeBlockShard::new(pool.raw_store(), ACCESS.shard);
    assert!(
        source
            .move_volume_to(&target, ACCESS.volume, ACCESS.owner_epoch)
            .is_err()
    );
    source.detach(ACCESS.volume, ACCESS.owner_epoch, ACCESS.attachment)?;
    let epoch = source.move_volume_to(&target, ACCESS.volume, ACCESS.owner_epoch)?;
    let successor = Access {
        owner_epoch: epoch,
        attachment: Attachment {
            generation: 2,
            writer: [6; 16],
        },
        ..ACCESS
    };
    assert!(source.write(ACCESS, 0, &[8; SECTOR_BYTES]).is_err());
    assert!(
        target
            .attach(ACCESS.volume, epoch, ACCESS.attachment)
            .is_err()
    );
    target.attach(
        successor.volume,
        successor.owner_epoch,
        successor.attachment,
    )?;
    let mut actual = vec![0; frame];
    target.read(successor, 0, &mut actual)?;
    assert_eq!(actual, expected);
    Ok(())
}

#[test]
#[ignore = "Measure durable COW byte costs on the test host"]
fn block_cow_write_bytes_breakdown() -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    const SEED_BYTES: usize = 1 << 20;
    const HOT_WRITES: usize = 512;
    const HOT_SECTORS: usize = 16;
    let per_phase = |counter: &volume::telemetry::Counters, base: &volume::telemetry::Counters| {
        (
            counter.commit.io.write_completed_bytes - base.commit.io.write_completed_bytes,
            counter.commit.io.flush_calls - base.commit.io.flush_calls,
            counter.commit.root_publish.count - base.commit.root_publish.count,
        )
    };
    for (format, open, payload_pages) in [("default", 0, 2u64), ("banked", 1, 2), ("packed", 2, 1)]
    {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("pool.img");
        let limits = Limits::default();
        let pool = match open {
            0 => Pool::create_image(&path, CAPACITY, limits.clone())?,
            1 => Pool::create_image_with_banked_witnesses(&path, CAPACITY, limits.clone())?,
            _ => Pool::create_image_with_packed_tree_pages(&path, CAPACITY, limits.clone())?,
        };
        let store = pool.raw_store();
        let owner = NativeBlockShard::new(store.clone(), ACCESS.shard);
        owner.create_volume(
            ACCESS.volume,
            ACCESS.owner_epoch,
            (SEED_BYTES + HOT_SECTORS * SECTOR_BYTES) as u64,
        )?;
        owner.attach(ACCESS.volume, ACCESS.owner_epoch, ACCESS.attachment)?;
        let before_seed = store.telemetry();
        for index in 0..16 {
            owner.write_and_flush(ACCESS, index * 65536, &[1 + index as u8; 65536])?;
        }
        let before_hot = store.telemetry();
        let mut expected = [0; HOT_SECTORS];
        for i in 0..HOT_WRITES {
            let slot = i % HOT_SECTORS;
            let payload = (i % 251 + 1) as u8;
            expected[slot] = payload;
            owner.write_and_flush(
                ACCESS,
                (SEED_BYTES + slot * SECTOR_BYTES) as u64,
                &[payload; SECTOR_BYTES],
            )?;
        }
        let after_hot = store.telemetry();
        let (seed, _, _) = per_phase(&before_hot, &before_seed);
        let (hot, flushes, publications) = per_phase(&after_hot, &before_hot);
        assert_eq!(publications, HOT_WRITES as u64);
        let payload = payload_pages * HOT_WRITES as u64 * volume::PAGE_BYTES as u64;
        let roots = publications * volume::PAGE_BYTES as u64;
        let witnesses = 2 * roots;
        let remaining = hot.checked_sub(payload + roots + witnesses).unwrap();
        drop(owner);
        let allocated_before = fs::metadata(&path)?.blocks() * 512;
        pool.drain(Duration::from_secs(5))?;
        let gc = crate::gc::collect(&pool, crate::gc::Options::default())?;
        let (gc_writes, _, _) = per_phase(&store.telemetry(), &after_hot);
        let allocated_after = fs::metadata(&path)?.blocks() * 512;
        drop((store, pool));
        let pool = Pool::open(&[path], limits)?;
        let owner = NativeBlockShard::new(pool.raw_store(), ACCESS.shard);
        let mut actual = [0; SECTOR_BYTES];
        for (slot, byte) in expected.into_iter().enumerate() {
            owner.read(
                ACCESS,
                (SEED_BYTES + slot * SECTOR_BYTES) as u64,
                &mut actual,
            )?;
            assert!(actual.iter().all(|value| *value == byte));
        }
        println!(
            "block_cow format={format} seed_bytes={seed} hot_bytes={hot} hot_writes={HOT_WRITES} hot_flushes={flushes} payload_bytes={payload} root_bytes={roots} witness_bytes={witnesses} remaining_tree_and_allocator_bytes={remaining} gc_write_bytes={gc_writes} allocated_before_gc={allocated_before} allocated_after_gc={allocated_after} free_segments={}",
            gc.physical.free_segments
        );
    }
    Ok(())
}
