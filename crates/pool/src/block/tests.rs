use super::*;
use crate::Pool;
use contracts::block::VolumeLayout;
use std::path::Path;
use volume::Limits;

const VOLUME: VolumeId = VolumeId([5; 16]);
const EPOCH: OwnerEpoch = OwnerEpoch(7);
const OLD: Attachment = Attachment {
    generation: 1,
    writer: [3; 16],
};
const NEW: Attachment = Attachment {
    generation: 2,
    writer: [9; 16],
};

#[test]
fn identical_cow_write_reuses_durable_root_only_for_the_current_writer() -> Result<()> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("block.img");
    let shard = ShardId(3);
    let pool = Pool::create_image(&path, 64 << 20, Limits::default())?;
    let store = pool.raw_store();
    let owner = NativeBlockShard::new(store.clone(), shard);
    owner.create_volume(VOLUME, EPOCH, (2 * SECTOR_BYTES) as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let current = access(shard, OLD);
    let mut input = [[7; SECTOR_BYTES], [11; SECTOR_BYTES]];
    owner.write(current, 0, input.as_flattened())?;
    let generation = store.generation()?;
    let commits = store.telemetry().commit.device_commit.count;
    owner.write_and_flush(current, 0, input.as_flattened())?;
    assert_eq!(store.generation()?, generation);
    assert_eq!(store.telemetry().commit.device_commit.count, commits);

    input[1].fill(19);
    owner.write_and_flush(current, 0, input.as_flattened())?;
    assert_eq!(store.generation()?, generation + 1);
    assert_eq!(store.telemetry().commit.device_commit.count, commits + 1);
    owner.detach(VOLUME, EPOCH, OLD)?;
    owner.attach(VOLUME, EPOCH, NEW)?;
    let generation = store.generation()?;
    assert!(matches!(
        owner.write_and_flush(current, 0, input.as_flattened()),
        Err(Error::Unauthorized)
    ));
    assert_eq!(store.generation()?, generation);
    drop((owner, store, pool));

    let pool = Pool::open(&[path], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    let mut output = [[0; SECTOR_BYTES]; 2];
    owner.read(access(shard, NEW), 0, output.as_flattened_mut())?;
    assert_eq!(output, input);
    owner.flush(access(shard, NEW))?;
    assert!(matches!(owner.flush(current), Err(Error::Unauthorized)));
    Ok(())
}

#[test]
fn cow_peer_claim_waits_for_the_writer_and_recovers_both_sectors() -> Result<()> {
    use std::{os::unix::process::ExitStatusExt, process::Command};

    let dir = tempfile::tempdir()?;
    let path = dir.path().join("block");
    let status = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "block::tests::cow_peer_claim_crash_child",
            "--ignored",
        ])
        .env("GAMJA_COW_PEER_FIXTURE", &path)
        .status()?;
    assert_eq!(status.signal(), Some(9));

    let shard = ShardId(3);
    let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_coalesced_writes();
    let mut read = [[0; SECTOR_BYTES]; 2];
    owner.read(access(shard, OLD), 0, read.as_flattened_mut())?;
    assert_eq!(read, [[7; SECTOR_BYTES], [9; SECTOR_BYTES]]);
    owner.detach(VOLUME, EPOCH, OLD)?;
    owner.attach(VOLUME, EPOCH, NEW)?;
    drop((owner, pool));

    let pool = Pool::open(&[path], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_coalesced_writes();
    let stale = access(shard, OLD);
    let before = owner.store.generation()?;
    let (first, peer) = owner.write_and_claim_ready_peer(buffered(stale, 0, 11), &mut || {
        Some(buffered(stale, SECTOR_BYTES as u64, 13))
    });
    assert!(matches!(first, Err(Error::Unauthorized)));
    assert!(matches!(peer, Some(Err(Error::Unauthorized))));
    assert_eq!(owner.store.generation()?, before);
    owner.read(access(shard, NEW), 0, read.as_flattened_mut())?;
    assert_eq!(read, [[7; SECTOR_BYTES], [9; SECTOR_BYTES]]);

    owner.store.drain(Duration::from_secs(1))?;
    let current = access(shard, NEW);
    let mut claims = 0;
    let (first, peer) = owner.write_and_claim_ready_peer(buffered(current, 0, 11), &mut || {
        claims += 1;
        Some(buffered(current, SECTOR_BYTES as u64, 13))
    });
    assert_eq!(claims, 1);
    assert!(matches!(first, Err(Error::ResourceExhausted(_))));
    assert!(matches!(peer, Some(Err(Error::ResourceExhausted(_)))));
    Ok(())
}

#[test]
#[ignore = "child process for SIGKILL after a shared COW approval"]
fn cow_peer_claim_crash_child() -> Result<()> {
    let Some(path) = std::env::var_os("GAMJA_COW_PEER_FIXTURE") else {
        return Ok(());
    };
    let pool = Pool::create_image(path, 64 << 20, Limits::default())?;
    let shard = ShardId(3);
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_coalesced_writes();
    let capacity = 2 * SECTOR_BYTES as u64;
    owner.create_volume(VOLUME, EPOCH, capacity)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    assert_eq!(owner.ready_sector_pairing(), ReadySectorPairing::AtWriter);
    let access = access(shard, OLD);

    for bad_first in [false, true] {
        let before = owner.store.generation()?;
        let (first, second) = if bad_first {
            (capacity, 0)
        } else {
            (0, capacity)
        };
        let (first, peer) = owner
            .write_and_claim_ready_peer(buffered(access, first, 4), &mut || {
                Some(buffered(access, second, 5))
            });
        let (valid, invalid) = if bad_first {
            (peer.unwrap(), first)
        } else {
            (first, peer.unwrap())
        };
        valid?;
        assert!(matches!(invalid, Err(Error::InvalidArgument(_))));
        assert_eq!(owner.store.generation()?, before + 1);
    }

    let before = owner.store.generation()?;
    let peer = std::sync::Mutex::new(None);
    std::thread::scope(|threads| -> Result<()> {
        let writer = owner.store.begin_write()?;
        let request = threads.spawn(|| {
            owner.write_and_claim_ready_peer(buffered(access, 0, 7), &mut || {
                peer.lock().unwrap().take()
            })
        });
        let until = std::time::Instant::now() + Duration::from_secs(1);
        while owner.store.activity().write_waiters == 0 {
            assert!(std::time::Instant::now() < until, "COW writer did not wait");
            std::thread::yield_now();
        }
        *peer.lock().unwrap() = Some(buffered(access, SECTOR_BYTES as u64, 9));
        writer.abort()?;
        let (first, second) = request.join().unwrap();
        first?;
        second.expect("waiting writer did not claim its peer")?;
        Ok(())
    })?;
    assert_eq!(owner.store.generation()?, before + 1);
    std::process::Command::new("kill")
        .args(["-KILL", &std::process::id().to_string()])
        .status()?;
    panic!("crash fixture survived SIGKILL");
}

fn buffered(access: Access, offset: u64, value: u8) -> BufferedSectorWrite {
    BufferedSectorWrite {
        access,
        offset,
        body: bytes::Bytes::from(vec![value; SECTOR_BYTES]),
    }
}

#[test]
fn buffered_writes_share_a_commit_and_revalidate_the_durable_fence() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("block.img");
    let pool = Pool::create_image(&path, 128 << 20, Limits::default())?;
    let shard = ShardId(3);
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_coalesced_writes();
    owner.create_volume(VOLUME, EPOCH, (2 * SECTOR_BYTES) as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let access = access(shard, OLD);
    for detach in [false, true] {
        let before = owner.store.generation()?;
        let mut writer = owner.store.begin_write()?;
        std::thread::scope(|threads| -> Result<()> {
            let wait_for = |expected| {
                let until = std::time::Instant::now() + Duration::from_secs(1);
                while owner.pairs.as_ref().unwrap().waiting() != expected {
                    assert!(std::time::Instant::now() < until, "block pair did not form");
                    std::thread::yield_now();
                }
            };
            let first = threads.spawn(|| {
                owner.write_buffered(
                    access,
                    0,
                    bytes::Bytes::from(vec![if detach { 11 } else { 7 }; SECTOR_BYTES]),
                )
            });
            wait_for((true, false));
            let second = threads.spawn(|| {
                owner.write_buffered(
                    access,
                    SECTOR_BYTES as u64,
                    bytes::Bytes::from(vec![if detach { 13 } else { 9 }; SECTOR_BYTES]),
                )
            });
            wait_for((true, true));
            if detach {
                let scope = owner.access_scope(access)?;
                let mut state = load(writer.get(scope.key())?)?;
                state.status = Status::Detached;
                writer.put(scope.key(), &state.encode())?;
                writer.commit()?;
                assert!(matches!(first.join().unwrap(), Err(Error::Unauthorized)));
                assert!(matches!(second.join().unwrap(), Err(Error::Unauthorized)));
            } else {
                writer.abort()?;
                first.join().unwrap()?;
                second.join().unwrap()?;
                owner.flush(access)?;
            }
            Ok(())
        })?;
        assert_eq!(owner.store.generation()?, before + 1);
    }
    drop((owner, pool));
    let pool = Pool::open(&[path], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    assert!(owner.flush(access).is_err());
    owner.attach(VOLUME, EPOCH, NEW)?;
    let mut data = [0; SECTOR_BYTES * 2];
    owner.read(super::tests::access(shard, NEW), 0, &mut data)?;
    assert_eq!(data[..SECTOR_BYTES], [7; SECTOR_BYTES]);
    assert_eq!(data[SECTOR_BYTES..], [9; SECTOR_BYTES]);
    Ok(())
}

#[test]
fn cow_pair_shares_publication_across_volumes_and_checks_both_fences() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("block.img");
    let pool = Pool::create_image(&path, 128 << 20, Limits::default())?;
    let shard = ShardId(3);
    let owner = NativeBlockShard::new(pool.raw_store(), shard).with_cross_volume_coalescing();
    let first = access(shard, OLD);
    let second = Access {
        volume: VolumeId([6; 16]),
        ..access(shard, NEW)
    };
    for request in [first, second] {
        owner.create_volume(request.volume, request.owner_epoch, SECTOR_BYTES as u64)?;
        owner.attach(request.volume, request.owner_epoch, request.attachment)?;
    }
    for request in [first, second] {
        owner.write(request, 0, &[2; SECTOR_BYTES])?;
    }
    let individual_before = owner.store.telemetry().commit;
    for request in [first, second] {
        owner.write(request, 0, &[4; SECTOR_BYTES])?;
    }
    let individual_after = owner.store.telemetry().commit;
    let individual_bytes =
        individual_after.io.write_completed_bytes - individual_before.io.write_completed_bytes;
    assert_eq!(
        individual_after.device_commit.count - individual_before.device_commit.count,
        2
    );
    let paired_before = owner.store.telemetry().commit;
    for stale in [false, true] {
        let before = owner.store.generation()?;
        let held = owner.store.begin_write()?;
        let peer = if stale {
            Access {
                attachment: OLD,
                ..second
            }
        } else {
            second
        };
        std::thread::scope(|threads| -> Result<()> {
            let wait_for = |expected| {
                let until = std::time::Instant::now() + Duration::from_secs(1);
                while owner.pairs.as_ref().unwrap().waiting() != expected {
                    assert!(
                        std::time::Instant::now() < until,
                        "cross-volume pair did not form"
                    );
                    std::thread::yield_now();
                }
            };
            let leader = threads.spawn(|| {
                owner.write_buffered(
                    first,
                    0,
                    bytes::Bytes::from(vec![if stale { 13 } else { 7 }; SECTOR_BYTES]),
                )
            });
            wait_for((true, false));
            let follower = threads.spawn(|| {
                owner.write_buffered(
                    peer,
                    0,
                    bytes::Bytes::from(vec![if stale { 17 } else { 9 }; SECTOR_BYTES]),
                )
            });
            wait_for((true, true));
            held.abort()?;
            leader.join().unwrap()?;
            if stale {
                assert!(matches!(follower.join().unwrap(), Err(Error::Unauthorized)));
            } else {
                follower.join().unwrap()?;
            }
            Ok(())
        })?;
        assert_eq!(owner.store.generation()?, before + 1);
        if !stale {
            let after = owner.store.telemetry().commit;
            let paired_bytes =
                after.io.write_completed_bytes - paired_before.io.write_completed_bytes;
            assert_eq!(
                after.device_commit.count - paired_before.device_commit.count,
                1
            );
            assert!(paired_bytes < individual_bytes);
            eprintln!(
                "cow_pair_bytes separate={individual_bytes} shared={paired_bytes} separate_commits=2 shared_commits=1"
            );
        }
    }
    drop((owner, pool));
    let pool = Pool::open(&[path], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    let mut bytes = [0; SECTOR_BYTES];
    owner.read(first, 0, &mut bytes)?;
    assert_eq!(bytes, [13; SECTOR_BYTES]);
    owner.read(second, 0, &mut bytes)?;
    assert_eq!(bytes, [9; SECTOR_BYTES]);
    Ok(())
}

fn access(shard: ShardId, attachment: Attachment) -> Access {
    Access {
        volume: VOLUME,
        shard,
        owner_epoch: EPOCH,
        attachment,
    }
}

fn create(path: &Path, shard: ShardId, layout: &VolumeLayout) -> Result<NativeBlockShard> {
    let pool = Pool::create_image(path, 128 << 20, Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    owner.create_volume(VOLUME, EPOCH, layout.shard_bytes(shard).unwrap())?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    Ok(owner)
}

#[test]
fn scope_cache_reuses_fence_only_at_the_same_root_and_fences_a_reattached_writer() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let limits = Limits {
        cache_bytes: 0,
        max_read_views: 1,
        ..Limits::default()
    };
    let pool = Pool::create_image(dir.path().join("block.img"), 128 << 20, limits)?;
    let store = pool.raw_store();
    let shard = ShardId(3);
    let owner = NativeBlockShard::new(store.clone(), shard);
    owner.create_volume(VOLUME, EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let old = access(shard, OLD);
    let other = VolumeId([6; 16]);
    owner.create_volume(other, EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(other, EPOCH, NEW)?;

    owner.checked_journal_scope(old)?;
    assert!(matches!(
        owner.checked_journal_scope(Access {
            volume: other,
            ..old
        }),
        Err(Error::Unauthorized)
    ));
    let reads = store.telemetry().reads;
    owner.checked_journal_scope(old)?;
    owner.checked_journal_scope(old)?;
    assert_eq!(store.telemetry().reads, reads + 1);

    store.transaction(|tx| tx.put(b"unrelated", b"new root"))?;
    let reads = store.telemetry().reads;
    owner.checked_journal_scope(old)?;
    assert_eq!(store.telemetry().reads, reads + 1);
    owner.checked_journal_scope(old)?;
    assert_eq!(store.telemetry().reads, reads + 1);

    let remaining = store.limits().memory_bytes - store.budget_stats().used_bytes;
    let held = store.reserve_memory(remaining - SECTOR_BYTES)?;
    assert!(matches!(store.snapshot(), Err(Error::ResourceExhausted(_))));
    owner.checked_journal_scope(old)?;
    assert_eq!(store.telemetry().reads, reads + 1);
    drop(held);

    let view = store.snapshot()?;
    assert!(matches!(
        owner.checked_journal_scope(old),
        Err(Error::ResourceExhausted(message)) if message == "raw read-view limit reached"
    ));
    drop(view);

    let writer = store.begin_write()?;
    std::thread::scope(|threads| {
        let (sent, checked) = std::sync::mpsc::channel();
        let owner = &owner;
        threads.spawn(move || {
            sent.send(owner.checked_journal_scope(old).map(|_| ()))
                .unwrap()
        });
        let result = checked.recv_timeout(std::time::Duration::from_secs(2));
        drop(writer);
        result.expect("cached fence must not wait for the unrelated writer")
    })?;

    owner.detach(VOLUME, EPOCH, OLD)?;
    owner.attach(VOLUME, EPOCH, NEW)?;
    assert!(matches!(
        owner.checked_journal_scope(old),
        Err(Error::Unauthorized)
    ));
    owner.checked_journal_scope(access(shard, NEW))?;
    Ok(())
}

#[test]
fn flush_checks_the_published_fence_while_an_unrelated_writer_is_open() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let shard = ShardId(3);
    let pool = Pool::create_image(dir.path().join("block.img"), 128 << 20, Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    owner.create_volume(VOLUME, EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    let alias = NativeBlockShard::new(owner.store.clone(), shard);
    owner.write(access(shard, OLD), 0, &[7; SECTOR_BYTES])?;
    std::thread::scope(|scope| {
        let (began, admitted) = std::sync::mpsc::channel();
        let (release, waiting) = std::sync::mpsc::channel();
        let writer = scope.spawn(move || {
            owner.store.transaction_wait(WRITE_WAIT, |tx| {
                tx.put(b"unrelated", b"entry")?;
                began.send(()).unwrap();
                waiting.recv().unwrap();
                Ok(())
            })
        });
        admitted.recv().unwrap();
        let before = alias.store.telemetry().commit.io;
        let flushed = alias.flush(access(shard, OLD));
        let after = alias.store.telemetry().commit.io;
        release.send(()).unwrap();
        writer.join().unwrap()?;
        assert_eq!(after.flush_calls, before.flush_calls);
        assert_eq!(after.write_calls, before.write_calls);
        flushed
    })?;
    alias.detach(VOLUME, EPOCH, OLD)?;
    assert!(alias.flush(access(shard, OLD)).is_err());
    Ok(())
}

#[test]
fn stripes_survive_reopen_and_the_expired_writer_cannot_overwrite_them() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let first = ShardId(1);
    let second = ShardId(3);
    let paths = [dir.path().join("first.img"), dir.path().join("second.img")];
    let layout = VolumeLayout::new(
        VOLUME,
        (SECTOR_BYTES * 6) as u64,
        (SECTOR_BYTES * 2) as u64,
        vec![first, second],
    )?;
    let owners = [
        create(&paths[0], first, &layout)?,
        create(&paths[1], second, &layout)?,
    ];
    let mut input = vec![0; SECTOR_BYTES * 3];
    for (i, sector) in input
        .as_chunks_mut::<SECTOR_BYTES>()
        .0
        .iter_mut()
        .enumerate()
    {
        sector.fill(i as u8 + 1);
    }
    for span in layout.segments(SECTOR_BYTES as u64, input.len())? {
        let owner = if span.shard == first {
            &owners[0]
        } else {
            &owners[1]
        };
        owner.write(
            access(span.shard, OLD),
            span.offset,
            &input[span.buffer_offset..][..span.len],
        )?;
        owner.flush(access(span.shard, OLD))?;
    }
    assert!(owners[0].attach(VOLUME, EPOCH, NEW).is_err());
    for (owner, shard) in owners.iter().zip([first, second]) {
        owner.detach(VOLUME, EPOCH, OLD)?;
        owner.detach(VOLUME, EPOCH, OLD)?;
        assert!(owner.attach(VOLUME, EPOCH, OLD).is_err());
        assert!(owner.flush(access(shard, OLD)).is_err());
        owner.attach(VOLUME, EPOCH, NEW)?;
        owner.attach(VOLUME, EPOCH, NEW)?;
    }
    drop(owners);

    let first_pool = Pool::open(&[paths[0].clone()], Limits::default())?;
    let second_pool = Pool::open(&[paths[1].clone()], Limits::default())?;
    let owners = [
        NativeBlockShard::new(first_pool.raw_store(), first),
        NativeBlockShard::new(second_pool.raw_store(), second),
    ];
    let mut output = vec![0xFF; layout.size() as usize];
    for span in layout.segments(0, output.len())? {
        let owner = if span.shard == first {
            &owners[0]
        } else {
            &owners[1]
        };
        owner.read(
            access(span.shard, NEW),
            span.offset,
            &mut output[span.buffer_offset..][..span.len],
        )?;
    }
    assert!(output[..SECTOR_BYTES].iter().all(|&byte| byte == 0));
    assert_eq!(&output[SECTOR_BYTES..SECTOR_BYTES * 4], &input);
    assert!(output[SECTOR_BYTES * 4..].iter().all(|&byte| byte == 0));
    assert!(
        owners[0]
            .write(access(first, OLD), 0, &input[..SECTOR_BYTES])
            .is_err()
    );
    assert!(
        owners[0]
            .write(access(second, NEW), 0, &input[..SECTOR_BYTES])
            .is_err()
    );
    assert!(
        owners[0]
            .write(access(first, NEW), u64::MAX, &input[..SECTOR_BYTES])
            .is_err()
    );
    assert!(
        owners[1]
            .write(
                access(second, NEW),
                SECTOR_BYTES as u64,
                &input[..SECTOR_BYTES * 2]
            )
            .is_err()
    );
    let mut sector = [0; SECTOR_BYTES];
    owners[1].read(access(second, NEW), SECTOR_BYTES as u64, &mut sector)?;
    assert!(sector.iter().all(|&byte| byte == 3));
    owners[1].discard(access(second, NEW), SECTOR_BYTES as u64, SECTOR_BYTES)?;
    owners[1].read(access(second, NEW), SECTOR_BYTES as u64, &mut sector)?;
    assert_eq!(sector, [0; SECTOR_BYTES]);

    owners[1].detach(VOLUME, EPOCH, NEW)?;
    owners[1].retire_volume(VOLUME, EPOCH)?;
    drop(owners);
    drop(second_pool);
    let second_pool = Pool::open(&[paths[1].clone()], Limits::default())?;
    let owner = NativeBlockShard::new(second_pool.raw_store(), second);
    assert!(
        owner
            .attach(
                VOLUME,
                EPOCH,
                Attachment {
                    generation: 3,
                    writer: [7; 16]
                }
            )
            .is_err()
    );
    assert!(
        owner
            .create_volume(VOLUME, OwnerEpoch(8), (SECTOR_BYTES * 2) as u64)
            .is_err()
    );
    Ok(())
}

fn fill_block_metadata(path: &Path) -> Result<()> {
    use volume::{PAGE_BYTES, SEGMENT_BYTES, device::Group};

    let shard = ShardId(3);
    let pool = Pool::create_image(path, (512 << 10) + 4 * SEGMENT_BYTES, Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    owner.create_volume(VOLUME, EPOCH, (2 * SECTOR_BYTES) as u64)?;
    owner.create_volume(VolumeId([6; 16]), EPOCH, SECTOR_BYTES as u64)?;
    owner.attach(VOLUME, EPOCH, OLD)?;
    owner.write_and_flush(access(shard, OLD), 0, &[7; SECTOR_BYTES])?;
    drop((owner, pool));

    // Fill the ordinary metadata allocation without replacing the acknowledged tree.
    let mut group = Group::open(&[path.to_path_buf()])?;
    let root = group.root();
    loop {
        match group.append_page(&[0; PAGE_BYTES]) {
            Ok(_) => {}
            Err(error) if error.is_segment_reserve_exhausted() => break,
            Err(error) => return Err(error),
        }
    }
    assert_eq!(group.empty_segment_capacity(PAGE_BYTES)?, 2);
    group.commit(root)?;
    Ok(())
}

#[test]
fn block_revoke_can_publish_after_normal_metadata_reserve_is_reached() -> Result<()> {
    use contracts::block::BlockAdmin;
    use volume::{PAGE_BYTES, SEGMENT_BYTES, device::Group};

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("block.img");
    let shard = ShardId(3);
    let current = access(shard, OLD);
    let absent = VolumeId([6; 16]);
    fill_block_metadata(&path)?;

    let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    let store = pool.raw_store();
    let owner = NativeBlockShard::new(store.clone(), shard);
    let generation = store.generation()?;
    assert!(matches!(
        owner.detach(VOLUME, EPOCH, NEW),
        Err(Error::Unauthorized)
    ));
    assert!(matches!(
        owner.detach(VOLUME, OwnerEpoch(EPOCH.0 + 1), OLD),
        Err(Error::Conflict(_))
    ));
    let full = owner
        .write_and_flush(current, 0, &[8; SECTOR_BYTES])
        .unwrap_err();
    assert!(full.is_segment_reserve_exhausted(), "{full}");
    assert_eq!(store.generation()?, generation);
    owner.detach(VOLUME, EPOCH, OLD)?;
    assert_eq!(store.generation()?, generation + 1);
    // Ordinary writes cannot borrow remaining pages of the new fence cursor.
    assert!(
        store
            .transaction(|tx| tx.put(b"ordinary", b"value"))
            .unwrap_err()
            .is_segment_reserve_exhausted()
    );
    drop((owner, store, pool));

    let group = Group::open(std::slice::from_ref(&path))?;
    assert_eq!(
        group.empty_segment_capacity(SEGMENT_BYTES as usize - PAGE_BYTES)?,
        1
    );
    drop(group);
    let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    let store = pool.raw_store();
    let owner = NativeBlockShard::new(store.clone(), shard);
    let generation = store.generation()?;
    assert!(matches!(owner.flush(current), Err(Error::Unauthorized)));
    assert!(matches!(
        owner.write_and_flush(current, 0, &[9; SECTOR_BYTES]),
        Err(Error::Unauthorized)
    ));
    assert_eq!(
        store
            .get(&Scope::new(shard, VOLUME)?.sector(0))?
            .unwrap()
            .as_ref(),
        &[7; SECTOR_BYTES]
    );
    assert!(
        store
            .transaction(|tx| tx.put(b"ordinary-after-reopen", b"value"))
            .unwrap_err()
            .is_segment_reserve_exhausted()
    );
    owner.detach(VOLUME, EPOCH, OLD)?;
    assert_eq!(store.generation()?, generation);
    // Revoke must also fence a grant that arrived at other owners but not this one.
    owner.revoke(absent, EPOCH, NEW)?;
    assert!(matches!(
        owner.grant(absent, EPOCH, NEW),
        Err(Error::Conflict(_))
    ));
    drop((owner, store, pool));
    let mut group = Group::open(std::slice::from_ref(&path))?;
    assert_eq!(
        group.empty_segment_capacity(SEGMENT_BYTES as usize - PAGE_BYTES)?,
        1
    );
    // Populate the ordinary headroom cache before exercising reclamation.
    assert!(
        group
            .append_page(&[0; PAGE_BYTES])
            .unwrap_err()
            .is_segment_reserve_exhausted()
    );
    assert!(group.collect_segments(|_, _| Ok(()))?.free_segments >= 1);
    group.append_page(&[0; PAGE_BYTES])?;
    group.rollback_uncommitted()?;
    drop(group);

    let pool = Pool::open(&[path], Limits::default())?;
    let owner = NativeBlockShard::new(pool.raw_store(), shard);
    owner.attach(VOLUME, EPOCH, NEW)?;
    let mut page = [0; SECTOR_BYTES];
    owner.read(access(shard, NEW), 0, &mut page)?;
    assert_eq!(page, [7; SECTOR_BYTES]);
    assert!(matches!(owner.flush(current), Err(Error::Unauthorized)));
    Ok(())
}

#[test]
fn block_revoke_on_full_group_does_not_spend_the_collection_extent() -> Result<()> {
    use volume::{PAGE_BYTES, SEGMENT_BYTES};

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("block.img");
    let shard = ShardId(3);
    let current = access(shard, OLD);
    fill_block_metadata(&path)?;

    // Recreate a full metadata cursor leaving only one empty collection extent.
    let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    let store = pool.raw_store();
    store.drain(WRITE_WAIT)?;
    store.maintenance(|session| {
        let group = session.group();
        let root = group.root();
        for _ in 0..(SEGMENT_BYTES as usize / PAGE_BYTES - 1) {
            group.append_page(&[0; PAGE_BYTES])?;
        }
        assert_eq!(group.empty_segment_capacity(PAGE_BYTES)?, 1);
        group.commit(root)?;
        Ok(())
    })?;
    drop((store, pool));

    for _ in 0..2 {
        let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
        let store = pool.raw_store();
        let owner = NativeBlockShard::new(store.clone(), shard);
        let before = store.generation()?;
        assert!(
            owner
                .detach(VOLUME, EPOCH, OLD)
                .unwrap_err()
                .is_segment_reserve_exhausted()
        );
        assert_eq!(store.generation()?, before);
        // An unsuccessful revoke must leave this exact writer and its acknowledged data intact.
        let mut page = [0; SECTOR_BYTES];
        owner.read(current, 0, &mut page)?;
        assert_eq!(page, [7; SECTOR_BYTES]);
    }
    Ok(())
}

#[test]
fn block_revoke_does_not_acknowledge_a_failed_reserve_write() -> Result<()> {
    use volume::device::{FaultAction, FaultInjection};

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("block.img");
    let shard = ShardId(3);
    let current = access(shard, OLD);
    fill_block_metadata(&path)?;

    let pool = Pool::open(std::slice::from_ref(&path), Limits::default())?;
    let store = pool.raw_store();
    let owner = NativeBlockShard::new(store.clone(), shard);
    let generation = store.generation()?;
    let failure = owner.change_state(VOLUME, EPOCH, WriterTransition::Revoke, |state, _, tx| {
        assert_eq!(state.attachment, OLD);
        state.status = Status::Detached;
        // The first write opens the revocation extent at the ordinary reserve boundary.
        tx.inject_fault(Some(FaultInjection {
            event: 1,
            action: FaultAction::FailBefore,
        }))?;
        Ok(true)
    });
    assert!(
        matches!(failure, Err(Error::Io(_) | Error::OutcomeUnknown(_))),
        "{failure:?}"
    );
    assert!(store.is_fenced());
    drop((owner, store, pool));

    let pool = Pool::open(&[path], Limits::default())?;
    let store = pool.raw_store();
    let owner = NativeBlockShard::new(store.clone(), shard);
    assert_eq!(store.generation()?, generation);
    let mut page = [0; SECTOR_BYTES];
    owner.read(current, 0, &mut page)?;
    assert_eq!(page, [7; SECTOR_BYTES]);
    owner.detach(VOLUME, EPOCH, OLD)?;
    assert!(matches!(owner.flush(current), Err(Error::Unauthorized)));
    Ok(())
}
