use super::{Arc, Device, Duration};
use contracts::{
    block::{Attachment, SECTOR_BYTES, VolumeId, VolumeLayout},
    routing::{OwnerEpoch, OwnerMap, ShardId},
};
use node::{BlockFrontend, BlockRoute};
use pool::{Pool, block::NativeBlockShard};
use std::{
    fs::OpenOptions,
    os::unix::fs::{FileExt, OpenOptionsExt},
    time::Instant,
};
use transport::{BlockClient, ClientConfig, ServerConfig, start_block};

#[repr(align(4096))]
struct Aligned([u8; SECTOR_BYTES * 2]);

#[test]
#[ignore = "requires a Linux worker with the ublk driver"]
fn kernel_queue_and_direct_owner_path() {
    const TOKEN: &str = "authorization-token-only-for-loopback-tests";
    const STRIPE: u64 = 64 * 1024;
    const SAMPLES: usize = 300;
    const INTERVAL: Duration = Duration::from_millis(5);

    let work = tempfile::tempdir().unwrap();
    let shards = [ShardId(7), ShardId(11)];
    let volume = VolumeId([7; 16]);
    let epoch = OwnerEpoch(3);
    let attachment = Attachment {
        generation: 1,
        writer: [9; 16],
    };
    let layout = VolumeLayout::new(volume, 2 << 20, STRIPE, shards.to_vec()).unwrap();
    let mut listeners = Vec::new();
    let mut routes = Vec::new();
    for shard in shards {
        let path = work.path().join(shard.0.to_string());
        let pool = Pool::create_image(&path, 128 << 20, volume::Limits::default()).unwrap();
        let owner = Arc::new(NativeBlockShard::new(pool.raw_store(), shard));
        owner
            .create_volume(volume, epoch, layout.shard_bytes(shard).unwrap())
            .unwrap();
        owner.attach(volume, epoch, attachment).unwrap();
        let listener =
            start_block(ServerConfig::loopback(0, TOKEN), owner, attachment.writer).unwrap();
        let client = Arc::new(
            BlockClient::with_config(ClientConfig::new(listener.address(), TOKEN)).unwrap(),
        );
        routes.push((
            shard,
            BlockRoute {
                owner_epoch: epoch,
                owner: client,
            },
        ));
        listeners.push(listener);
    }
    let map = Arc::new(OwnerMap::new(1, routes).unwrap());
    let frontend = Arc::new(BlockFrontend::new(layout, map, attachment).unwrap());
    let mut device = Device::start(frontend.clone()).unwrap();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_DIRECT)
        .open(device.path())
        .unwrap();

    let mut input = Aligned([0x27; SECTOR_BYTES * 2]);
    input.0[SECTOR_BYTES..].fill(0xa1);
    let mut output = Aligned([0; SECTOR_BYTES * 2]);
    let offset = STRIPE - SECTOR_BYTES as u64;
    file.write_all_at(&input.0, offset).unwrap();
    frontend.flush().unwrap();
    file.read_exact_at(&mut output.0, offset).unwrap();
    assert_eq!(output.0, input.0);

    for (repeat, kernel) in [false, true, true, false].into_iter().enumerate() {
        for write in [true, false] {
            let mut samples = [0; SAMPLES];
            let started = Instant::now();
            for (index, sample) in samples.iter_mut().enumerate() {
                let due = started + INTERVAL * index as u32;
                std::thread::sleep(due.saturating_duration_since(Instant::now()));
                let offset = if index % 2 == 0 { 0 } else { STRIPE };
                let input = &input.0[..SECTOR_BYTES];
                let output = &mut output.0[..SECTOR_BYTES];
                let beginning = Instant::now();
                match (kernel, write) {
                    (true, true) => file.write_all_at(input, offset).unwrap(),
                    (false, true) => frontend.write(offset, input).unwrap(),
                    (true, false) => file.read_exact_at(output, offset).unwrap(),
                    (false, false) => frontend.read(offset, output).unwrap(),
                }
                *sample = beginning.elapsed().as_nanos();
                if !write {
                    assert_eq!(output, input);
                }
            }
            let elapsed = started.elapsed().as_micros();
            samples.sort_unstable();
            eprintln!(
                "ublk_path repeat={repeat} kernel={kernel} write={write} samples={SAMPLES} elapsed_us={elapsed} p50_ns={} p99_ns={}",
                samples[SAMPLES.div_ceil(2) - 1],
                samples[(SAMPLES * 99).div_ceil(100) - 1],
            );
        }
    }

    drop(file);
    device.stop().unwrap();
    drop((device, frontend));
    for listener in listeners {
        listener.shutdown().unwrap();
    }
}
