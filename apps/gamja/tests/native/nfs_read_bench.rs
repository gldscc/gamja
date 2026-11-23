use super::{native, spawn_owner, wait_ready};
use filesystem::{
    BLOCK_BYTES,
    model::{EntryCondition, Kind, SetAttributes},
};
use nfs::{rpc, wire};
use std::{
    collections::BTreeMap,
    net::{SocketAddr, TcpStream},
    sync::mpsc,
    time::{Duration, Instant},
};

const IO_BYTES: usize = 1024 * 1024;
const PARTS: usize = IO_BYTES / BLOCK_BYTES;
const ALL_PARTS: u16 = u16::MAX;
const TIMEOUT: Duration = Duration::from_secs(15);

#[test]
#[ignore = "loopback NFSv4.0 read benchmark against the native daemon"]
fn native_nfs_single_tcp_read_bench() {
    let concurrency = setting("GAMJA_TEST_NFS_READ_CONCURRENCY", 32, 32);
    let samples = setting("GAMJA_TEST_NFS_READ_SAMPLES", 1024, 65_536);
    assert!(samples >= concurrency);
    let root = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        root.path().join("pool.img"),
        256 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let files = pool.filesystem(model::DatasetId(7), true).unwrap();
    let mut state = 91u64;
    let dense: Vec<_> = (0..IO_BYTES)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state as u8
        })
        .collect();
    let (base, _) = files
        .replace_object(
            files.root(),
            "base",
            &mut dense.as_slice(),
            EntryCondition::Any,
            &[],
        )
        .unwrap();
    let overlay = files
        .create_node(
            files.root(),
            "overlay",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    for (index, block) in dense.as_chunks::<BLOCK_BYTES>().0.iter().enumerate() {
        assert_eq!(
            files
                .write(overlay, (index * BLOCK_BYTES) as u64, block)
                .unwrap(),
            BLOCK_BYTES
        );
    }
    let mut mixed = dense.clone();
    let base_visible = 14 * BLOCK_BYTES + 137;
    let (sparse, _) = files
        .replace_object(
            files.root(),
            "mixed",
            &mut &dense[..base_visible],
            EntryCondition::Any,
            &[],
        )
        .unwrap();
    let replacement = &mut mixed[4 * BLOCK_BYTES..5 * BLOCK_BYTES];
    replacement.reverse();
    assert_eq!(
        files
            .write(sparse.inode, (4 * BLOCK_BYTES) as u64, replacement)
            .unwrap(),
        BLOCK_BYTES
    );
    mixed[base_visible..].fill(0);
    for inode in [base.inode, overlay, sparse.inode] {
        files
            .setattr(
                inode,
                &SetAttributes {
                    size: Some(IO_BYTES as u64),
                    uid: Some(1000),
                    gid: Some(1000),
                    mode: Some(0o600),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    drop((files, pool));

    let config = root.path().join("owner.toml");
    std::fs::write(
        &config,
        "devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1\"\nallow_insecure_loopback=true\nbootstrap_admin_password_env=\"GAMJA_NATIVE_ADMIN_PASSWORD\"\n[nfs]\nbind=\"127.0.0.1:0\"\ndataset=7\nroot_squash=true\n",
    ).unwrap();
    let socket = root.path().join("run/native.sock");
    let mut owner = spawn_owner(&config, None);
    let address = wait_ready(&mut owner, &socket).nfs.unwrap();
    let errors = [("base", &dense), ("overlay", &dense), ("mixed", &mixed)]
        .into_iter()
        .map(|(name, expected)| cell(address, name, expected, samples, concurrency))
        .sum::<usize>();
    let reply = native::control(&socket, &native::ControlRequest::Drain).unwrap();
    assert!(reply.ok, "{:?}", reply.error);
    assert!(owner.0.wait().unwrap().success());
    assert_eq!(errors, 0, "failed logical NFS reads");
}

fn setting(name: &str, default: usize, max: usize) -> usize {
    let Some(value) = std::env::var_os(name) else {
        return default;
    };
    let value: usize = value.to_str().unwrap().parse().unwrap();
    assert!((1..=max).contains(&value), "{name} is out of range");
    value
}

fn cell(
    address: SocketAddr,
    name: &str,
    expected: &[u8],
    samples: usize,
    concurrency: usize,
) -> usize {
    let mut reader = TcpStream::connect(address).unwrap();
    reader.set_read_timeout(Some(TIMEOUT)).unwrap();
    reader.set_write_timeout(Some(TIMEOUT)).unwrap();
    reader.set_nodelay(true).unwrap();
    let handle = lookup(&mut reader, name);
    let mut writer = reader.try_clone().unwrap();
    let mut starts = vec![None; samples];
    let mut seen = vec![0u16; samples];
    let mut good = vec![0u16; samples];
    let mut latencies = Vec::with_capacity(samples);
    let mut statuses = BTreeMap::new();
    let mut wire_bytes = 0;
    let start = Instant::now();
    std::thread::scope(|scope| {
        let (send, receive) = mpsc::sync_channel(concurrency);
        scope.spawn(move || {
            for sample in receive {
                for part in 0..PARTS {
                    let mut ops = wire::Encoder::default();
                    ops.u32(22); // PUTFH
                    ops.opaque(&handle);
                    ops.u32(25); // READ
                    ops.fixed(&[0; 16]);
                    ops.u64((part * BLOCK_BYTES) as u64);
                    ops.u32(BLOCK_BYTES as u32);
                    rpc::write_record(
                        &mut writer,
                        &call((1 + sample * PARTS + part) as u32, 2, &ops),
                    )
                    .unwrap();
                }
            }
        });
        let mut next = concurrency;
        for (sample, start) in starts[..next].iter_mut().enumerate() {
            *start = Some(Instant::now());
            send.send(sample).unwrap();
        }
        for _ in 0..(samples * PARTS) {
            let bytes = rpc::read_record(&mut reader, BLOCK_BYTES + 4096)
                .unwrap()
                .unwrap();
            let finished = Instant::now();
            wire_bytes += bytes.len() + 4;
            let (xid, mut reply) = accepted(&bytes);
            let index = xid.checked_sub(1).unwrap() as usize;
            let (sample, part) = (index / PARTS, index % PARTS);
            assert!(
                sample < next && seen[sample] & (1 << part) == 0,
                "unexpected XID {xid}"
            );
            seen[sample] |= 1 << part;
            let status = reply.u32().unwrap();
            *statuses.entry(status).or_insert(0usize) += 1;
            if status == wire::OK {
                assert!(reply.opaque(1024).unwrap().is_empty());
                assert_eq!(reply.u32().unwrap(), 2);
                assert_eq!((reply.u32().unwrap(), reply.u32().unwrap()), (22, wire::OK));
                assert_eq!((reply.u32().unwrap(), reply.u32().unwrap()), (25, wire::OK));
                assert_eq!(reply.bool().unwrap(), part + 1 == PARTS);
                assert_eq!(
                    reply.opaque(BLOCK_BYTES).unwrap(),
                    &expected[part * BLOCK_BYTES..(part + 1) * BLOCK_BYTES]
                );
                reply.finish().unwrap();
                good[sample] |= 1 << part;
            }
            if seen[sample] == ALL_PARTS {
                if good[sample] == ALL_PARTS {
                    latencies.push(finished.duration_since(starts[sample].unwrap()));
                }
                if next < samples {
                    starts[next] = Some(Instant::now());
                    send.send(next).unwrap();
                    next += 1;
                }
            }
        }
    });
    let elapsed = start.elapsed().as_secs_f64();
    latencies.sort_unstable();
    let successes = latencies.len();
    let p99 = successes
        .checked_sub(1)
        .map(|_| latencies[(99 * successes).div_ceil(100) - 1].as_secs_f64() * 1000.0);
    println!(
        "{}",
        serde_json::json!({
            "layout": name, "logical_bytes": IO_BYTES, "rpc_bytes": BLOCK_BYTES,
            "tcp_connections": 1, "concurrency": concurrency, "attempts": samples,
            "successes": successes, "errors": samples - successes, "rpc_statuses": statuses,
            "tcp_reply_record_bytes": wire_bytes, "elapsed_seconds": elapsed,
            "goodput_mib_s": successes as f64 / elapsed, "p99_ms": p99,
        })
    );
    samples - successes
}

fn lookup(stream: &mut TcpStream, name: &str) -> Vec<u8> {
    let mut ops = wire::Encoder::default();
    ops.u32(24); // PUTROOTFH
    ops.u32(15); // LOOKUP
    ops.string(name);
    ops.u32(10); // GETFH
    rpc::write_record(stream, &call(0, 3, &ops)).unwrap();
    let bytes = rpc::read_record(stream, 4096).unwrap().unwrap();
    let (xid, mut reply) = accepted(&bytes);
    assert_eq!(xid, 0);
    assert_eq!(reply.u32().unwrap(), wire::OK);
    assert!(reply.opaque(1024).unwrap().is_empty());
    assert_eq!(reply.u32().unwrap(), 3);
    for operation in [24, 15, 10] {
        assert_eq!(
            (reply.u32().unwrap(), reply.u32().unwrap()),
            (operation, wire::OK)
        );
    }
    let handle = reply.opaque(128).unwrap().to_vec();
    reply.finish().unwrap();
    handle
}

fn accepted(bytes: &[u8]) -> (u32, wire::Decoder<'_>) {
    let mut input = wire::Decoder::new(bytes);
    let xid = input.u32().unwrap();
    for value in [1, 0, 0, 0, 0] {
        assert_eq!(input.u32().unwrap(), value);
    }
    (xid, input)
}

fn call(xid: u32, count: u32, operations: &wire::Encoder) -> Vec<u8> {
    let mut auth = wire::Encoder::default();
    auth.u32(0);
    auth.string("native-test");
    for value in [1000, 1000, 0] {
        auth.u32(value);
    }
    let mut call = wire::Encoder::default();
    for value in [xid, 0, 2, 100003, 4, 1, 1] {
        call.u32(value);
    }
    call.opaque(&auth.bytes);
    call.u32(0);
    call.opaque(&[]);
    call.string("");
    call.u32(0);
    call.u32(count);
    call.fixed(&operations.bytes);
    call.bytes
}
