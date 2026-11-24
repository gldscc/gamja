use contracts::{
    ObjectService,
    block::{Attachment, BlockOwner, SECTOR_BYTES, VolumeId, VolumeLayout},
    routing::{OwnerEpoch, OwnerMap, ShardId},
};
use model::{DatasetId, Error, ObjectCondition};
use node::{BlockFrontend, BlockRoute};
use pool::{Pool, block::NativeBlockShard};
use std::{path::Path, sync::Arc};
use transport::{
    BlockClient, ClientConfig, ObjectClient, ServerConfig, start_block, start_objects,
};

const TOKEN: &str = "authorization-token-only-for-loopback-tests";

fn create_pool(path: &Path) -> Pool {
    Pool::create_image(path, 128 << 20, volume::Limits::default()).unwrap()
}

#[test]
fn one_volume_routes_to_two_durable_owners_and_fences_wrong_writers() {
    let work = tempfile::tempdir().unwrap();
    let ids = [ShardId(7), ShardId(11)];
    let paths = [work.path().join("west"), work.path().join("east")];
    let volume = VolumeId([7; 16]);
    let attachment = Attachment {
        generation: 1,
        writer: [9; 16],
    };
    let epoch = OwnerEpoch(3);
    let layout = || {
        VolumeLayout::new(
            volume,
            (SECTOR_BYTES * 8) as u64,
            (SECTOR_BYTES * 2) as u64,
            ids.to_vec(),
        )
        .unwrap()
    };
    let geometry = layout();
    let mut owners = Vec::new();
    let mut listeners = Vec::new();

    for (index, &id) in ids.iter().enumerate() {
        let pool = create_pool(&paths[index]);
        let owner = Arc::new(NativeBlockShard::new(pool.raw_store(), id));
        owner
            .create_volume(volume, epoch, geometry.shard_bytes(id).unwrap())
            .unwrap();
        owner.attach(volume, epoch, attachment).unwrap();
        let listener =
            start_block(ServerConfig::loopback(0, TOKEN), owner, attachment.writer).unwrap();
        let client = Arc::new(
            BlockClient::with_config(ClientConfig::new(listener.address(), TOKEN)).unwrap(),
        );
        owners.push((
            id,
            BlockRoute {
                owner_epoch: epoch,
                owner: client,
            },
        ));
        listeners.push(listener);
    }

    let map = Arc::new(OwnerMap::new(5, owners).unwrap());
    let frontend = BlockFrontend::new(layout(), map.clone(), attachment).unwrap();
    let mut data = vec![0x27; SECTOR_BYTES * 4];
    data[SECTOR_BYTES * 2..].fill(0xa1);
    frontend.write_and_flush(0, &data).unwrap();
    frontend
        .write_and_flush(0, &data[..2 * SECTOR_BYTES])
        .unwrap();
    let wrong = BlockFrontend::new(
        layout(),
        map.clone(),
        Attachment {
            generation: 1,
            writer: [8; 16],
        },
    )
    .unwrap();
    assert!(matches!(
        wrong.write(0, &vec![0; SECTOR_BYTES]),
        Err(Error::Unauthorized)
    ));
    let mut output = vec![0; data.len()];
    frontend.read(0, &mut output).unwrap();
    assert_eq!(output, data);
    drop((frontend, wrong, map));
    for listener in listeners {
        listener.shutdown().unwrap();
    }

    for (index, &id) in ids.iter().enumerate() {
        let pool = Pool::open(&[paths[index].clone()], volume::Limits::default()).unwrap();
        let owner = NativeBlockShard::new(pool.raw_store(), id);
        let access = contracts::block::Access {
            volume,
            shard: id,
            owner_epoch: epoch,
            attachment,
        };
        let mut local = vec![0; SECTOR_BYTES * 2];
        owner.read(access, 0, &mut local).unwrap();
        assert_eq!(local, data[index * SECTOR_BYTES * 2..][..SECTOR_BYTES * 2]);
    }
}

#[test]
fn combined_block_rpc_reports_uncertainty_if_flush_fails_after_write() {
    use contracts::block::Access;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    struct FailsAfterWrite {
        wrote: AtomicBool,
        fail_flush: AtomicBool,
        buffered: bool,
    }
    impl BlockOwner for FailsAfterWrite {
        fn read(&self, _: Access, _: u64, _: &mut [u8]) -> model::Result<()> {
            unreachable!()
        }
        fn write(&self, _: Access, _: u64, _: &[u8]) -> model::Result<()> {
            self.wrote.store(true, Ordering::Relaxed);
            Ok(())
        }
        fn discard(&self, _: Access, _: u64, _: usize) -> model::Result<()> {
            unreachable!()
        }
        fn flush(&self, _: Access) -> model::Result<()> {
            assert!(self.wrote.load(Ordering::Relaxed));
            if self.fail_flush.load(Ordering::Relaxed) {
                Err(Error::Unauthorized)
            } else {
                Ok(())
            }
        }
        fn coalesces_sector_writes(&self) -> bool {
            self.buffered
        }
    }
    let writer = [8; 16];
    let access = Access {
        volume: VolumeId([1; 16]),
        shard: ShardId(0),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer,
        },
    };
    for buffered in [false, true] {
        let owner = Arc::new(FailsAfterWrite {
            wrote: AtomicBool::new(false),
            fail_flush: AtomicBool::new(true),
            buffered,
        });
        let charged = Arc::new(AtomicUsize::new(0));
        let mut config = ServerConfig::loopback(0, TOKEN);
        let requested = charged.clone();
        config.memory_reserve = Some(Arc::new(move |bytes| {
            requested.fetch_max(bytes, Ordering::Relaxed);
            if bytes > 2 * SECTOR_BYTES {
                return Err(Error::ResourceExhausted("test request budget".into()));
            }
            Ok(Box::new(()))
        }));
        let listener = start_block(config, owner.clone(), writer).unwrap();
        let client =
            BlockClient::with_config(ClientConfig::new(listener.address(), TOKEN)).unwrap();
        assert!(matches!(
            client.write_and_flush(access, 0, &[9; SECTOR_BYTES]),
            Err(Error::OutcomeUnknown(_))
        ));
        assert!(owner.wrote.load(Ordering::Relaxed));
        assert_eq!(charged.load(Ordering::Relaxed), SECTOR_BYTES + 75);
        owner.fail_flush.store(false, Ordering::Relaxed);
        client
            .write_and_flush(access, 0, &[9; SECTOR_BYTES])
            .unwrap();
        listener.shutdown().unwrap();
    }
}

#[test]
fn object_owner_enforces_epoch_payload_budget_and_activation_auth() -> model::Result<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpStream,
        time::Duration,
    };

    let work = tempfile::tempdir()?;
    let path = work.path().join("owner");
    let pool = create_pool(&path);
    let owner = pool.user_objects();
    let epoch = 7;
    let digest = [42; 32];
    let dataset = DatasetId(7);

    assert!(matches!(
        start_objects(ServerConfig::loopback(0, TOKEN), owner.clone(), 0),
        Err(Error::InvalidArgument(_))
    ));
    let mut cfg = ServerConfig::loopback(0, TOKEN);
    cfg.max_stream_bytes = 4;
    cfg.object_activation_digest = Some(digest);
    let listener = start_objects(cfg, owner.clone(), epoch)?;
    let config = ClientConfig::new(listener.address(), TOKEN);
    assert!(matches!(
        ObjectClient::with_config(config.clone(), 0),
        Err(Error::InvalidArgument(_))
    ));

    // Missing/zero/duplicate/stale epoch headers are rejected before reading body.
    for route in [
        "/v1/objects",
        "/v1/objects/read",
        "/v1/objects/write",
        "/v1/objects/activation",
    ] {
        for (headers, status) in [
            ("", 400),
            ("x-gamja-owner-epoch: 0\r\n", 400),
            ("x-gamja-owner-epoch: 7\r\nx-gamja-owner-epoch: 7\r\n", 400),
            ("x-gamja-owner-epoch: 6\r\n", 409),
        ] {
            let mut stream = TcpStream::connect(listener.address())?;
            stream.set_read_timeout(Some(Duration::from_secs(2)))?;
            write!(
                stream,
                "POST {route} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/x-gamja-rpc\r\n{headers}Content-Length: 65536\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
            )?;
            let mut response = String::new();
            BufReader::new(stream).read_line(&mut response)?;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{route}: {response}"
            );
        }
    }

    // Activation probe enforces token, epoch, and empty body.
    let current = ObjectClient::with_config(config.clone(), epoch)?;
    let stale = ObjectClient::with_config(config, epoch - 1)?;
    assert_eq!(current.activation_digest()?, Some(digest));
    assert!(matches!(stale.activation_digest(), Err(Error::Conflict(_))));
    let unauthorized = ObjectClient::with_config(
        ClientConfig::new(listener.address(), "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
        epoch,
    )?;
    assert!(matches!(
        unauthorized.activation_digest(),
        Err(Error::Unauthorized)
    ));
    let mut stream = TcpStream::connect(listener.address())?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    write!(
        stream,
        "POST /v1/objects/activation HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/x-gamja-rpc\r\nx-gamja-owner-epoch: 7\r\nContent-Length: 65536\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = String::new();
    BufReader::new(stream).read_line(&mut response)?;
    assert!(response.starts_with("HTTP/1.1 400 "), "{response}");

    // Payload budget rejects oversize writes and accepts exact limit; stale epoch is fenced.
    assert!(matches!(
        current.put_object_bytes(
            dataset,
            "too-large",
            b"12345",
            ObjectCondition::Missing,
            &[]
        ),
        Err(Error::ResourceExhausted(_))
    ));
    assert!(matches!(
        owner.head_object(dataset, "too-large"),
        Err(Error::NotFound)
    ));
    let exact =
        current.put_object_bytes(dataset, "exact", b"1234", ObjectCondition::Missing, &[])?;
    assert_eq!(exact.size, 4);
    assert!(matches!(
        stale.put_object_bytes(dataset, "exact", &[], ObjectCondition::Any, &[]),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        stale.head_object(dataset, "exact"),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        stale.delete_object(dataset, "exact", ObjectCondition::Version(exact.version)),
        Err(Error::Conflict(_))
    ));
    assert_eq!(owner.head_object(dataset, "exact")?, exact);
    listener.shutdown()?;
    drop((owner, pool));

    let reopened = Pool::open(&[path], volume::Limits::default())?.user_objects();
    let mut out = Vec::new();
    reopened.get_range(&exact, 0, exact.size, &mut out)?;
    assert_eq!(out, b"1234");
    Ok(())
}
