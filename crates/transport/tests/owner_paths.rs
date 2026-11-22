use contracts::{
    ObjectService,
    block::{Attachment, BlockOwner, ReadySectorPairing, SECTOR_BYTES, VolumeId, VolumeLayout},
    routing::{OwnerEpoch, OwnerMap, ShardId},
};
use model::{DatasetId, Error, ObjectCondition};
use node::{BlockFrontend, BlockRoute, ObjectRange, RangeObjects};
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
fn one_bucket_uses_two_direct_owner_connections() {
    let work = tempfile::tempdir().unwrap();
    let dataset = DatasetId(7);
    let left = create_pool(&work.path().join("left")).user_objects();
    let right = create_pool(&work.path().join("right")).user_objects();
    let epoch = 4;
    let listener_a = start_objects(ServerConfig::loopback(0, TOKEN), left.clone(), epoch).unwrap();
    let listener_b = start_objects(ServerConfig::loopback(0, TOKEN), right.clone(), epoch).unwrap();
    let remote = |addr| {
        Arc::new(ObjectClient::with_config(ClientConfig::new(addr, TOKEN), epoch).unwrap())
            as Arc<dyn ObjectService>
    };
    let bucket = RangeObjects::new(
        dataset,
        vec![
            ObjectRange {
                start: String::new(),
                shard: ShardId(10),
            },
            ObjectRange {
                start: "m".into(),
                shard: ShardId(11),
            },
        ],
        Arc::new(
            OwnerMap::new(
                epoch,
                [
                    (ShardId(10), remote(listener_a.address())),
                    (ShardId(11), remote(listener_b.address())),
                ],
            )
            .unwrap(),
        ),
    )
    .unwrap();

    let a = bucket
        .put_object_bytes(
            dataset,
            "apple",
            b"alpha",
            ObjectCondition::Missing,
            b"left",
        )
        .unwrap();
    let b = bucket
        .put_object_bytes(
            dataset,
            "melon",
            b"beta",
            ObjectCondition::Missing,
            b"right",
        )
        .unwrap();
    assert_eq!(left.head_object(dataset, "apple").unwrap(), a);
    assert_eq!(right.head_object(dataset, "melon").unwrap(), b);
    assert!(matches!(
        left.head_object(dataset, "melon"),
        Err(Error::NotFound)
    ));
    let first = bucket.list_objects(dataset, "", None, 1).unwrap();
    let second = bucket
        .list_objects(dataset, "", first.next_cursor.as_deref(), 1)
        .unwrap();
    assert_eq!(first.objects, [a]);
    assert_eq!(second.objects, std::slice::from_ref(&b));
    assert!(second.next_cursor.is_none());

    let mut output = Vec::new();
    bucket.get_range(&b, 1, 2, &mut output).unwrap();
    assert_eq!(output, b"et");
    bucket
        .put_object_bytes(
            dataset,
            "melon",
            b"updated",
            ObjectCondition::Version(b.version),
            b"right",
        )
        .unwrap();
    output.clear();
    assert!(matches!(
        bucket.get_range(&b, 0, 4, &mut output),
        Err(Error::Conflict(_))
    ));
    assert!(output.is_empty());
}

#[test]
fn whole_object_route_opens_once_and_keeps_that_version_through_body() -> model::Result<()> {
    use contracts::shard::{ReadBody, ReadReply, ReadRequest, read_whole};
    use model::{ObjectInfo, ObjectPage};
    use std::{
        io::{Read, Write},
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
            mpsc,
        },
        time::{Duration, Instant},
    };

    type Pause = (mpsc::Sender<()>, mpsc::Receiver<()>, bool);

    struct Observed {
        inner: Arc<dyn ObjectService>,
        heads: AtomicUsize,
        opens: AtomicUsize,
        next: Mutex<Option<Pause>>,
    }
    struct Paused {
        body: Box<dyn ReadBody>,
        pause: Pause,
    }
    impl Paused {
        fn wait(&self) -> model::Result<()> {
            let (started, resume, _) = &self.pause;
            started.send(()).unwrap();
            resume
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))?;
            Ok(())
        }
    }
    impl ReadBody for Paused {
        fn copy(
            self: Box<Self>,
            offset: u64,
            length: u64,
            out: &mut dyn Write,
        ) -> model::Result<()> {
            assert!(!self.pause.2);
            self.wait()?;
            self.body.copy(offset, length, out)
        }
        fn supports_frames(&self) -> bool {
            self.pause.2
        }
        fn frames(
            self: Box<Self>,
            offset: u64,
            length: u64,
            sink: &mut dyn contracts::frames::FrameSink,
        ) -> model::Result<()> {
            assert!(self.body.supports_frames());
            self.wait()?;
            self.body.frames(offset, length, sink)
        }
    }
    impl ObjectService for Observed {
        fn open_read(&self, dataset: DatasetId, key: &str) -> Option<model::Result<ReadReply>> {
            self.opens.fetch_add(1, Ordering::Relaxed);
            self.inner.open_read(dataset, key).map(|opened| {
                let mut opened = opened?;
                if let Some(pause) = self.next.lock().unwrap().take() {
                    opened.body = Box::new(Paused {
                        body: opened.body,
                        pause,
                    });
                }
                Ok(opened)
            })
        }
        fn head_object(&self, dataset: DatasetId, key: &str) -> model::Result<ObjectInfo> {
            self.heads.fetch_add(1, Ordering::Relaxed);
            self.inner.head_object(dataset, key)
        }
        fn put_object(
            &self,
            d: DatasetId,
            k: &str,
            i: &mut dyn Read,
            c: ObjectCondition,
            m: &[u8],
        ) -> model::Result<ObjectInfo> {
            self.inner.put_object(d, k, i, c, m)
        }
        fn get_range(
            &self,
            o: &ObjectInfo,
            from: u64,
            len: u64,
            out: &mut dyn Write,
        ) -> model::Result<()> {
            self.inner.get_range(o, from, len, out)
        }
        fn delete_object(&self, d: DatasetId, k: &str, c: ObjectCondition) -> model::Result<()> {
            self.inner.delete_object(d, k, c)
        }
        fn list_objects(
            &self,
            d: DatasetId,
            p: &str,
            a: Option<&str>,
            l: usize,
        ) -> model::Result<ObjectPage> {
            self.inner.list_objects(d, p, a, l)
        }
        fn rename_object(&self, d: DatasetId, s: &str, t: &str) -> model::Result<()> {
            self.inner.rename_object(d, s, t)
        }
    }

    let work = tempfile::tempdir()?;
    let pool = create_pool(&work.path().join("owner"));
    let owner = pool.user_objects();
    let store = pool.raw_store();
    let dataset = DatasetId(7);
    let key = "whole";
    let payload = vec![0x17; 1 << 20];
    let original =
        owner.put_object_bytes(dataset, key, &payload, ObjectCondition::Missing, b"first")?;
    let (resume, paused) = mpsc::channel();
    let (started, running) = mpsc::channel();
    let observed = Arc::new(Observed {
        inner: owner.clone(),
        heads: AtomicUsize::new(0),
        opens: AtomicUsize::new(0),
        next: Mutex::new(Some((started, paused, false))),
    });
    let mut limits = ServerConfig::loopback(0, TOKEN);
    limits.max_workers = 1;
    let listener = start_objects(limits, observed.clone(), 2)?;
    let config = ClientConfig::new(listener.address(), TOKEN);
    let client = Arc::new(ObjectClient::with_config(config.clone(), 2)?);
    let owner_range = Arc::new(RangeObjects::scoped_owner(
        2,
        dataset,
        String::new(),
        None,
        client.clone(),
    )?);
    let route: Arc<dyn ObjectService> = Arc::new(node::LocalObjects::new(Arc::new(
        node::Owner::new(owner_range),
    )));
    let open = |key| {
        read_whole(
            &route,
            ReadRequest {
                dataset,
                key,
                expected_version: None,
            },
        )
    };

    let selected = open(key)?;
    running.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(selected.object, original);
    assert_eq!(
        (
            observed.heads.load(Ordering::Relaxed),
            observed.opens.load(Ordering::Relaxed)
        ),
        (0, 1)
    );
    assert_eq!(store.activity().read_views, 1);
    assert!(matches!(
        client.head_object(dataset, key),
        Err(Error::ResourceExhausted(_))
    ));
    owner.put_object_bytes(
        dataset,
        key,
        &vec![0xa1; 8 << 20],
        ObjectCondition::Version(original.version),
        b"second",
    )?;
    resume.send(()).unwrap();
    let mut out = Vec::new();
    selected.body.copy(0, original.size, &mut out)?;
    assert_eq!(out, payload);

    let (resume, paused) = mpsc::channel();
    let (started, running) = mpsc::channel();
    *observed.next.lock().unwrap() = Some((started, paused, true));
    let canceled = open(key)?;
    running.recv_timeout(Duration::from_secs(3)).unwrap();
    assert_eq!(canceled.object.size, 8 << 20);
    assert_eq!(store.activity().read_views, 1);
    drop(canceled);
    resume.send(()).unwrap();
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        match open("missing") {
            Err(Error::NotFound) => break,
            Err(Error::ResourceExhausted(_)) if Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(2))
            }
            Err(error) => panic!("owner read worker not returned: {error}"),
            Ok(_) => panic!("missing object returned a body"),
        }
    }
    assert_eq!(store.activity().read_views, 0);
    assert_eq!(
        (
            observed.heads.load(Ordering::Relaxed),
            observed.opens.load(Ordering::Relaxed)
        ),
        (0, 3)
    );
    let stale = ObjectClient::with_config(config, 1)?;
    assert!(matches!(
        stale.open_whole_read(dataset, key),
        Some(Err(Error::Conflict(_)))
    ));
    let wrong = ObjectClient::with_config(
        ClientConfig::new(
            listener.address(),
            "wrong-authorization-token-for-loopback-tests",
        ),
        2,
    )?;
    assert!(matches!(
        wrong.open_whole_read(dataset, key),
        Some(Err(Error::Unauthorized))
    ));
    assert_eq!(observed.opens.load(Ordering::Relaxed), 3);
    listener.shutdown()?;
    Ok(())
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
        ready: bool,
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
        fn ready_sector_pairing(&self) -> ReadySectorPairing {
            if self.ready {
                ReadySectorPairing::AtDispatch {
                    cross_volume: false,
                }
            } else {
                ReadySectorPairing::Disabled
            }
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
    for (buffered, ready) in [(false, false), (true, false), (false, true)] {
        let owner = Arc::new(FailsAfterWrite {
            wrote: AtomicBool::new(false),
            fail_flush: AtomicBool::new(true),
            buffered,
            ready,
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
        if ready {
            owner.fail_flush.store(false, Ordering::Relaxed);
            client
                .write_and_flush(access, 0, &[9; SECTOR_BYTES])
                .unwrap();
        }
        listener.shutdown().unwrap();
    }
}

#[test]
fn block_checkpoint_uses_a_spare_worker_and_shutdown_joins_it() {
    for ready in [false, true] {
        check_block_checkpoint_with_two_workers(ready);
    }
}

fn check_block_checkpoint_with_two_workers(ready: bool) {
    use contracts::block::Access;
    use std::sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    };
    use std::time::Duration;

    struct Checkpoint {
        ready_lane: bool,
        ready: AtomicBool,
        entered: mpsc::Sender<()>,
        released: Mutex<mpsc::Receiver<()>>,
    }
    impl BlockOwner for Checkpoint {
        fn read(&self, _: Access, _: u64, _: &mut [u8]) -> model::Result<()> {
            unreachable!()
        }
        fn write(&self, _: Access, _: u64, _: &[u8]) -> model::Result<()> {
            self.ready.store(true, Ordering::Release);
            Ok(())
        }
        fn discard(&self, _: Access, _: u64, _: usize) -> model::Result<()> {
            unreachable!()
        }
        fn flush(&self, _: Access) -> model::Result<()> {
            Ok(())
        }
        fn ready_sector_pairing(&self) -> ReadySectorPairing {
            if self.ready_lane {
                ReadySectorPairing::AtDispatch {
                    cross_volume: false,
                }
            } else {
                ReadySectorPairing::Disabled
            }
        }
        fn has_background_checkpoint(&self) -> bool {
            true
        }
        fn background_checkpoint_due(&self) -> bool {
            self.ready.load(Ordering::Acquire)
        }
        fn checkpoint_background(&self) -> model::Result<()> {
            self.ready.store(false, Ordering::Release);
            self.entered.send(()).unwrap();
            self.released
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(3))
                .map_err(|_| Error::OutcomeUnknown("checkpoint fixture release missing".into()))
        }
    }
    let (entered, started) = mpsc::channel();
    let (release, released) = mpsc::channel();
    let owner = Arc::new(Checkpoint {
        ready_lane: ready,
        ready: AtomicBool::new(false),
        entered,
        released: Mutex::new(released),
    });
    let writer = [8; 16];
    let mut config = ServerConfig::loopback(0, TOKEN);
    config.max_workers = 2;
    let server = start_block(config, owner, writer).unwrap();
    let client = BlockClient::with_config(ClientConfig::new(server.address(), TOKEN)).unwrap();
    let access = Access {
        volume: VolumeId([1; 16]),
        shard: ShardId(0),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer,
        },
    };
    if ready {
        client
            .write_and_flush(access, 0, &[1; SECTOR_BYTES])
            .unwrap();
    } else {
        client.write(access, 0, &[1; SECTOR_BYTES]).unwrap();
    }
    started.recv_timeout(Duration::from_secs(1)).unwrap();
    client.flush(access).unwrap();
    let (stopped, finish) = mpsc::channel();
    let shutdown = std::thread::spawn(move || stopped.send(server.shutdown()).unwrap());
    assert!(matches!(
        finish.recv_timeout(Duration::from_millis(25)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    release.send(()).unwrap();
    finish
        .recv_timeout(Duration::from_secs(1))
        .unwrap()
        .unwrap();
    shutdown.join().unwrap();
}

#[test]
fn routed_payload_replays_from_approval_before_checkpoint_and_rejects_incomplete_input()
-> model::Result<()> {
    use contracts::MetadataPort;
    use std::io::{self, Read};

    struct Broken;
    impl Read for Broken {
        fn read(&mut self, _out: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::UnexpectedEof))
        }
    }

    let work = tempfile::tempdir()?;
    let path = work.path().join("owner");
    let mut pool = create_pool(&path);
    pool.enable_object_journal()?;
    let epoch = 2;
    let dataset = DatasetId(7);
    let listener = start_objects(ServerConfig::loopback(0, TOKEN), pool.user_objects(), epoch)?;
    let config = ClientConfig::new(listener.address(), TOKEN);
    let remote = Arc::new(ObjectClient::with_config(config.clone(), epoch)?);
    let owner = RangeObjects::scoped_owner(epoch, dataset, String::new(), None, remote.clone())?;
    let mut bytes = vec![0; contracts::MAX_BUFFERED_PUT_BYTES];
    blake3::Hasher::new()
        .update(b"routed full RAW owner payload")
        .finalize_xof()
        .fill(&mut bytes);
    let store = pool.raw_store();
    let generation = store.generation()?;
    let original =
        owner.put_object_bytes(dataset, "raw", &bytes, ObjectCondition::Missing, b"meta")?;
    assert_eq!(
        original.content_hash,
        Some(model::ChunkId::from_bytes(&bytes))
    );
    assert_eq!(store.generation()?, generation);
    assert!(matches!(
        pool.metadata().head(dataset, "raw"),
        Err(Error::NotFound)
    ));

    let stale = ObjectClient::with_config(config, epoch - 1)?;
    assert!(matches!(
        stale.put_object_bytes(dataset, "raw", &[], ObjectCondition::Any, &[]),
        Err(Error::Conflict(_))
    ));
    assert!(
        stale
            .put_object_bytes(dataset, "raw", &bytes, ObjectCondition::Any, &[])
            .is_err()
    );
    let mut truncated = (&bytes[..65536]).chain(Broken);
    assert!(
        remote
            .put_object(
                dataset,
                "partial",
                &mut truncated,
                ObjectCondition::Any,
                &[]
            )
            .is_err()
    );
    assert!(matches!(
        remote.head_object(dataset, "partial"),
        Err(Error::NotFound)
    ));
    assert_eq!(remote.head_object(dataset, "raw")?, original);
    let mut checked = Vec::new();
    remote.get_range(&original, 0, original.size, &mut checked)?;
    assert_eq!(checked, bytes);
    assert_eq!(store.generation()?, generation);
    listener.shutdown()?;
    drop(store);
    drop(pool);

    let pool = Pool::open(&[path], volume::Limits::default())?;
    assert_eq!(pool.checkpoint_object_journal()?, 0);
    assert!(matches!(
        pool.metadata().head(dataset, "partial"),
        Err(Error::NotFound)
    ));
    assert_eq!(
        pool.metadata().head(dataset, "raw")?.generation,
        original.generation
    );
    checked.clear();
    let reopened = pool.user_objects();
    reopened.get_range(&original, 0, original.size, &mut checked)?;
    assert_eq!(checked, bytes);
    bytes.extend_from_slice(b"beyond owner staging threshold");
    let larger = reopened.put_object(
        dataset,
        "larger",
        &mut bytes.as_slice(),
        ObjectCondition::Missing,
        &[],
    )?;
    assert_eq!(
        pool.metadata().head(dataset, "larger")?.generation,
        larger.generation
    );
    checked.clear();
    reopened.get_range(&larger, 0, larger.size, &mut checked)?;
    assert_eq!(checked, bytes);
    Ok(())
}

#[test]
fn object_owner_enforces_the_configured_payload_budget_after_decoding_the_envelope() {
    let work = tempfile::tempdir().unwrap();
    let owner = create_pool(&work.path().join("owner")).user_objects();
    let mut limits = ServerConfig::loopback(0, TOKEN);
    limits.max_stream_bytes = 4;
    let listener = start_objects(limits, owner.clone(), 1).unwrap();
    let client =
        ObjectClient::with_config(ClientConfig::new(listener.address(), TOKEN), 1).unwrap();
    let dataset = DatasetId(7);
    assert!(matches!(
        client.put_object_bytes(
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
    assert_eq!(
        client
            .put_object_bytes(dataset, "exact", b"1234", ObjectCondition::Missing, &[])
            .unwrap()
            .size,
        4
    );
}

#[test]
fn object_epoch_is_required_before_reading_any_body() -> model::Result<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpStream,
        time::Duration,
    };

    let work = tempfile::tempdir()?;
    let owner = create_pool(&work.path().join("owner")).user_objects();
    let epoch = 7;
    assert!(matches!(
        start_objects(ServerConfig::loopback(0, TOKEN), owner.clone(), 0),
        Err(Error::InvalidArgument(_))
    ));
    let listener = start_objects(ServerConfig::loopback(0, TOKEN), owner.clone(), epoch)?;
    let config = ClientConfig::new(listener.address(), TOKEN);
    assert!(matches!(
        ObjectClient::with_config(config.clone(), 0),
        Err(Error::InvalidArgument(_))
    ));
    for path in [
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
                "POST {path} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/x-gamja-rpc\r\n{headers}Content-Length: 65536\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n"
            )?;
            let mut response = String::new();
            BufReader::new(stream).read_line(&mut response)?;
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status} ")),
                "{path}: {response}"
            );
        }
    }

    let current = ObjectClient::with_config(config.clone(), epoch)?;
    let stale = ObjectClient::with_config(config, epoch - 1)?;
    assert_eq!(current.activation_digest()?, None);
    assert!(matches!(stale.activation_digest(), Err(Error::Conflict(_))));
    let dataset = DatasetId(7);
    let object =
        current.put_object_bytes(dataset, "object", b"known", ObjectCondition::Missing, &[])?;
    assert!(matches!(
        stale.head_object(dataset, "object"),
        Err(Error::Conflict(_))
    ));
    assert!(matches!(
        stale.delete_object(dataset, "object", ObjectCondition::Version(object.version)),
        Err(Error::Conflict(_))
    ));
    assert_eq!(owner.head_object(dataset, "object")?, object);
    listener.shutdown()?;
    Ok(())
}

#[test]
fn object_activation_probe_requires_authentication_and_returns_configured_digest()
-> model::Result<()> {
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpStream,
        time::Duration,
    };

    let work = tempfile::tempdir()?;
    let owner = create_pool(&work.path().join("owner")).user_objects();
    let digest = [42; 32];
    let mut config = ServerConfig::loopback(0, TOKEN);
    config.object_activation_digest = Some(digest);
    let listener = start_objects(config, owner, 7)?;
    let client = ObjectClient::with_config(ClientConfig::new(listener.address(), TOKEN), 7)?;
    assert_eq!(client.activation_digest()?, Some(digest));

    let bad_token = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let unauthorized =
        ObjectClient::with_config(ClientConfig::new(listener.address(), bad_token), 7)?;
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

    listener.shutdown()
}
