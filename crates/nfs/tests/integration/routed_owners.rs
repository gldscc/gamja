//! A persistent NFS handle is qualified by the mounted namespace, not the endpoint.
use crate::support::{Client, MemoryFs, open_existing, state_bytes};
use contracts::routing::ShardId;
use nfs::{
    Config, FileSystem, Kind, NfsError, Server, SetAttributes,
    filesystem::routing::{EXPORT_ROOT, InodeAddress, Mount, MountedOwners},
    wire::{BAD_COOKIE, NOENT, ROFS, STALE, XDEV},
};
use nfs_v4::{ArgOp, ResOpData};
use std::sync::{Arc, atomic::Ordering};

fn mounted(epoch: u64, east: Arc<MemoryFs>, west: Arc<MemoryFs>, ro_west: bool) -> MountedOwners {
    MountedOwners::new(
        [1; 16],
        epoch,
        [
            (ShardId(82), Mount::new("west".into(), west, ro_west)),
            (ShardId(3), Mount::new("east".into(), east, false)),
        ],
    )
    .unwrap()
}

#[test]
fn routed_owners_isolate_handles_pagination_batches_and_tcp_dispatch_across_restart() {
    let east = Arc::new(MemoryFs::new().with_export_id([2; 16]));
    let west = Arc::new(MemoryFs::new().with_export_id([3; 16]));
    east.batch_limit.store(4, Ordering::Release);
    east.prepare_enabled.store(true, Ordering::Release);
    let fs = mounted(9, east.clone(), west.clone(), true);

    let east_inode = fs.lookup(fs.root(), "east").unwrap();
    let west_inode = fs.lookup(fs.root(), "west").unwrap();
    assert_ne!(east_inode, west_inode);
    assert_eq!(fs.parent(east_inode).unwrap(), EXPORT_ROOT);
    assert_eq!(fs.getattr(fs.root()).unwrap().change, 9);
    assert_eq!(fs.fsid(east_inode).unwrap(), [2; 16]);
    assert_eq!(fs.fsid(west_inode).unwrap(), [3; 16]);

    let first = fs.readdir(fs.root(), 0, 1).unwrap();
    assert!(!first.eof && first.entries[0].inode == east_inode);
    let second = fs.readdir(fs.root(), first.entries[0].cookie, 1).unwrap();
    assert!(second.eof && second.entries[0].inode == west_inode);
    assert_eq!(
        fs.readdir(fs.root(), 7, 1).unwrap_err(),
        NfsError(BAD_COOKIE)
    );
    assert_eq!(
        fs.lookup(fs.root(), "missing").unwrap_err(),
        NfsError(NOENT)
    );

    let file = fs
        .create(
            east_inode,
            "file",
            Kind::File,
            &SetAttributes::default(),
            None,
        )
        .unwrap();
    let prepared = fs
        .prepare_write_batch(file, &[(0, b"part"), (4, b"ition")])
        .unwrap()
        .unwrap();
    assert!(east.buffers.used.load(Ordering::Acquire) > 0);
    assert_eq!(
        prepared
            .publish(&|attributes| {
                assert_eq!(attributes.inode, file);
                Ok(())
            })
            .unwrap(),
        vec![4, 5]
    );
    assert_eq!(east.buffers.used.load(Ordering::Acquire), 0);
    let mut bytes = [0; 9];
    assert_eq!(fs.read(file, 0, &mut bytes).unwrap(), bytes.len());
    assert_eq!(&bytes, b"partition");
    assert_eq!(
        fs.rename(east_inode, "file", west_inode, "file"),
        Err(NfsError(XDEV))
    );
    assert_eq!(fs.link(file, west_inode, "alias"), Err(NfsError(XDEV)));
    assert_eq!(
        fs.create(
            west_inode,
            "file",
            Kind::File,
            &SetAttributes::default(),
            None
        ),
        Err(NfsError(ROFS))
    );
    assert_eq!(
        fs.write_batch_limit(InodeAddress::encode(ShardId(7), 1).unwrap()),
        Some(Err(NfsError(STALE)))
    );
    assert_eq!(west.write_calls.load(Ordering::Relaxed), 0);

    // TCP export dispatches identical local inode numbers to their respective owners and survives restart.
    let east = Arc::new(MemoryFs::new().with_export_id([2; 16]));
    let west = Arc::new(MemoryFs::new().with_export_id([3; 16]));
    for backend in [&east, &west] {
        assert_eq!(
            backend
                .create(1, "same", Kind::File, &SetAttributes::default(), None)
                .unwrap(),
            2
        );
    }
    let directory = tempfile::tempdir().unwrap();
    let server = Server::bind(
        "127.0.0.1:0",
        Arc::new(mounted(1, east.clone(), west.clone(), false)),
        Config::new(directory.path()),
    )
    .unwrap()
    .start()
    .unwrap();
    let mut client = Client::connect(server.local_addr());
    let client_id = client.identity(b"routed-client");
    let root = client.root();
    let mut handles = Vec::new();
    for mount in ["east", "west"] {
        let lookup = client.call(vec![
            ArgOp::Putfh(root.clone()),
            ArgOp::Lookup(mount.into()),
            ArgOp::Getfh,
        ]);
        assert_eq!(lookup.status, 0);
        let ResOpData::Fh(parent) = &lookup.results[2].data else {
            panic!("missing mount handle")
        };
        let (file, state) = open_existing(&mut client, parent, client_id, "same", mount.as_bytes());
        assert_eq!(
            client
                .call(vec![
                    ArgOp::Putfh(file.clone()),
                    ArgOp::Write {
                        stateid: state_bytes(state),
                        offset: 0,
                        stable: 2,
                        data: mount.as_bytes().to_vec(),
                    },
                ])
                .status,
            0
        );
        handles.push(file);
    }
    assert_ne!(handles[0], handles[1]);
    assert_eq!(east.nodes.lock().unwrap().get(&2).unwrap().bytes, b"east");
    assert_eq!(west.nodes.lock().unwrap().get(&2).unwrap().bytes, b"west");
    drop(client);
    server.shutdown().unwrap();

    let server = Server::bind(
        "127.0.0.1:0",
        Arc::new(mounted(2, east, west, false)),
        Config::new(directory.path()),
    )
    .unwrap()
    .start()
    .unwrap();
    let mut client = Client::connect(server.local_addr());
    for file in handles {
        let reply = client.call(vec![ArgOp::Putfh(file.clone()), ArgOp::Getfh]);
        assert_eq!(reply.status, 0, "{reply:?}");
        assert!(matches!(&reply.results[1].data, ResOpData::Fh(current) if current == &file));
    }
    drop(client);
    server.shutdown().unwrap();
}
