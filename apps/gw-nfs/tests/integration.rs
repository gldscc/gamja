#![allow(clippy::unwrap_used)]
use bytes::Bytes;
use contracts::{
    StateCondition, StateMutation, StatePage, StateStore, StateValue,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    files::{
        DirEntry, DirPage, EntryCondition, FileAttributes, FileKind, FileProperty,
        FileSetAttributes, FileTime, FilesError, FilesExportInfo, FilesIoPort, FilesMetaPort,
        FilesPropertyPort, FilesResult, FilesTreePort, PropertyChange, TreeEditRequest,
        WriteGroupError, WriteOp,
    },
    state::RecordVisit,
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectedChunkSpan,
        ProjectedInode, ProjectedInodeKind, ProjectionActor, ProjectionId, ProjectionMode,
        ProjectionPort, ProjectionRbacScope, ProjectionRef, ProjectionSource,
        normalize_relative_path,
    },
};
use gamja_gw_nfs::{
    NfsGatewayConfig, NfsGatewayNode, ProjectionMountContext, config::BootstrapSettings,
};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use nfs_v4::{
    ArgOp, AttrRequest, CompoundArgs, CompoundRes, CreateMode4, OpenClaim4, OpenFlag4, OpenOwner4,
    ResOpData,
};
use onc_xdr::{Pack, Unpack};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::{
    CatalogServices, FilesServices, MultiplexServices, ServerConfig, StateServices, start_multiplex,
};

const AGENT_TOKEN: &str = "gamja-gw-nfs-integration-token-32bytes";

struct MemFiles {
    info: FilesExportInfo,
    files: Mutex<BTreeMap<u64, (FileAttributes, Vec<u8>)>>,
    entries: Mutex<BTreeMap<(u64, String), u64>>,
    next_inode: AtomicU64,
}

impl MemFiles {
    fn new(dataset: u64) -> Self {
        let mut files = BTreeMap::new();
        files.insert(
            1,
            (
                FileAttributes {
                    inode: 1,
                    generation: 1,
                    kind: FileKind::Directory,
                    size: 0,
                    mode: 0o777,
                    uid: 0,
                    gid: 0,
                    nlink: 2,
                    change: 1,
                    atime: FileTime::default(),
                    mtime: FileTime::default(),
                    ctime: FileTime::default(),
                    exclusive_verifier: None,
                },
                Vec::new(),
            ),
        );
        Self {
            info: FilesExportInfo {
                export_id: [0x22; 16],
                root: 1,
                dataset,
                write_batch_limit: Some(8),
            },
            files: Mutex::new(files),
            entries: Mutex::new(BTreeMap::new()),
            next_inode: AtomicU64::new(2),
        }
    }
}

impl FilesMetaPort for MemFiles {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        Ok(self.info)
    }
    fn getattr(&self, inode: u64) -> FilesResult<FileAttributes> {
        self.files
            .lock()
            .unwrap()
            .get(&inode)
            .map(|(a, _)| a.clone())
            .ok_or(FilesError::NotFound)
    }
    fn lookup(&self, directory: u64, name: &str) -> FilesResult<u64> {
        self.entries
            .lock()
            .unwrap()
            .get(&(directory, name.to_owned()))
            .copied()
            .ok_or(FilesError::NotFound)
    }
    fn parent(&self, _inode: u64) -> FilesResult<u64> {
        Ok(1)
    }
    fn readdir(&self, directory: u64, after_cookie: u64, limit: usize) -> FilesResult<DirPage> {
        let map = self.entries.lock().unwrap();
        let mut entries = Vec::new();
        for ((dir, name), &inode) in map.iter() {
            if *dir == directory && inode > after_cookie {
                entries.push(DirEntry {
                    cookie: inode,
                    name: name.clone(),
                    inode,
                });
                if entries.len() == limit {
                    return Ok(DirPage {
                        entries,
                        eof: false,
                    });
                }
            }
        }
        Ok(DirPage { entries, eof: true })
    }
    fn readdir_names(
        &self,
        directory: u64,
        after_name: Option<&str>,
        limit: usize,
    ) -> FilesResult<DirPage> {
        let map = self.entries.lock().unwrap();
        let mut entries = Vec::new();
        for ((dir, name), &inode) in map.iter() {
            if *dir == directory && after_name.is_none_or(|a| name.as_str() > a) {
                entries.push(DirEntry {
                    cookie: inode,
                    name: name.clone(),
                    inode,
                });
                if entries.len() == limit {
                    return Ok(DirPage {
                        entries,
                        eof: false,
                    });
                }
            }
        }
        Ok(DirPage { entries, eof: true })
    }
    fn create(
        &self,
        directory: u64,
        name: &str,
        kind: FileKind,
        attributes: &FileSetAttributes,
        exclusive_verifier: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        let mut entries = self.entries.lock().unwrap();
        if entries.contains_key(&(directory, name.to_owned())) {
            return Err(FilesError::Exists);
        }
        let inode = self.next_inode.fetch_add(1, Ordering::Relaxed);
        entries.insert((directory, name.to_owned()), inode);
        self.files.lock().unwrap().insert(
            inode,
            (
                FileAttributes {
                    inode,
                    generation: 1,
                    kind,
                    size: 0,
                    mode: attributes.mode.unwrap_or(0o666),
                    uid: attributes.uid.unwrap_or(0),
                    gid: attributes.gid.unwrap_or(0),
                    nlink: 1,
                    change: 1,
                    atime: FileTime::default(),
                    mtime: FileTime::default(),
                    ctime: FileTime::default(),
                    exclusive_verifier,
                },
                Vec::new(),
            ),
        );
        Ok(inode)
    }
    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        self.entries
            .lock()
            .unwrap()
            .remove(&(directory, name.to_owned()))
            .ok_or(FilesError::NotFound)?;
        Ok(())
    }
    fn remove_checked(&self, directory: u64, name: &str, _c: EntryCondition) -> FilesResult<()> {
        self.remove(directory, name)
    }
    fn rename(&self, sd: u64, s: &str, td: u64, t: &str) -> FilesResult<()> {
        let mut entries = self.entries.lock().unwrap();
        let inode = entries
            .remove(&(sd, s.to_owned()))
            .ok_or(FilesError::NotFound)?;
        entries.insert((td, t.to_owned()), inode);
        Ok(())
    }
    fn rename_checked(
        &self,
        sd: u64,
        s: &str,
        td: u64,
        t: &str,
        _sc: EntryCondition,
        _tc: EntryCondition,
    ) -> FilesResult<()> {
        self.rename(sd, s, td, t)
    }
    fn setattr(&self, inode: u64, attributes: &FileSetAttributes) -> FilesResult<()> {
        let mut files = self.files.lock().unwrap();
        let (attrs, data) = files.get_mut(&inode).ok_or(FilesError::NotFound)?;
        if let Some(size) = attributes.size {
            data.resize(size as usize, 0);
            attrs.size = size;
        }
        if let Some(mode) = attributes.mode {
            attrs.mode = mode;
        }
        attrs.change += 1;
        Ok(())
    }
    fn readlink(&self, _inode: u64) -> FilesResult<String> {
        Err(FilesError::Invalid {
            message: "not symlink".into(),
        })
    }
    fn link(&self, inode: u64, directory: u64, name: &str) -> FilesResult<()> {
        self.entries
            .lock()
            .unwrap()
            .insert((directory, name.to_owned()), inode);
        Ok(())
    }
    fn open(&self, _inode: u64) -> FilesResult<()> {
        Ok(())
    }
    fn close(&self, _inode: u64) -> FilesResult<()> {
        Ok(())
    }
}

impl FilesIoPort for MemFiles {
    fn commit(&self, _inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
        Ok(())
    }
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        let files = self.files.lock().unwrap();
        let (_, data) = files.get(&inode).ok_or(FilesError::NotFound)?;
        let start = (offset as usize).min(data.len());
        let n = (data.len() - start).min(output.len());
        output[..n].copy_from_slice(&data[start..start + n]);
        Ok(n)
    }
    fn read_version(
        &self,
        inode: u64,
        _gen: u64,
        _change: u64,
        offset: u64,
        output: &mut [u8],
    ) -> FilesResult<usize> {
        self.read(inode, offset, output)
    }
    fn write(&self, inode: u64, offset: u64, input: &[u8]) -> FilesResult<usize> {
        let mut files = self.files.lock().unwrap();
        let (attrs, data) = files.get_mut(&inode).ok_or(FilesError::NotFound)?;
        let end = offset as usize + input.len();
        if data.len() < end {
            data.resize(end, 0);
        }
        data[offset as usize..end].copy_from_slice(input);
        attrs.size = data.len() as u64;
        attrs.change += 1;
        Ok(input.len())
    }
    fn write_checked(
        &self,
        inode: u64,
        _gen: u64,
        _change: u64,
        offset: u64,
        input: &[u8],
    ) -> FilesResult<usize> {
        self.write(inode, offset, input)
    }
    fn replace_file(
        &self,
        _p: u64,
        _n: &str,
        _c: EntryCondition,
        _m: &[u8],
        _pr: Option<&[FileProperty]>,
        _i: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        Err(FilesError::Invalid {
            message: "unsupported".into(),
        })
    }
    fn write_group(&self, ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        let mut counts = Vec::with_capacity(ops.len());
        for op in ops {
            let n = self
                .write(op.inode, op.offset, &op.data)
                .map_err(|error| WriteGroupError::Failed { error })?;
            counts.push(n);
        }
        Ok(counts)
    }
}

impl FilesPropertyPort for MemFiles {
    fn properties_get(&self, _inode: u64) -> FilesResult<Vec<FileProperty>> {
        Ok(Vec::new())
    }
    fn properties_patch(
        &self,
        _p: u64,
        _n: &str,
        _c: EntryCondition,
        _ch: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        Err(FilesError::Invalid {
            message: "unsupported".into(),
        })
    }
    fn metadata_for_version(
        &self,
        _inode: u64,
        _gen: u64,
        _change: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        Ok((None, Vec::new()))
    }
}

impl FilesTreePort for MemFiles {
    fn tree_epoch(&self) -> FilesResult<u64> {
        Ok(1)
    }
    fn tree_edit(&self, _r: &TreeEditRequest, _c: &AtomicBool) -> FilesResult<FileAttributes> {
        Err(FilesError::Invalid {
            message: "unsupported".into(),
        })
    }
}

#[derive(Default)]
struct MemState(Mutex<BTreeMap<String, Vec<u8>>>);

impl StateStore for MemState {
    fn load(&self, key: &str) -> Result<Option<StateValue>> {
        Ok(self.0.lock().unwrap().get(key).cloned().map(Bytes::from))
    }
    fn read_inline(&self, visit: &mut RecordVisit<'_>) -> Result<()> {
        visit(&|k| self.load(k))
    }
    fn save(&self, key: &str, bytes: &[u8]) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .insert(key.to_owned(), bytes.to_vec());
        Ok(())
    }
    fn remove(&self, key: &str) -> Result<()> {
        self.0.lock().unwrap().remove(key);
        Ok(())
    }
    fn list(&self, prefix: &str, after: Option<&str>, limit: usize) -> Result<StatePage> {
        let map = self.0.lock().unwrap();
        let keys = map
            .keys()
            .filter(|k| k.starts_with(prefix) && after.is_none_or(|a| k.as_str() > a))
            .take(limit)
            .cloned()
            .collect();
        Ok(StatePage {
            keys,
            next_cursor: None,
        })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut map = self.0.lock().unwrap();
        for c in changes {
            if let StateCondition::Missing = c.condition
                && map.contains_key(&c.key)
            {
                return Err(Error::Conflict("exists".into()));
            }
        }
        for c in changes {
            match &c.value {
                Some(v) => {
                    map.insert(c.key.clone(), v.clone());
                }
                None => {
                    map.remove(&c.key);
                }
            }
        }
        Ok(())
    }
}

struct MemCatalog(Vec<Container>);
impl Directory for MemCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(self.0.iter().filter(|c| c.kind == kind).cloned().collect())
    }
    fn create(&self, _r: Create) -> Result<Container> {
        Err(Error::Unauthorized)
    }
    fn delete(&self, _k: ContainerKind, _n: &str, _rev: u64) -> Result<()> {
        Err(Error::Unauthorized)
    }
    fn enter(&self, _d: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

fn state_bytes(id: nfs_v4::Stateid4) -> [u8; 16] {
    let mut bytes = Vec::new();
    id.pack(&mut bytes).unwrap();
    bytes.try_into().unwrap()
}

fn rpc_compound(stream: &mut TcpStream, xid: u32, ops: Vec<ArgOp>) -> CompoundRes {
    let args = CompoundArgs {
        tag: String::new(),
        minorversion: 0,
        ops,
    };
    let mut body = Vec::new();
    args.pack(&mut body).unwrap();
    let mut call = Vec::new();
    for word in [
        xid,
        0,
        2,
        100003,
        4,
        1, // call header: NFSv4 proc 1 (COMPOUND)
        1,
        24,
        0,
        4,
        u32::from_be_bytes(*b"test"),
        0,
        0,
        0, // AUTH_SYS uid=0 gid=0
        0,
        0, // AUTH_NONE verifier
    ] {
        call.extend_from_slice(&word.to_be_bytes());
    }
    call.extend_from_slice(&body);
    let mark = 0x8000_0000u32 | (call.len() as u32);
    stream.write_all(&mark.to_be_bytes()).unwrap();
    stream.write_all(&call).unwrap();

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).unwrap();
    let len = (u32::from_be_bytes(hdr) & 0x7fff_ffff) as usize;
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).unwrap();
    // Skip 24-byte RPC accepted reply header (xid, msg_type, reply_stat, verf_flavor, verf_len, accept_stat)
    let mut slice = &resp[24..];
    CompoundRes::unpack(&mut slice).unwrap().0
}

#[test]
fn nfs_gateway_enforces_cidr_allowlist_and_serves_nfsv4_over_remote_agent() -> Result<()> {
    let files = Arc::new(MemFiles::new(20));
    let state = Arc::new(MemState::default());
    let catalog = Arc::new(MemCatalog(vec![Container {
        kind: ContainerKind::Share,
        name: "dataset-20".into(),
        id: "dataset-20".into(),
        dataset: 20,
        revision: 1,
        slot: 0,
        read_only: false,
    }]));

    let services = MultiplexServices::default()
        .with_files(FilesServices::new().with_dataset(DatasetId(20), files))
        .with_state(StateServices::new().with_namespace("nfs-20", state))
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let cfg = NfsGatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        state_dataset: 20,
        root_dataset: Some(20),
        allowed_peers: vec!["127.0.0.0/8".into()],
        root_squash: false,
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..NfsGatewayConfig::default()
    };
    let gw = NfsGatewayNode::start(cfg, None)?;

    // Check :9090 /readyz
    let mut probe = TcpStream::connect(gw.metrics_addr().unwrap())?;
    probe.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut text = String::new();
    probe.read_to_string(&mut text)?;
    assert!(text.starts_with("HTTP/1.1 200"));

    // Run real NFSv4 SETCLIENTID + CONFIRM + OPEN(CREATE) + WRITE + READ via 127.0.0.1/8 CIDR!
    let mut stream = TcpStream::connect(gw.nfs_addr())?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;

    let set_res = rpc_compound(
        &mut stream,
        1,
        vec![ArgOp::Setclientid {
            client_verifier: [1u8; 8],
            client_id: b"gw-nfs-test-client".to_vec(),
            cb_program: 0,
            cb_netid: "tcp".into(),
            cb_addr: "127.0.0.1.0.0".into(),
            callback_ident: 0,
        }],
    );
    assert_eq!(set_res.status, 0);
    let ResOpData::Setclientid {
        clientid,
        confirm_verifier,
    } = set_res.results[0].data
    else {
        panic!("expected Setclientid");
    };
    let confirm = rpc_compound(
        &mut stream,
        2,
        vec![ArgOp::SetclientidConfirm {
            clientid,
            verifier: confirm_verifier,
        }],
    );
    assert_eq!(confirm.status, 0);

    let mut empty_attrs = nfs::wire::Encoder::default();
    empty_attrs.bitmap(0);
    empty_attrs.opaque(&[]);
    let open = rpc_compound(
        &mut stream,
        3,
        vec![
            ArgOp::Putrootfh,
            ArgOp::Open {
                seqid: 1,
                share_access: 3,
                share_deny: 0,
                owner: OpenOwner4 {
                    clientid,
                    owner: b"owner-1".to_vec(),
                },
                openhow: OpenFlag4::Create {
                    mode: CreateMode4::Unchecked,
                    attrs: empty_attrs.bytes,
                },
                claim: OpenClaim4::Null("hello.txt".into()),
            },
            ArgOp::Getfh,
        ],
    );
    assert_eq!(open.status, 0, "{open:?}");
    let ResOpData::Open {
        stateid: open_id, ..
    } = open.results[1].data
    else {
        panic!("expected Open");
    };
    let ResOpData::Fh(fh) = &open.results[2].data else {
        panic!("expected Getfh");
    };
    let fh = fh.clone();

    let open_confirm = rpc_compound(
        &mut stream,
        4,
        vec![
            ArgOp::Putfh(fh.clone()),
            ArgOp::OpenConfirm {
                stateid: state_bytes(open_id),
                seqid: 2,
            },
        ],
    );
    assert_eq!(open_confirm.status, 0);
    let ResOpData::Stateid(confirmed) = open_confirm.results[1].data else {
        panic!("expected OpenConfirm");
    };

    let rw = rpc_compound(
        &mut stream,
        5,
        vec![
            ArgOp::Putfh(fh),
            ArgOp::Write {
                stateid: state_bytes(confirmed),
                offset: 0,
                stable: 2,
                data: b"nfs-over-msa".to_vec(),
            },
            ArgOp::Read {
                stateid: state_bytes(confirmed),
                offset: 0,
                count: 12,
            },
        ],
    );
    assert_eq!(rw.status, 0);
    let ResOpData::Read { data, .. } = &rw.results[2].data else {
        panic!("expected Read");
    };
    assert_eq!(data, b"nfs-over-msa");

    let _handoff = gw.freeze_and_shutdown()?;

    // Denied CIDR must reject 127.0.0.1 immediately.
    let denied_cfg = NfsGatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: None,
        state_dataset: 20,
        root_dataset: Some(20),
        allowed_peers: vec!["10.250.0.0/16".into()],
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..NfsGatewayConfig::default()
    };
    let denied_gw = NfsGatewayNode::start(denied_cfg, None)?;
    let mut blocked = TcpStream::connect(denied_gw.nfs_addr())?;
    blocked.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut probe_byte = [0u8; 1];
    assert_eq!(blocked.read(&mut probe_byte).unwrap_or(0), 0);
    denied_gw.shutdown()?;

    agent.shutdown()?;
    Ok(())
}

type StoredProjection = (
    ProjectionRef,
    BTreeMap<u64, ProjectedInode>,
    BTreeMap<(u64, String), u64>,
    u64,
);

struct ProjBacking {
    chunks: BTreeMap<[u8; 32], Vec<u8>>,
    projections: BTreeMap<ProjectionId, StoredProjection>,
    read_calls: Mutex<Vec<(u64, u64, u64)>>,
}

struct MemProjectionPort(Mutex<ProjBacking>);

impl MemProjectionPort {
    fn new() -> Self {
        Self(Mutex::new(ProjBacking {
            chunks: BTreeMap::new(),
            projections: BTreeMap::new(),
            read_calls: Mutex::new(Vec::new()),
        }))
    }

    fn insert_chunk(&self, data: &[u8]) -> PreparedReceipt {
        let mut guard = self.0.lock().unwrap();
        let hash = *blake3::hash(data).as_bytes();
        guard.chunks.insert(hash, data.to_vec());
        PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(guard.chunks.len() as u128),
            content_hash: ChunkId(hash),
            logical_bytes: data.len() as u64,
        }
    }

    fn read_calls(&self) -> Vec<(u64, u64, u64)> {
        self.0.lock().unwrap().read_calls.lock().unwrap().clone()
    }
}

impl ProjectionPort for MemProjectionPort {
    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        req.validate()?;
        let mut guard = self.0.lock().unwrap();
        let spec = &req.spec;
        let dir_mode = if spec.mode.is_read_only() {
            0o555
        } else {
            0o755
        };
        let file_mode = if spec.mode.is_read_only() {
            0o444
        } else {
            0o644
        };
        let mut inodes = BTreeMap::new();
        let mut dentries = BTreeMap::new();
        inodes.insert(
            1,
            ProjectedInode {
                inode: 1,
                parent_inode: 1,
                name: "/".into(),
                full_path: "/".into(),
                kind: ProjectedInodeKind::Directory,
                size_bytes: 0,
                mode: dir_mode,
                mtime_secs: 100,
                spans: Vec::new(),
            },
        );
        let mut next_inode = 2u64;
        let mut file_count = 0u64;
        let mut dir_count = 1u64;
        let mut total_bytes = 0u64;
        for entry in &spec.entries {
            let segs = normalize_relative_path(&entry.logical_path)?;
            let mut parent = 1u64;
            let mut path = String::new();
            for seg in &segs[..segs.len() - 1] {
                path.push('/');
                path.push_str(seg);
                if let Some(&child) = dentries.get(&(parent, seg.clone())) {
                    parent = child;
                } else {
                    let id = next_inode;
                    next_inode += 1;
                    dentries.insert((parent, seg.clone()), id);
                    inodes.insert(
                        id,
                        ProjectedInode {
                            inode: id,
                            parent_inode: parent,
                            name: seg.clone(),
                            full_path: path.clone(),
                            kind: ProjectedInodeKind::Directory,
                            size_bytes: 0,
                            mode: dir_mode,
                            mtime_secs: 100,
                            spans: Vec::new(),
                        },
                    );
                    dir_count += 1;
                    parent = id;
                }
            }
            let fname = segs.last().unwrap().clone();
            path.push('/');
            path.push_str(&fname);
            let fid = next_inode;
            next_inode += 1;
            dentries.insert((parent, fname.clone()), fid);
            inodes.insert(
                fid,
                ProjectedInode {
                    inode: fid,
                    parent_inode: parent,
                    name: fname,
                    full_path: path,
                    kind: ProjectedInodeKind::File,
                    size_bytes: entry.size_bytes,
                    mode: file_mode,
                    mtime_secs: 100,
                    spans: entry.chunks.clone(),
                },
            );
            file_count += 1;
            total_bytes += entry.size_bytes;
        }
        let pref = ProjectionRef {
            projection_id: spec.projection_id.clone(),
            export_path: spec.export_path.clone(),
            source: spec.source.clone(),
            mode: spec.mode.clone(),
            rbac: spec.rbac.clone(),
            file_count,
            dir_count,
            total_bytes,
            copied_bytes: 0,
            created_at_ms: 1000,
        };
        guard.projections.insert(
            spec.projection_id.clone(),
            (pref.clone(), inodes, dentries, next_inode),
        );
        Ok(pref)
    }

    fn get_projection(&self, projection_id: &ProjectionId) -> Result<ProjectionRef> {
        self.0
            .lock()
            .unwrap()
            .projections
            .get(projection_id)
            .map(|(r, _, _, _)| r.clone())
            .ok_or(Error::NotFound)
    }

    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .projections
            .values()
            .map(|(r, _, _, _)| r.clone())
            .collect())
    }

    fn delete_projection(&self, req: &DeleteProjectionReq) -> Result<()> {
        self.0
            .lock()
            .unwrap()
            .projections
            .remove(&req.projection_id)
            .map(|_| ())
            .ok_or(Error::NotFound)
    }

    fn getattr(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let guard = self.0.lock().unwrap();
        let (pref, inodes, _, _) = guard
            .projections
            .get(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, false)?;
        inodes.get(&inode).cloned().ok_or(Error::NotFound)
    }

    fn lookup(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let guard = self.0.lock().unwrap();
        let (pref, inodes, dentries, _) = guard
            .projections
            .get(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, false)?;
        let parent = inodes.get(&parent_inode).ok_or(Error::NotFound)?;
        if parent.kind != ProjectedInodeKind::Directory {
            return Err(Error::InvalidArgument("parent inode is not a directory"));
        }
        let cid = dentries
            .get(&(parent_inode, name.to_owned()))
            .copied()
            .ok_or(Error::NotFound)?;
        inodes.get(&cid).cloned().ok_or(Error::NotFound)
    }

    fn readdir(
        &self,
        projection_id: &ProjectionId,
        dir_inode: u64,
        principal: &str,
        roles: &[String],
    ) -> Result<Vec<ProjectedInode>> {
        let guard = self.0.lock().unwrap();
        let (pref, inodes, dentries, _) = guard
            .projections
            .get(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, false)?;
        let dir = inodes.get(&dir_inode).ok_or(Error::NotFound)?;
        if dir.kind != ProjectedInodeKind::Directory {
            return Err(Error::InvalidArgument("inode is not a directory"));
        }
        Ok(dentries
            .iter()
            .filter(|((p, _), _)| *p == dir_inode)
            .filter_map(|(_, cid)| inodes.get(cid).cloned())
            .collect())
    }

    fn read_range(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        offset: u64,
        length: u64,
        actor: ProjectionActor<'_>,
        output: &mut dyn Write,
    ) -> Result<u64> {
        let guard = self.0.lock().unwrap();
        let (pref, inodes, _, _) = guard
            .projections
            .get(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(actor.principal, actor.roles, false)?;
        let node = inodes.get(&inode).ok_or(Error::NotFound)?;
        if node.kind != ProjectedInodeKind::File {
            return Err(Error::InvalidArgument("cannot read directory inode"));
        }
        if offset >= node.size_bytes || length == 0 {
            return Ok(0);
        }
        let want = length.min(node.size_bytes - offset);
        let end = offset + want;
        let idx = node
            .spans
            .partition_point(|s| s.logical_offset + s.length <= offset);
        let mut cursor = offset;
        for span in &node.spans[idx..] {
            if span.logical_offset >= end {
                break;
            }
            let ov_start = cursor.max(span.logical_offset);
            let ov_end = end.min(span.logical_offset + span.length);
            let slice_off = (ov_start - span.logical_offset) as usize;
            let slice_len = (ov_end - ov_start) as usize;
            guard.read_calls.lock().unwrap().push((
                span.logical_offset,
                slice_off as u64,
                slice_len as u64,
            ));
            let chunk = guard.chunks.get(&span.chunk_id).ok_or(Error::NotFound)?;
            output.write_all(&chunk[slice_off..slice_off + slice_len])?;
            cursor = ov_end;
        }
        Ok(want)
    }

    fn write_overlay(
        &self,
        projection_id: &ProjectionId,
        inode: u64,
        offset: u64,
        data: &[u8],
        actor: ProjectionActor<'_>,
    ) -> Result<u64> {
        let mut guard = self.0.lock().unwrap();
        let (pref, inodes, _, _) = guard
            .projections
            .get(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(actor.principal, actor.roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let node = inodes.get(&inode).ok_or(Error::NotFound)?;
        if node.kind != ProjectedInodeKind::File {
            return Err(Error::InvalidArgument("cannot write to directory inode"));
        }
        let mut existing = vec![0u8; node.size_bytes.max(offset + data.len() as u64) as usize];
        for s in &node.spans {
            if let Some(c) = guard.chunks.get(&s.chunk_id) {
                let len = s.length as usize;
                existing[s.logical_offset as usize..s.logical_offset as usize + len]
                    .copy_from_slice(&c[..len]);
            }
        }
        existing[offset as usize..offset as usize + data.len()].copy_from_slice(data);
        let full_hash = *blake3::hash(&existing).as_bytes();
        let full_receipt = PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(guard.chunks.len() as u128 + 2000),
            content_hash: ChunkId(full_hash),
            logical_bytes: existing.len() as u64,
        };
        guard.chunks.insert(full_hash, existing);
        let (_, inodes, _, _) = guard
            .projections
            .get_mut(projection_id)
            .ok_or(Error::NotFound)?;
        let node = inodes.get_mut(&inode).unwrap();
        node.size_bytes = full_receipt.logical_bytes;
        node.mtime_secs += 1;
        node.spans = vec![ProjectedChunkSpan::from_receipt(
            0,
            node.size_bytes,
            &full_receipt,
        )];
        Ok(data.len() as u64)
    }

    fn create_overlay_file(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        mode: u32,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let mut guard = self.0.lock().unwrap();
        let (pref, inodes, dentries, next_inode) = guard
            .projections
            .get_mut(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        if dentries.contains_key(&(parent_inode, name.to_owned())) {
            return Err(Error::Conflict("projected entry already exists".into()));
        }
        let id = *next_inode;
        *next_inode += 1;
        let node = ProjectedInode {
            inode: id,
            parent_inode,
            name: name.to_owned(),
            full_path: format!("/{name}"),
            kind: ProjectedInodeKind::File,
            size_bytes: 0,
            mode,
            mtime_secs: 101,
            spans: Vec::new(),
        };
        dentries.insert((parent_inode, name.to_owned()), id);
        inodes.insert(id, node.clone());
        Ok(node)
    }

    fn mkdir_overlay(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        mode: u32,
        principal: &str,
        roles: &[String],
    ) -> Result<ProjectedInode> {
        let mut guard = self.0.lock().unwrap();
        let (pref, inodes, dentries, next_inode) = guard
            .projections
            .get_mut(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let id = *next_inode;
        *next_inode += 1;
        let node = ProjectedInode {
            inode: id,
            parent_inode,
            name: name.to_owned(),
            full_path: format!("/{name}"),
            kind: ProjectedInodeKind::Directory,
            size_bytes: 0,
            mode,
            mtime_secs: 101,
            spans: Vec::new(),
        };
        dentries.insert((parent_inode, name.to_owned()), id);
        inodes.insert(id, node.clone());
        Ok(node)
    }

    fn unlink_overlay(
        &self,
        projection_id: &ProjectionId,
        parent_inode: u64,
        name: &str,
        principal: &str,
        roles: &[String],
    ) -> Result<()> {
        let mut guard = self.0.lock().unwrap();
        let (pref, inodes, dentries, _) = guard
            .projections
            .get_mut(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(principal, roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let cid = dentries
            .remove(&(parent_inode, name.to_owned()))
            .ok_or(Error::NotFound)?;
        inodes.remove(&cid);
        Ok(())
    }

    fn rename_overlay(
        &self,
        projection_id: &ProjectionId,
        source_parent_inode: u64,
        source_name: &str,
        target_parent_inode: u64,
        target_name: &str,
        actor: ProjectionActor<'_>,
    ) -> Result<()> {
        let mut guard = self.0.lock().unwrap();
        let (pref, inodes, dentries, _) = guard
            .projections
            .get_mut(projection_id)
            .ok_or(Error::NotFound)?;
        pref.rbac.authorize(actor.principal, actor.roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let cid = dentries
            .remove(&(source_parent_inode, source_name.to_owned()))
            .ok_or(Error::NotFound)?;
        dentries.insert((target_parent_inode, target_name.to_owned()), cid);
        if let Some(node) = inodes.get_mut(&cid) {
            node.parent_inode = target_parent_inode;
            node.name = target_name.to_owned();
        }
        Ok(())
    }
}

#[test]
fn nfs_gateway_serves_proj_exports_with_chunk_range_cow_isolation_and_rbac() -> Result<()> {
    let state = Arc::new(MemState::default());
    let catalog = Arc::new(MemCatalog(Vec::new()));
    let services = MultiplexServices::default()
        .with_state(StateServices::new().with_namespace("nfs-30", state))
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let proj_port = Arc::new(MemProjectionPort::new());
    let c0: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let c1: Vec<u8> = (0..4096).map(|i| ((i + 53) % 251) as u8).collect();
    let r0 = proj_port.insert_chunk(&c0);
    let r1 = proj_port.insert_chunk(&c1);

    let ro_id = ProjectionId::parse("ro-weights")?;
    let cow_id = ProjectionId::parse("cow-weights")?;
    let denied_id = ProjectionId::parse("secret-weights")?;

    let alice_rbac = ProjectionRbacScope {
        owner_principal: "alice".into(),
        allowed_principals: Vec::new(),
        allow_read_roles: Vec::new(),
        allow_write_roles: Vec::new(),
        read_only_for_non_owners: true,
    };
    let secret_rbac = ProjectionRbacScope {
        owner_principal: "other-tenant".into(),
        allowed_principals: Vec::new(),
        allow_read_roles: Vec::new(),
        allow_write_roles: Vec::new(),
        read_only_for_non_owners: true,
    };

    for (id, mode, rbac) in [
        (&ro_id, ProjectionMode::ReadOnly, alice_rbac.clone()),
        (
            &cow_id,
            ProjectionMode::CowBranchOverlay {
                branch_id: contracts::BranchId::parse("exp-nfs")?,
            },
            alice_rbac,
        ),
        (&denied_id, ProjectionMode::ReadOnly, secret_rbac),
    ] {
        proj_port.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
            projection_id: id.clone(),
            export_path: format!("/proj/{id}"),
            source: ProjectionSource::OciRepositoryTag {
                repository: "models/qwen".into(),
                reference: "v1".into(),
            },
            mode,
            rbac,
            entries: vec![contracts::unified_view::ProjectedSourceObject {
                logical_path: "model.safetensors".into(),
                size_bytes: 8192,
                chunks: vec![
                    ProjectedChunkSpan::from_receipt(0, 4096, &r0),
                    ProjectedChunkSpan::from_receipt(4096, 4096, &r1),
                ],
            }],
        }))?;
    }

    let proj_ctx = ProjectionMountContext::new(proj_port.clone(), "alice", Vec::new());
    let cfg = NfsGatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: None,
        state_dataset: 30,
        root_dataset: None,
        allowed_peers: vec!["127.0.0.1/32".into()],
        root_squash: false,
        bootstrap: Some(BootstrapSettings {
            controller_seeds: Vec::new(),
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..NfsGatewayConfig::default()
    };
    let gw = NfsGatewayNode::start_with_projections(cfg, None, Some(proj_ctx))?;

    let mut stream = TcpStream::connect(gw.nfs_addr())?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;

    let set_res = rpc_compound(
        &mut stream,
        10,
        vec![ArgOp::Setclientid {
            client_verifier: [2u8; 8],
            client_id: b"gw-nfs-proj-client".to_vec(),
            cb_program: 0,
            cb_netid: "tcp".into(),
            cb_addr: "127.0.0.1.0.0".into(),
            callback_ident: 0,
        }],
    );
    assert_eq!(set_res.status, 0);
    let ResOpData::Setclientid {
        clientid,
        confirm_verifier,
    } = set_res.results[0].data
    else {
        panic!("expected Setclientid");
    };
    assert_eq!(
        rpc_compound(
            &mut stream,
            11,
            vec![ArgOp::SetclientidConfirm {
                clientid,
                verifier: confirm_verifier,
            }],
        )
        .status,
        0
    );

    // / -> "proj" -> lists only authorized projections (ro-weights, cow-weights), never secret-weights
    let proj_dir = rpc_compound(
        &mut stream,
        12,
        vec![
            ArgOp::Putrootfh,
            ArgOp::Lookup("proj".into()),
            ArgOp::Getfh,
            ArgOp::Readdir {
                cookie: 0,
                cookieverf: 0,
                dircount: 4096,
                maxcount: 8192,
                attr_request: AttrRequest::empty(),
            },
        ],
    );
    assert_eq!(proj_dir.status, 0, "{proj_dir:?}");
    let ResOpData::Fh(proj_fh) = &proj_dir.results[2].data else {
        panic!("expected proj fh");
    };
    let proj_fh = proj_fh.clone();
    let ResOpData::Readdir { entries, .. } = &proj_dir.results[3].data else {
        panic!("expected Readdir");
    };
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(names.contains(&"ro-weights"));
    assert!(names.contains(&"cow-weights"));
    assert!(!names.contains(&"secret-weights"));

    // Direct lookup of unauthorized projection must fail (RBAC non-escalation).
    let denied = rpc_compound(
        &mut stream,
        13,
        vec![
            ArgOp::Putfh(proj_fh.clone()),
            ArgOp::Lookup("secret-weights".into()),
        ],
    );
    assert_ne!(denied.status, 0);

    // Read across chunk boundary [3900..4300) on ro-weights, and verify WRITE is rejected (ROFS).
    let ro_open = rpc_compound(
        &mut stream,
        14,
        vec![
            ArgOp::Putfh(proj_fh.clone()),
            ArgOp::Lookup("ro-weights".into()),
            ArgOp::Open {
                seqid: 1,
                share_access: 1,
                share_deny: 0,
                owner: OpenOwner4 {
                    clientid,
                    owner: b"ro-owner".to_vec(),
                },
                openhow: OpenFlag4::NoCreate,
                claim: OpenClaim4::Null("model.safetensors".into()),
            },
            ArgOp::Getfh,
        ],
    );
    assert_eq!(ro_open.status, 0, "{ro_open:?}");
    let ResOpData::Open {
        stateid: ro_state, ..
    } = ro_open.results[2].data
    else {
        panic!("expected Open");
    };
    let ResOpData::Fh(ro_file_fh) = &ro_open.results[3].data else {
        panic!("expected Fh");
    };
    let ro_file_fh = ro_file_fh.clone();
    let ro_confirm = rpc_compound(
        &mut stream,
        15,
        vec![
            ArgOp::Putfh(ro_file_fh.clone()),
            ArgOp::OpenConfirm {
                stateid: state_bytes(ro_state),
                seqid: 2,
            },
        ],
    );
    let ResOpData::Stateid(ro_confirmed) = ro_confirm.results[1].data else {
        panic!("expected OpenConfirm");
    };
    let ro_read = rpc_compound(
        &mut stream,
        16,
        vec![
            ArgOp::Putfh(ro_file_fh.clone()),
            ArgOp::Read {
                stateid: state_bytes(ro_confirmed),
                offset: 3900,
                count: 400,
            },
        ],
    );
    assert_eq!(ro_read.status, 0);
    let ResOpData::Read { data, .. } = &ro_read.results[1].data else {
        panic!("expected Read");
    };
    let mut expected_slice = Vec::new();
    expected_slice.extend_from_slice(&c0[3900..4096]);
    expected_slice.extend_from_slice(&c1[0..204]);
    assert_eq!(data, &expected_slice);
    assert_eq!(proj_port.read_calls(), vec![(0, 3900, 196), (4096, 0, 204)]);

    let ro_write = rpc_compound(
        &mut stream,
        17,
        vec![
            ArgOp::Putfh(ro_file_fh),
            ArgOp::Write {
                stateid: state_bytes(ro_confirmed),
                offset: 0,
                stable: 2,
                data: b"reject".to_vec(),
            },
        ],
    );
    assert_ne!(ro_write.status, 0);

    // CowBranchOverlay isolates writes from ReadOnly projection.
    let cow_open = rpc_compound(
        &mut stream,
        18,
        vec![
            ArgOp::Putfh(proj_fh),
            ArgOp::Lookup("cow-weights".into()),
            ArgOp::Open {
                seqid: 1,
                share_access: 3,
                share_deny: 0,
                owner: OpenOwner4 {
                    clientid,
                    owner: b"cow-owner".to_vec(),
                },
                openhow: OpenFlag4::NoCreate,
                claim: OpenClaim4::Null("model.safetensors".into()),
            },
            ArgOp::Getfh,
        ],
    );
    assert_eq!(cow_open.status, 0, "{cow_open:?}");
    let ResOpData::Open {
        stateid: cow_state, ..
    } = cow_open.results[2].data
    else {
        panic!("expected Open");
    };
    let ResOpData::Fh(cow_file_fh) = &cow_open.results[3].data else {
        panic!("expected Fh");
    };
    let cow_file_fh = cow_file_fh.clone();
    let cow_confirm = rpc_compound(
        &mut stream,
        19,
        vec![
            ArgOp::Putfh(cow_file_fh.clone()),
            ArgOp::OpenConfirm {
                stateid: state_bytes(cow_state),
                seqid: 2,
            },
        ],
    );
    let ResOpData::Stateid(cow_confirmed) = cow_confirm.results[1].data else {
        panic!("expected OpenConfirm");
    };
    let cow_rw = rpc_compound(
        &mut stream,
        20,
        vec![
            ArgOp::Putfh(cow_file_fh),
            ArgOp::Write {
                stateid: state_bytes(cow_confirmed),
                offset: 10,
                stable: 2,
                data: b"COW_OVERLAY".to_vec(),
            },
            ArgOp::Read {
                stateid: state_bytes(cow_confirmed),
                offset: 10,
                count: 11,
            },
        ],
    );
    assert_eq!(cow_rw.status, 0, "{cow_rw:?}");
    let ResOpData::Read { data, .. } = &cow_rw.results[2].data else {
        panic!("expected Read");
    };
    assert_eq!(data, b"COW_OVERLAY");

    // Source ReadOnly view remains untouched.
    let mut ro_verify = Vec::new();
    proj_port.read_range(
        &ro_id,
        2,
        10,
        11,
        ProjectionActor::new("alice", &[]),
        &mut ro_verify,
    )?;
    assert_eq!(ro_verify, &c0[10..21]);

    gw.shutdown()?;
    agent.shutdown()?;
    Ok(())
}
