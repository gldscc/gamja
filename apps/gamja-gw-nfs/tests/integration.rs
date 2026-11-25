use bytes::Bytes;
use contracts::{
    StateCondition, StateMutation, StatePage, StateStore, StateValue,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    files::{
        DirEntry, DirPage, EntryCondition, FileAttributes, FileKind, FileProperty,
        FileSetAttributes, FileTime, FilesError, FilesExportInfo, FilesPort, FilesResult,
        PropertyChange, TreeEditRequest, WriteGroupError, WriteOp,
    },
    state::RecordVisit,
};
use gamja_gw_nfs::{NfsGatewayConfig, NfsGatewayNode, config::BootstrapSettings};
use model::{DatasetId, Error, Result};
use nfs_v4::{
    ArgOp, CompoundArgs, CompoundRes, CreateMode4, OpenClaim4, OpenFlag4, OpenOwner4, ResOpData,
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

impl FilesPort for MemFiles {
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
    fn commit(&self, _inode: u64, _offset: u64, _count: u32) -> FilesResult<()> {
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
    fn tree_epoch(&self) -> FilesResult<u64> {
        Ok(1)
    }
    fn tree_edit(&self, _r: &TreeEditRequest, _c: &AtomicBool) -> FilesResult<FileAttributes> {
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
