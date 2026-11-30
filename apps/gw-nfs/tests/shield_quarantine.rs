#![allow(clippy::unwrap_used)]
use bytes::Bytes;
use contracts::{
    StateMutation, StatePage, StateStore, StateValue,
    branch::BranchId,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    files::{
        DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
        FileTime, FilesError, FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPropertyPort,
        FilesResult, FilesTreePort, PropertyChange, TreeEditRequest, WriteGroupError, WriteOp,
    },
    security_shield::QuarantinedPrincipal,
    state::RecordVisit,
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, ProjectedChunkSpan, ProjectedInode,
        ProjectedInodeKind, ProjectionActor, ProjectionId, ProjectionMode, ProjectionPort,
        ProjectionRbacScope, ProjectionRef, ProjectionSource,
    },
};
use gamja_gw_nfs::{
    NfsGatewayConfig, NfsGatewayNode, ProjectionMountContext, config::BootstrapSettings,
};
use model::{ChunkId, DatasetId, Error, OperationId, PreparedReceipt, Result};
use nfs_v4::{ArgOp, CompoundArgs, CompoundRes, OpenClaim4, OpenFlag4, OpenOwner4, ResOpData};
use onc_xdr::{Pack, Unpack};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    CatalogServices, FilesServices, MultiplexServices, ServerConfig, StateServices, start_multiplex,
};

const AGENT_TOKEN: &str = "gamja-gw-nfs-shield-token-32bytes";

struct MemFiles {
    info: FilesExportInfo,
}

impl MemFiles {
    fn new(dataset: u64) -> Self {
        Self {
            info: FilesExportInfo {
                export_id: [0x33; 16],
                root: 1,
                dataset,
                write_batch_limit: Some(8),
            },
        }
    }
}

impl FilesMetaPort for MemFiles {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        Ok(self.info)
    }
    fn getattr(&self, _inode: u64) -> FilesResult<FileAttributes> {
        Ok(FileAttributes {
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
        })
    }
    fn lookup(&self, _dir: u64, _name: &str) -> FilesResult<u64> {
        Err(FilesError::NotFound)
    }
    fn parent(&self, _inode: u64) -> FilesResult<u64> {
        Ok(1)
    }
    fn readdir(&self, _dir: u64, _after: u64, _limit: usize) -> FilesResult<DirPage> {
        Ok(DirPage {
            entries: Vec::new(),
            eof: true,
        })
    }
    fn readdir_names(
        &self,
        _dir: u64,
        _after: Option<&str>,
        _limit: usize,
    ) -> FilesResult<DirPage> {
        Ok(DirPage {
            entries: Vec::new(),
            eof: true,
        })
    }
    fn create(
        &self,
        _dir: u64,
        _name: &str,
        _kind: FileKind,
        _a: &FileSetAttributes,
        _ex: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        Err(FilesError::ReadOnly)
    }
    fn remove(&self, _dir: u64, _name: &str) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn remove_checked(&self, _dir: u64, _name: &str, _c: EntryCondition) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn rename(&self, _sd: u64, _s: &str, _td: u64, _t: &str) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn rename_checked(
        &self,
        _sd: u64,
        _s: &str,
        _td: u64,
        _t: &str,
        _sc: EntryCondition,
        _tc: EntryCondition,
    ) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn setattr(&self, _inode: u64, _a: &FileSetAttributes) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn readlink(&self, _inode: u64) -> FilesResult<String> {
        Err(FilesError::invalid("n/a"))
    }
    fn link(&self, _inode: u64, _dir: u64, _name: &str) -> FilesResult<()> {
        Err(FilesError::ReadOnly)
    }
    fn open(&self, _inode: u64) -> FilesResult<()> {
        Ok(())
    }
    fn close(&self, _inode: u64) -> FilesResult<()> {
        Ok(())
    }
}

impl FilesIoPort for MemFiles {
    fn commit(&self, _inode: u64, _off: u64, _cnt: u32) -> FilesResult<()> {
        Ok(())
    }
    fn read(&self, _inode: u64, _off: u64, _out: &mut [u8]) -> FilesResult<usize> {
        Ok(0)
    }
    fn read_version(
        &self,
        _inode: u64,
        _g: u64,
        _c: u64,
        _off: u64,
        _out: &mut [u8],
    ) -> FilesResult<usize> {
        Ok(0)
    }
    fn write(&self, _inode: u64, _off: u64, _in: &[u8]) -> FilesResult<usize> {
        Err(FilesError::ReadOnly)
    }
    fn write_checked(
        &self,
        _inode: u64,
        _g: u64,
        _c: u64,
        _off: u64,
        _in: &[u8],
    ) -> FilesResult<usize> {
        Err(FilesError::ReadOnly)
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
        Err(FilesError::ReadOnly)
    }
    fn write_group(&self, _ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        Err(WriteGroupError::Failed {
            error: FilesError::ReadOnly,
        })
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
        Err(FilesError::ReadOnly)
    }
    fn metadata_for_version(
        &self,
        _i: u64,
        _g: u64,
        _c: u64,
    ) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> {
        Ok((None, Vec::new()))
    }
}

impl FilesTreePort for MemFiles {
    fn tree_epoch(&self) -> FilesResult<u64> {
        Ok(1)
    }
    fn tree_edit(
        &self,
        _req: &TreeEditRequest,
        _c: &std::sync::atomic::AtomicBool,
    ) -> FilesResult<FileAttributes> {
        Err(FilesError::ReadOnly)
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
    fn list(&self, _p: &str, _a: Option<&str>, _l: usize) -> Result<StatePage> {
        Ok(StatePage {
            keys: Vec::new(),
            next_cursor: None,
        })
    }
    fn apply(&self, _changes: &[StateMutation]) -> Result<()> {
        Ok(())
    }
}

struct MemCatalog;
impl Directory for MemCatalog {
    fn containers(&self, _kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(Vec::new())
    }
    fn create(&self, _req: Create) -> Result<Container> {
        Err(Error::InvalidArgument("unsupported"))
    }
    fn delete(&self, _kind: ContainerKind, _n: &str, _r: u64) -> Result<()> {
        Ok(())
    }
    fn enter(&self, _ds: DatasetId) -> Result<Box<dyn Send + Sync>> {
        Ok(Box::new(()))
    }
}

type ProjectionEntry = (
    ProjectionRef,
    BTreeMap<u64, ProjectedInode>,
    BTreeMap<(u64, String), u64>,
);

#[derive(Default)]
struct ProjData {
    projections: BTreeMap<ProjectionId, ProjectionEntry>,
    chunks: BTreeMap<[u8; 32], Vec<u8>>,
    next_inode: u64,
}

#[derive(Clone, Default)]
struct MemProjectionPort(Arc<Mutex<ProjData>>);

impl MemProjectionPort {
    fn seed_cow(&self, name: &str, owner: &str) -> Result<ProjectionId> {
        let mut g = self.0.lock().unwrap();
        let id = ProjectionId::parse(name)?;
        let mut inodes = BTreeMap::new();
        inodes.insert(
            1,
            ProjectedInode {
                inode: 1,
                parent_inode: 1,
                name: String::new(),
                full_path: "/".into(),
                kind: ProjectedInodeKind::Directory,
                mode: 0o755,
                size_bytes: 0,
                mtime_secs: 1,
                spans: Vec::new(),
            },
        );
        let chunk = vec![b'A'; 4096];
        let hash = *blake3::hash(&chunk).as_bytes();
        g.chunks.insert(hash, chunk);
        let receipt = PreparedReceipt {
            dataset_id: DatasetId(10),
            operation_id: OperationId(1),
            content_hash: ChunkId(hash),
            logical_bytes: 4096,
        };
        inodes.insert(
            2,
            ProjectedInode {
                inode: 2,
                parent_inode: 1,
                name: "doc.txt".into(),
                full_path: "/doc.txt".into(),
                kind: ProjectedInodeKind::File,
                mode: 0o644,
                size_bytes: 4096,
                mtime_secs: 1,
                spans: vec![ProjectedChunkSpan::from_receipt(0, 4096, &receipt)],
            },
        );
        let mut dentries = BTreeMap::new();
        dentries.insert((1, "doc.txt".into()), 2);
        let pref = ProjectionRef {
            projection_id: id.clone(),
            export_path: format!("/proj/{name}"),
            source: ProjectionSource::S3Bucket {
                bucket: "demo".into(),
                prefix: String::new(),
            },
            mode: ProjectionMode::CowBranchOverlay {
                branch_id: BranchId::parse("proj-test")?,
            },
            rbac: ProjectionRbacScope {
                owner_principal: owner.into(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: false,
            },
            file_count: 1,
            dir_count: 1,
            total_bytes: 4096,
            copied_bytes: 0,
            created_at_ms: 1,
        };
        g.next_inode = 10;
        g.projections.insert(id.clone(), (pref, inodes, dentries));
        Ok(id)
    }
}

impl ProjectionPort for MemProjectionPort {
    fn create_projection(&self, _req: &CreateProjectionReq) -> Result<ProjectionRef> {
        Err(Error::InvalidArgument("unused"))
    }
    fn get_projection(&self, id: &ProjectionId) -> Result<ProjectionRef> {
        self.0
            .lock()
            .unwrap()
            .projections
            .get(id)
            .map(|(p, _, _)| p.clone())
            .ok_or(Error::NotFound)
    }
    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .projections
            .values()
            .map(|(p, _, _)| p.clone())
            .collect())
    }
    fn delete_projection(&self, _req: &DeleteProjectionReq) -> Result<()> {
        Ok(())
    }
    fn getattr(
        &self,
        id: &ProjectionId,
        inode: u64,
        p: &str,
        r: &[String],
    ) -> Result<ProjectedInode> {
        let g = self.0.lock().unwrap();
        let (pref, inodes, _) = g.projections.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        inodes.get(&inode).cloned().ok_or(Error::NotFound)
    }
    fn lookup(
        &self,
        id: &ProjectionId,
        parent: u64,
        name: &str,
        p: &str,
        r: &[String],
    ) -> Result<ProjectedInode> {
        let g = self.0.lock().unwrap();
        let (pref, inodes, dentries) = g.projections.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        let cid = dentries
            .get(&(parent, name.to_owned()))
            .copied()
            .ok_or(Error::NotFound)?;
        inodes.get(&cid).cloned().ok_or(Error::NotFound)
    }
    fn readdir(
        &self,
        id: &ProjectionId,
        dir: u64,
        p: &str,
        r: &[String],
    ) -> Result<Vec<ProjectedInode>> {
        let g = self.0.lock().unwrap();
        let (pref, inodes, dentries) = g.projections.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        Ok(dentries
            .iter()
            .filter(|((d, _), _)| *d == dir)
            .filter_map(|(_, c)| inodes.get(c).cloned())
            .collect())
    }
    fn read_range(
        &self,
        id: &ProjectionId,
        inode: u64,
        offset: u64,
        length: u64,
        actor: ProjectionActor<'_>,
        out: &mut dyn Write,
    ) -> Result<u64> {
        let g = self.0.lock().unwrap();
        let (pref, inodes, _) = g.projections.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(actor.principal, actor.roles, false)?;
        let node = inodes.get(&inode).ok_or(Error::NotFound)?;
        let want = length.min(node.size_bytes.saturating_sub(offset));
        if want == 0 {
            return Ok(0);
        }
        let chunk = g
            .chunks
            .get(&node.spans[0].chunk_id)
            .ok_or(Error::NotFound)?;
        out.write_all(&chunk[offset as usize..(offset + want) as usize])?;
        Ok(want)
    }
    fn write_overlay(
        &self,
        id: &ProjectionId,
        inode: u64,
        offset: u64,
        data: &[u8],
        actor: ProjectionActor<'_>,
    ) -> Result<u64> {
        let mut g = self.0.lock().unwrap();
        let (pref, inodes, _) = g.projections.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(actor.principal, actor.roles, true)?;
        let chunk_id = inodes.get(&inode).ok_or(Error::NotFound)?.spans[0].chunk_id;
        let buf = g.chunks.get_mut(&chunk_id).ok_or(Error::NotFound)?;
        let start = offset as usize;
        buf[start..start + data.len()].copy_from_slice(data);
        Ok(data.len() as u64)
    }
    fn create_overlay_file(
        &self,
        _id: &ProjectionId,
        _p: u64,
        _n: &str,
        _m: u32,
        _pr: &str,
        _r: &[String],
    ) -> Result<ProjectedInode> {
        Err(Error::InvalidArgument("unused"))
    }
    fn mkdir_overlay(
        &self,
        _id: &ProjectionId,
        _p: u64,
        _n: &str,
        _m: u32,
        _pr: &str,
        _r: &[String],
    ) -> Result<ProjectedInode> {
        Err(Error::InvalidArgument("unused"))
    }
    fn unlink_overlay(
        &self,
        _id: &ProjectionId,
        _p: u64,
        _n: &str,
        _pr: &str,
        _r: &[String],
    ) -> Result<()> {
        Ok(())
    }
    fn rename_overlay(
        &self,
        _id: &ProjectionId,
        _sd: u64,
        _s: &str,
        _td: u64,
        _t: &str,
        _actor: ProjectionActor<'_>,
    ) -> Result<()> {
        Ok(())
    }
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
        1,
        1,
        24,
        0,
        4,
        u32::from_be_bytes(*b"test"),
        0,
        0,
        0,
        0,
        0,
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
    let mut slice = &resp[24..];
    CompoundRes::unpack(&mut slice).unwrap().0
}

fn state_bytes(id: nfs_v4::Stateid4) -> [u8; 16] {
    let mut bytes = Vec::new();
    id.pack(&mut bytes).unwrap();
    bytes.try_into().unwrap()
}

#[test]
fn nfs_quarantined_principal_rejected_with_permission_and_agent_sync() -> Result<()> {
    let shield_state = Arc::new(MemState::default());
    let services = MultiplexServices::default()
        .with_files(FilesServices::new().with_default(Arc::new(MemFiles::new(30))))
        .with_state(
            StateServices::new()
                .with_namespace("nfs-30", Arc::new(MemState::default()))
                .with_namespace("__gamja_shield", shield_state.clone()),
        )
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog)));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    let proj_port = Arc::new(MemProjectionPort::default());
    proj_port.seed_cow("cow-docs", "mallory")?;
    let proj_ctx = ProjectionMountContext::new(proj_port, "mallory", Vec::new());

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
        1,
        vec![ArgOp::Setclientid {
            client_verifier: [7u8; 8],
            client_id: b"nfs-shield-test".to_vec(),
            cb_program: 0,
            cb_netid: "tcp".into(),
            cb_addr: "127.0.0.1.0.0".into(),
            callback_ident: 0,
        }],
    );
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
            2,
            vec![ArgOp::SetclientidConfirm {
                clientid,
                verifier: confirm_verifier
            }]
        )
        .status,
        0
    );

    let open_res = rpc_compound(
        &mut stream,
        3,
        vec![
            ArgOp::Putrootfh,
            ArgOp::Lookup("proj".into()),
            ArgOp::Lookup("cow-docs".into()),
            ArgOp::Open {
                seqid: 1,
                share_access: 3,
                share_deny: 0,
                owner: OpenOwner4 {
                    clientid,
                    owner: b"mallory".to_vec(),
                },
                openhow: OpenFlag4::NoCreate,
                claim: OpenClaim4::Null("doc.txt".into()),
            },
            ArgOp::Getfh,
        ],
    );
    assert_eq!(open_res.status, 0, "{open_res:?}");
    let ResOpData::Open { stateid, .. } = open_res.results[3].data else {
        panic!("expected Open");
    };
    let ResOpData::Fh(file_fh) = &open_res.results[4].data else {
        panic!("expected Fh");
    };
    let file_fh = file_fh.clone();

    let confirm_res = rpc_compound(
        &mut stream,
        4,
        vec![
            ArgOp::Putfh(file_fh.clone()),
            ArgOp::OpenConfirm {
                stateid: state_bytes(stateid),
                seqid: 2,
            },
        ],
    );
    let ResOpData::Stateid(confirmed) = confirm_res.results[1].data else {
        panic!("expected OpenConfirm");
    };

    // 1. Write before quarantine succeeds.
    let ok_write = rpc_compound(
        &mut stream,
        5,
        vec![
            ArgOp::Putfh(file_fh.clone()),
            ArgOp::Write {
                stateid: state_bytes(confirmed),
                offset: 0,
                stable: 2,
                data: b"CLEAN".to_vec(),
            },
        ],
    );
    assert_eq!(ok_write.status, 0);

    // 2. Sync quarantine list from __gamja_shield -> write immediately rejected with NFS4ERR_PERM (1)!
    let quarantined = vec![QuarantinedPrincipal {
        principal_id: "mallory".into(),
        reason: "ransomware suspected".into(),
        incident_id: "inc-nfs-1".into(),
        worm_lock_id: None,
        quarantined_at_ms: 1_700_000_200,
        quarantined_by: "native-decision-engine".into(),
    }];
    shield_state.save(
        "quarantine_list",
        &serde_json::to_vec(&quarantined).unwrap(),
    )?;
    gw.sync_quarantine_now()?;
    assert!(gw.is_quarantined("mallory"));

    let blocked_write = rpc_compound(
        &mut stream,
        6,
        vec![
            ArgOp::Putfh(file_fh.clone()),
            ArgOp::Write {
                stateid: state_bytes(confirmed),
                offset: 0,
                stable: 2,
                data: b"LOCKED".to_vec(),
            },
        ],
    );
    assert_eq!(
        blocked_write.status, 1,
        "expected NFS4ERR_PERM for quarantined principal"
    );

    // 3. Unquarantine restores write access.
    assert!(gw.unquarantine_principal("mallory").is_some());
    let resumed_write = rpc_compound(
        &mut stream,
        7,
        vec![
            ArgOp::Putfh(file_fh),
            ArgOp::Write {
                stateid: state_bytes(confirmed),
                offset: 0,
                stable: 2,
                data: b"OK".to_vec(),
            },
        ],
    );
    assert_eq!(resumed_write.status, 0);

    gw.shutdown()?;
    agent.shutdown()?;
    Ok(())
}
