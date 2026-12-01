#![allow(clippy::unwrap_used)]
use bytes::Bytes;
use contracts::{
    StateCondition, StateMutation, StatePage, StateStore, StateValue,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    files::{
        DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
        FileTime, FilesError, FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPropertyPort,
        FilesResult, FilesTreePort, PropertyChange, TreeEditRequest, WriteGroupError, WriteOp,
    },
    security_shield::QuarantinedPrincipal,
    state::RecordVisit,
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectedChunkSpan,
        ProjectedInode, ProjectedInodeKind, ProjectionActor, ProjectionId, ProjectionMode,
        ProjectionPort, ProjectionRbacScope, ProjectionRef, ProjectionSource,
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

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty = $e:expr;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { $e })*
    };
}
fn fa(inode: u64, kind: FileKind, mode: u32, ver: Option<[u8; 8]>) -> FileAttributes {
    let t = FileTime::default();
    FileAttributes {
        inode,
        generation: 1,
        kind,
        size: 0,
        mode,
        uid: 0,
        gid: 0,
        nlink: if kind == FileKind::Directory { 2 } else { 1 },
        change: 1,
        atime: t,
        mtime: t,
        ctime: t,
        exclusive_verifier: ver,
    }
}
fn unimpl<T>() -> FilesResult<T> {
    Err(FilesError::invalid("unused"))
}

struct MemFiles {
    info: FilesExportInfo,
    files: Mutex<BTreeMap<u64, (FileAttributes, Vec<u8>)>>,
    entries: Mutex<BTreeMap<(u64, String), u64>>,
    next: AtomicU64,
}
impl MemFiles {
    fn new(dataset: u64) -> Self {
        let info = FilesExportInfo {
            export_id: [0x22; 16],
            root: 1,
            dataset,
            write_batch_limit: Some(8),
        };
        let root = (fa(1, FileKind::Directory, 0o777, None), vec![]);
        Self {
            info,
            files: Mutex::new(BTreeMap::from([(1, root)])),
            entries: Mutex::default(),
            next: 2.into(),
        }
    }
}
impl FilesMetaPort for MemFiles {
    fn export_info(&self) -> FilesResult<FilesExportInfo> {
        Ok(self.info)
    }
    fn getattr(&self, i: u64) -> FilesResult<FileAttributes> {
        Ok(self
            .files
            .lock()
            .unwrap()
            .get(&i)
            .ok_or(FilesError::NotFound)?
            .0
            .clone())
    }
    fn lookup(&self, d: u64, n: &str) -> FilesResult<u64> {
        self.entries
            .lock()
            .unwrap()
            .get(&(d, n.into()))
            .copied()
            .ok_or(FilesError::NotFound)
    }
    fn create(
        &self,
        d: u64,
        n: &str,
        k: FileKind,
        a: &FileSetAttributes,
        v: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        let mut e = self.entries.lock().unwrap();
        if e.contains_key(&(d, n.into())) {
            return Err(FilesError::Exists);
        }
        let i = self.next.fetch_add(1, Ordering::Relaxed);
        e.insert((d, n.into()), i);
        self.files
            .lock()
            .unwrap()
            .insert(i, (fa(i, k, a.mode.unwrap_or(0o666), v), vec![]));
        Ok(i)
    }
    stubs! {
        fn parent(u64) -> FilesResult<u64> = Ok(1);
        fn readdir(u64, u64, usize) -> FilesResult<DirPage> = Ok(DirPage { entries: vec![], eof: true });
        fn readdir_names(u64, Option<&str>, usize) -> FilesResult<DirPage> = Ok(DirPage { entries: vec![], eof: true });
        fn remove(u64, &str) -> FilesResult<()> = unimpl();
        fn remove_checked(u64, &str, EntryCondition) -> FilesResult<()> = unimpl();
        fn rename(u64, &str, u64, &str) -> FilesResult<()> = unimpl();
        fn rename_checked(u64, &str, u64, &str, EntryCondition, EntryCondition) -> FilesResult<()> = unimpl();
        fn setattr(u64, &FileSetAttributes) -> FilesResult<()> = Ok(());
        fn readlink(u64) -> FilesResult<String> = unimpl();
        fn link(u64, u64, &str) -> FilesResult<()> = unimpl();
        fn open(u64) -> FilesResult<()> = Ok(());
        fn close(u64) -> FilesResult<()> = Ok(());
    }
}
impl FilesIoPort for MemFiles {
    fn read(&self, i: u64, off: u64, out: &mut [u8]) -> FilesResult<usize> {
        let f = self.files.lock().unwrap();
        let (_, d) = f.get(&i).ok_or(FilesError::NotFound)?;
        let s = (off as usize).min(d.len());
        let n = (d.len() - s).min(out.len());
        out[..n].copy_from_slice(&d[s..s + n]);
        Ok(n)
    }
    fn read_version(&self, i: u64, _: u64, _: u64, o: u64, out: &mut [u8]) -> FilesResult<usize> {
        self.read(i, o, out)
    }
    fn write(&self, i: u64, off: u64, data: &[u8]) -> FilesResult<usize> {
        let mut f = self.files.lock().unwrap();
        let (a, d) = f.get_mut(&i).ok_or(FilesError::NotFound)?;
        let end = off as usize + data.len();
        d.resize(d.len().max(end), 0);
        d[off as usize..end].copy_from_slice(data);
        (a.size, a.change) = (d.len() as u64, a.change + 1);
        Ok(data.len())
    }
    fn write_checked(&self, i: u64, _: u64, _: u64, o: u64, d: &[u8]) -> FilesResult<usize> {
        self.write(i, o, d)
    }
    stubs! {
        fn commit(u64, u64, u32) -> FilesResult<()> = Ok(());
        fn replace_file(u64, &str, EntryCondition, &[u8], Option<&[FileProperty]>, &mut dyn Read) -> FilesResult<FileAttributes> = unimpl();
        fn write_group(&[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> = Ok(vec![]);
    }
}
impl FilesPropertyPort for MemFiles {
    stubs! {
        fn properties_get(u64) -> FilesResult<Vec<FileProperty>> = Ok(vec![]);
        fn properties_patch(u64, &str, EntryCondition, &[PropertyChange]) -> FilesResult<FileAttributes> = unimpl();
        fn metadata_for_version(u64, u64, u64) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> = Ok((None, vec![]));
    }
}
impl FilesTreePort for MemFiles {
    stubs! {
        fn tree_epoch() -> FilesResult<u64> = Ok(1);
        fn tree_edit(&TreeEditRequest, &AtomicBool) -> FilesResult<FileAttributes> = unimpl();
    }
}

#[derive(Default)]
struct MemState(Mutex<BTreeMap<String, Vec<u8>>>);
impl StateStore for MemState {
    fn load(&self, k: &str) -> Result<Option<StateValue>> {
        Ok(self.0.lock().unwrap().get(k).cloned().map(Bytes::from))
    }
    fn read_inline(&self, v: &mut RecordVisit<'_>) -> Result<()> {
        v(&|k| self.load(k))
    }
    fn save(&self, k: &str, b: &[u8]) -> Result<()> {
        self.0.lock().unwrap().insert(k.into(), b.into());
        Ok(())
    }
    fn remove(&self, k: &str) -> Result<()> {
        self.0.lock().unwrap().remove(k);
        Ok(())
    }
    fn list(&self, p: &str, after: Option<&str>, lim: usize) -> Result<StatePage> {
        let keys = self
            .0
            .lock()
            .unwrap()
            .keys()
            .filter(|k| k.starts_with(p) && after.is_none_or(|a| k.as_str() > a))
            .take(lim)
            .cloned()
            .collect();
        Ok(StatePage {
            keys,
            next_cursor: None,
        })
    }
    fn apply(&self, changes: &[StateMutation]) -> Result<()> {
        let mut m = self.0.lock().unwrap();
        if changes
            .iter()
            .any(|c| matches!(c.condition, StateCondition::Missing) && m.contains_key(&c.key))
        {
            return Err(Error::Conflict("exists".into()));
        }
        for c in changes {
            match &c.value {
                Some(v) => m.insert(c.key.clone(), v.clone()),
                None => m.remove(&c.key),
            };
        }
        Ok(())
    }
}

struct MemCatalog(Vec<Container>);
impl Directory for MemCatalog {
    fn containers(&self, kind: ContainerKind) -> Result<Vec<Container>> {
        Ok(self.0.iter().filter(|c| c.kind == kind).cloned().collect())
    }
    stubs! {
        fn create(Create) -> Result<Container> = Err(Error::Unauthorized);
        fn delete(ContainerKind, &str, u64) -> Result<()> = Err(Error::Unauthorized);
        fn enter(DatasetId) -> Result<Box<dyn Send + Sync>> = Ok(Box::new(()));
    }
}

type StoredProj = (ProjectionRef, BTreeMap<u64, ProjectedInode>);
#[derive(Default)]
struct ProjBacking {
    chunks: BTreeMap<[u8; 32], Vec<u8>>,
    projs: BTreeMap<ProjectionId, StoredProj>,
    reads: Vec<(u64, u64, u64)>,
}
#[derive(Default)]
struct MemProjectionPort(Mutex<ProjBacking>);
impl MemProjectionPort {
    fn put(&self, data: &[u8]) -> PreparedReceipt {
        let mut g = self.0.lock().unwrap();
        let h = *blake3::hash(data).as_bytes();
        g.chunks.insert(h, data.to_vec());
        PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(g.chunks.len() as u128),
            content_hash: ChunkId(h),
            logical_bytes: data.len() as u64,
        }
    }
    fn reads(&self) -> Vec<(u64, u64, u64)> {
        self.0.lock().unwrap().reads.clone()
    }
}
impl ProjectionPort for MemProjectionPort {
    fn create_projection(&self, req: &CreateProjectionReq) -> Result<ProjectionRef> {
        let s = &req.spec;
        let (dm, fm) = if s.mode.is_read_only() {
            (0o555, 0o444)
        } else {
            (0o755, 0o644)
        };
        let mk = |inode, name: String, full_path, kind, size_bytes, mode, spans| ProjectedInode {
            inode,
            parent_inode: 1,
            name,
            full_path,
            kind,
            size_bytes,
            mode,
            mtime_secs: 1,
            spans,
        };
        let mut inodes = BTreeMap::from([(
            1,
            mk(
                1,
                "/".into(),
                "/".into(),
                ProjectedInodeKind::Directory,
                0,
                dm,
                vec![],
            ),
        )]);
        for (idx, e) in s.entries.iter().enumerate() {
            let id = idx as u64 + 2;
            let fp = format!("/{}", e.logical_path);
            inodes.insert(
                id,
                mk(
                    id,
                    e.logical_path.clone(),
                    fp,
                    ProjectedInodeKind::File,
                    e.size_bytes,
                    fm,
                    e.chunks.clone(),
                ),
            );
        }
        let pref = ProjectionRef {
            projection_id: s.projection_id.clone(),
            export_path: s.export_path.clone(),
            source: s.source.clone(),
            mode: s.mode.clone(),
            rbac: s.rbac.clone(),
            file_count: s.entries.len() as u64,
            dir_count: 1,
            total_bytes: s.entries.iter().map(|e| e.size_bytes).sum(),
            copied_bytes: 0,
            created_at_ms: 1,
        };
        self.0
            .lock()
            .unwrap()
            .projs
            .insert(s.projection_id.clone(), (pref.clone(), inodes));
        Ok(pref)
    }
    fn get_projection(&self, id: &ProjectionId) -> Result<ProjectionRef> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .projs
            .get(id)
            .ok_or(Error::NotFound)?
            .0
            .clone())
    }
    fn list_projections(&self) -> Result<Vec<ProjectionRef>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .projs
            .values()
            .map(|x| x.0.clone())
            .collect())
    }
    fn getattr(&self, id: &ProjectionId, i: u64, p: &str, r: &[String]) -> Result<ProjectedInode> {
        let g = self.0.lock().unwrap();
        let (pref, inodes) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        inodes.get(&i).cloned().ok_or(Error::NotFound)
    }
    fn lookup(
        &self,
        id: &ProjectionId,
        _: u64,
        n: &str,
        p: &str,
        r: &[String],
    ) -> Result<ProjectedInode> {
        let g = self.0.lock().unwrap();
        let (pref, inodes) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        inodes
            .values()
            .find(|x| x.name == n)
            .cloned()
            .ok_or(Error::NotFound)
    }
    fn readdir(
        &self,
        id: &ProjectionId,
        _: u64,
        p: &str,
        r: &[String],
    ) -> Result<Vec<ProjectedInode>> {
        let g = self.0.lock().unwrap();
        let (pref, inodes) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(p, r, false)?;
        Ok(inodes.values().filter(|x| x.inode != 1).cloned().collect())
    }
    fn read_range(
        &self,
        id: &ProjectionId,
        i: u64,
        off: u64,
        len: u64,
        a: ProjectionActor<'_>,
        out: &mut dyn Write,
    ) -> Result<u64> {
        let mut g = self.0.lock().unwrap();
        let (pref, inodes) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(a.principal, a.roles, false)?;
        let node = inodes.get(&i).ok_or(Error::NotFound)?.clone();
        let want = len.min(node.size_bytes.saturating_sub(off));
        let (end, mut cur) = (off + want, off);
        for sp in &node.spans {
            if sp.logical_offset + sp.length <= cur {
                continue;
            }
            if sp.logical_offset >= end {
                break;
            }
            let (s, e) = (
                cur.max(sp.logical_offset),
                end.min(sp.logical_offset + sp.length),
            );
            let (so, sl) = ((s - sp.logical_offset) as usize, (e - s) as usize);
            g.reads.push((sp.logical_offset, so as u64, sl as u64));
            let chunk = g.chunks.get(&sp.chunk_id).ok_or(Error::NotFound)?;
            out.write_all(&chunk[so..so + sl])?;
            cur = e;
        }
        Ok(want)
    }
    fn write_overlay(
        &self,
        id: &ProjectionId,
        i: u64,
        off: u64,
        data: &[u8],
        a: ProjectionActor<'_>,
    ) -> Result<u64> {
        let mut g = self.0.lock().unwrap();
        let (pref, inodes) = g.projs.get(id).ok_or(Error::NotFound)?;
        pref.rbac.authorize(a.principal, a.roles, true)?;
        if pref.mode.is_read_only() {
            return Err(Error::Unauthorized);
        }
        let node = inodes.get(&i).ok_or(Error::NotFound)?;
        let mut buf = vec![0u8; node.size_bytes.max(off + data.len() as u64) as usize];
        for s in &node.spans {
            if let Some(c) = g.chunks.get(&s.chunk_id) {
                buf[s.logical_offset as usize..s.logical_offset as usize + s.length as usize]
                    .copy_from_slice(&c[..s.length as usize]);
            }
        }
        buf[off as usize..off as usize + data.len()].copy_from_slice(data);
        let h = *blake3::hash(&buf).as_bytes();
        let rec = PreparedReceipt {
            dataset_id: DatasetId(1),
            operation_id: OperationId(g.chunks.len() as u128 + 2000),
            content_hash: ChunkId(h),
            logical_bytes: buf.len() as u64,
        };
        g.chunks.insert(h, buf);
        let n = g.projs.get_mut(id).unwrap().1.get_mut(&i).unwrap();
        (n.size_bytes, n.spans) = (
            rec.logical_bytes,
            vec![ProjectedChunkSpan::from_receipt(0, rec.logical_bytes, &rec)],
        );
        Ok(data.len() as u64)
    }
    stubs! {
        fn delete_projection(&DeleteProjectionReq) -> Result<()> = Ok(());
        fn create_overlay_file(&ProjectionId, u64, &str, u32, &str, &[String]) -> Result<ProjectedInode> = Err(Error::Unauthorized);
        fn mkdir_overlay(&ProjectionId, u64, &str, u32, &str, &[String]) -> Result<ProjectedInode> = Err(Error::Unauthorized);
        fn unlink_overlay(&ProjectionId, u64, &str, &str, &[String]) -> Result<()> = Ok(());
        fn rename_overlay(&ProjectionId, u64, &str, u64, &str, ProjectionActor<'_>) -> Result<()> = Ok(());
    }
}

fn sb(id: nfs_v4::Stateid4) -> [u8; 16] {
    let mut b = Vec::new();
    id.pack(&mut b).unwrap();
    b.try_into().unwrap()
}

struct Rpc(TcpStream, u32);
impl Rpc {
    fn connect(addr: SocketAddr) -> Self {
        let s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        Self(s, 0)
    }
    fn call(&mut self, ops: Vec<ArgOp>) -> CompoundRes {
        self.1 += 1;
        let mut body = Vec::new();
        CompoundArgs {
            tag: String::new(),
            minorversion: 0,
            ops,
        }
        .pack(&mut body)
        .unwrap();
        let mut call = Vec::new();
        let host = u32::from_be_bytes(*b"test");
        for w in [self.1, 0, 2, 100003, 4, 1, 1, 24, 0, 4, host, 0, 0, 0, 0, 0] {
            call.extend_from_slice(&w.to_be_bytes());
        }
        call.extend_from_slice(&body);
        self.0
            .write_all(&(0x8000_0000u32 | call.len() as u32).to_be_bytes())
            .unwrap();
        self.0.write_all(&call).unwrap();
        let mut hdr = [0u8; 4];
        self.0.read_exact(&mut hdr).unwrap();
        let mut resp = vec![0u8; (u32::from_be_bytes(hdr) & 0x7fff_ffff) as usize];
        self.0.read_exact(&mut resp).unwrap();
        CompoundRes::unpack(&mut &resp[24..]).unwrap().0
    }
    fn handshake(&mut self, id: &[u8]) -> u64 {
        let r = self.call(vec![ArgOp::Setclientid {
            client_verifier: [1u8; 8],
            client_id: id.to_vec(),
            cb_program: 0,
            cb_netid: "tcp".into(),
            cb_addr: "127.0.0.1.0.0".into(),
            callback_ident: 0,
        }]);
        let ResOpData::Setclientid {
            clientid,
            confirm_verifier: verifier,
        } = r.results[0].data
        else {
            panic!()
        };
        assert_eq!(
            self.call(vec![ArgOp::SetclientidConfirm { clientid, verifier }])
                .status,
            0
        );
        clientid
    }
    fn open_ok(
        &mut self,
        mut pfx: Vec<ArgOp>,
        cid: u64,
        owner: &[u8],
        name: &str,
        openhow: OpenFlag4,
    ) -> (Vec<u8>, [u8; 16]) {
        let idx = pfx.len();
        let share_access = if matches!(openhow, OpenFlag4::NoCreate) && owner == b"ro" {
            1
        } else {
            3
        };
        pfx.push(ArgOp::Open {
            seqid: 1,
            share_access,
            share_deny: 0,
            owner: OpenOwner4 {
                clientid: cid,
                owner: owner.to_vec(),
            },
            openhow,
            claim: OpenClaim4::Null(name.into()),
        });
        pfx.push(ArgOp::Getfh);
        let r = self.call(pfx);
        assert_eq!(r.status, 0, "{r:?}");
        let ResOpData::Open { stateid, .. } = r.results[idx].data else {
            panic!()
        };
        let ResOpData::Fh(fh) = r.results[idx + 1].data.clone() else {
            panic!()
        };
        let c = self.call(vec![
            ArgOp::Putfh(fh.clone()),
            ArgOp::OpenConfirm {
                stateid: sb(stateid),
                seqid: 2,
            },
        ]);
        let ResOpData::Stateid(ok) = c.results[1].data else {
            panic!()
        };
        (fh, sb(ok))
    }
}

fn gw_cfg(
    addr: SocketAddr,
    ds: u64,
    root: Option<u64>,
    peer: &str,
    metrics: bool,
) -> NfsGatewayConfig {
    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    NfsGatewayConfig {
        bind: lo,
        metrics_bind: metrics.then_some(lo),
        state_dataset: ds,
        root_dataset: root,
        allowed_peers: vec![peer.into()],
        root_squash: false,
        bootstrap: Some(BootstrapSettings {
            controller_seeds: vec![],
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(addr.to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..NfsGatewayConfig::default()
    }
}

#[test]
fn nfs_gateway_enforces_cidr_allowlist_and_serves_nfsv4_over_remote_agent() -> Result<()> {
    let share = Container {
        kind: ContainerKind::Share,
        name: "dataset-20".into(),
        id: "dataset-20".into(),
        dataset: 20,
        revision: 1,
        slot: 0,
        read_only: false,
    };
    let svcs = MultiplexServices::default()
        .with_files(FilesServices::new().with_dataset(DatasetId(20), Arc::new(MemFiles::new(20))))
        .with_state(StateServices::new().with_namespace("nfs-20", Arc::new(MemState::default())))
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![share]))));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), svcs)?;
    let gw = NfsGatewayNode::start(
        gw_cfg(agent.address(), 20, Some(20), "127.0.0.0/8", true),
        None,
    )?;

    let mut probe = TcpStream::connect(gw.metrics_addr().unwrap())?;
    probe.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut text = String::new();
    probe.read_to_string(&mut text)?;
    assert!(text.starts_with("HTTP/1.1 200"));

    let mut rpc = Rpc::connect(gw.nfs_addr());
    let cid = rpc.handshake(b"gw-nfs-test-client");
    let mut empty = nfs::wire::Encoder::default();
    empty.bitmap(0);
    empty.opaque(&[]);
    let how = OpenFlag4::Create {
        mode: CreateMode4::Unchecked,
        attrs: empty.bytes,
    };
    let (fh, st) = rpc.open_ok(vec![ArgOp::Putrootfh], cid, b"o1", "hello.txt", how);
    let rw = rpc.call(vec![
        ArgOp::Putfh(fh),
        ArgOp::Write {
            stateid: st,
            offset: 0,
            stable: 2,
            data: b"nfs-over-msa".to_vec(),
        },
        ArgOp::Read {
            stateid: st,
            offset: 0,
            count: 12,
        },
    ]);
    assert!(
        rw.status == 0
            && matches!(&rw.results[2].data, ResOpData::Read { data, .. } if data == b"nfs-over-msa")
    );
    let _handoff = gw.freeze_and_shutdown()?;

    let denied = NfsGatewayNode::start(
        gw_cfg(agent.address(), 20, Some(20), "10.250.0.0/16", false),
        None,
    )?;
    let mut blk = TcpStream::connect(denied.nfs_addr())?;
    blk.set_read_timeout(Some(Duration::from_secs(2)))?;
    assert_eq!(blk.read(&mut [0u8; 1]).unwrap_or(0), 0);
    denied.shutdown()?;
    agent.shutdown()?;
    Ok(())
}

#[test]
fn nfs_gateway_serves_proj_exports_with_chunk_range_cow_rbac_and_quarantine() -> Result<()> {
    let shield = Arc::new(MemState::default());
    let svcs = MultiplexServices::default()
        .with_files(FilesServices::new().with_default(Arc::new(MemFiles::new(30))))
        .with_state(
            StateServices::new()
                .with_namespace("nfs-30", Arc::new(MemState::default()))
                .with_namespace("__gamja_shield", shield.clone()),
        )
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![]))));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), svcs)?;

    let proj = Arc::new(MemProjectionPort::default());
    let c0: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
    let c1: Vec<u8> = (0..4096).map(|i| ((i + 53) % 251) as u8).collect();
    let (r0, r1) = (proj.put(&c0), proj.put(&c1));
    let (ro_id, cow_id, sec_id) = (
        ProjectionId::parse("ro-weights")?,
        ProjectionId::parse("cow-weights")?,
        ProjectionId::parse("secret-weights")?,
    );
    let cow = ProjectionMode::CowBranchOverlay {
        branch_id: contracts::BranchId::parse("exp-nfs")?,
    };
    for (id, mode, owner) in [
        (&ro_id, ProjectionMode::ReadOnly, "alice"),
        (&cow_id, cow, "alice"),
        (&sec_id, ProjectionMode::ReadOnly, "other"),
    ] {
        let obj = contracts::unified_view::ProjectedSourceObject {
            logical_path: "model.safetensors".into(),
            size_bytes: 8192,
            chunks: vec![
                ProjectedChunkSpan::from_receipt(0, 4096, &r0),
                ProjectedChunkSpan::from_receipt(4096, 4096, &r1),
            ],
        };
        let rbac = ProjectionRbacScope {
            owner_principal: owner.into(),
            allowed_principals: vec![],
            allow_read_roles: vec![],
            allow_write_roles: vec![],
            read_only_for_non_owners: true,
        };
        let source = ProjectionSource::OciRepositoryTag {
            repository: "m/q".into(),
            reference: "v1".into(),
        };
        proj.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
            projection_id: id.clone(),
            export_path: format!("/proj/{id}"),
            source,
            mode,
            rbac,
            entries: vec![obj],
        }))?;
    }

    let ctx = ProjectionMountContext::new(proj.clone(), "alice", vec![]);
    let gw = NfsGatewayNode::start_with_projections(
        gw_cfg(agent.address(), 30, None, "127.0.0.1/32", false),
        None,
        Some(ctx),
    )?;
    let mut rpc = Rpc::connect(gw.nfs_addr());
    let cid = rpc.handshake(b"gw-nfs-proj-client");

    let dir = rpc.call(vec![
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
    ]);
    let ResOpData::Fh(pfh) = dir.results[2].data.clone() else {
        panic!()
    };
    let ResOpData::Readdir { entries, .. } = &dir.results[3].data else {
        panic!()
    };
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert!(
        names.contains(&"ro-weights")
            && names.contains(&"cow-weights")
            && !names.contains(&"secret-weights")
    );
    assert_ne!(
        rpc.call(vec![
            ArgOp::Putfh(pfh.clone()),
            ArgOp::Lookup("secret-weights".into())
        ])
        .status,
        0
    );

    let (ro_fh, ro_st) = rpc.open_ok(
        vec![
            ArgOp::Putfh(pfh.clone()),
            ArgOp::Lookup("ro-weights".into()),
        ],
        cid,
        b"ro",
        "model.safetensors",
        OpenFlag4::NoCreate,
    );
    let rd = rpc.call(vec![
        ArgOp::Putfh(ro_fh.clone()),
        ArgOp::Read {
            stateid: ro_st,
            offset: 3900,
            count: 400,
        },
    ]);
    let ResOpData::Read { data, .. } = &rd.results[1].data else {
        panic!()
    };
    assert_eq!(
        (data.as_slice(), proj.reads()),
        (
            [&c0[3900..4096], &c1[0..204]].concat().as_slice(),
            vec![(0, 3900, 196), (4096, 0, 204)]
        )
    );
    assert_ne!(
        rpc.call(vec![
            ArgOp::Putfh(ro_fh),
            ArgOp::Write {
                stateid: ro_st,
                offset: 0,
                stable: 2,
                data: b"reject".to_vec()
            }
        ])
        .status,
        0
    );

    let (cow_fh, cow_st) = rpc.open_ok(
        vec![ArgOp::Putfh(pfh), ArgOp::Lookup("cow-weights".into())],
        cid,
        b"cow",
        "model.safetensors",
        OpenFlag4::NoCreate,
    );
    let rw = rpc.call(vec![
        ArgOp::Putfh(cow_fh.clone()),
        ArgOp::Write {
            stateid: cow_st,
            offset: 10,
            stable: 2,
            data: b"COW_OVERLAY".to_vec(),
        },
        ArgOp::Read {
            stateid: cow_st,
            offset: 10,
            count: 11,
        },
    ]);
    assert!(
        rw.status == 0
            && matches!(&rw.results[2].data, ResOpData::Read { data, .. } if data == b"COW_OVERLAY")
    );
    let mut ro_check = Vec::new();
    proj.read_range(
        &ro_id,
        2,
        10,
        11,
        ProjectionActor::new("alice", &[]),
        &mut ro_check,
    )?;
    assert_eq!(ro_check, &c0[10..21]);

    let q = vec![QuarantinedPrincipal {
        principal_id: "alice".into(),
        reason: "ransomware".into(),
        incident_id: "inc-1".into(),
        worm_lock_id: None,
        quarantined_at_ms: 1,
        quarantined_by: "engine".into(),
    }];
    shield.save("quarantine_list", &serde_json::to_vec(&q).unwrap())?;
    gw.sync_quarantine_now()?;
    assert!(gw.is_quarantined("alice"));
    let w_op = |d: &[u8]| ArgOp::Write {
        stateid: cow_st,
        offset: 0,
        stable: 2,
        data: d.to_vec(),
    };
    assert_eq!(
        rpc.call(vec![ArgOp::Putfh(cow_fh.clone()), w_op(b"LOCKED")])
            .status,
        1
    );
    assert!(gw.unquarantine_principal("alice").is_some());
    assert_eq!(rpc.call(vec![ArgOp::Putfh(cow_fh), w_op(b"OK")]).status, 0);

    gw.shutdown()?;
    agent.shutdown()?;
    Ok(())
}
