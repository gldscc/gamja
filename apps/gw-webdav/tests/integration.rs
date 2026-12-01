#![allow(clippy::unwrap_used)]
use auth::user::storage::{PropertyStorage, Storage};
use bytes::Bytes;
use contracts::{
    StateCondition, StateMutation, StatePage, StateStore, StateValue,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    files::{
        DirPage, EntryCondition, FileAttributes, FileKind, FileProperty, FileSetAttributes,
        FileTime, FilesError, FilesExportInfo, FilesIoPort, FilesMetaPort, FilesPort,
        FilesPropertyPort, FilesResult, FilesTreePort, PropertyChange, TreeEditRequest,
        WriteGroupError, WriteOp,
    },
    state::RecordVisit,
};
use gamja_gw_webdav::{
    RemoteFilesStorage, WebdavGatewayConfig, WebdavGatewayNode, config::BootstrapSettings,
};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    io::{Cursor, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, CatalogServices, FilesServices, MultiplexServices,
    ServerConfig, StateServices, start_multiplex,
};

const AGENT_TOKEN: &str = "gamja-gw-webdav-test-token-32bytes";
type FileMap = BTreeMap<u64, (FileAttributes, Vec<u8>, Vec<FileProperty>)>;

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty = $e:expr;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { $e })*
    };
}
fn fa(inode: u64, kind: FileKind, size: u64) -> FileAttributes {
    let t = FileTime::default();
    FileAttributes {
        inode,
        generation: 1,
        kind,
        size,
        mode: 0o755,
        uid: 0,
        gid: 0,
        nlink: 1,
        change: 1,
        atime: t,
        mtime: t,
        ctime: t,
        exclusive_verifier: None,
    }
}
fn unimpl<T>() -> FilesResult<T> {
    Err(FilesError::invalid("unused"))
}

struct MemFiles {
    info: FilesExportInfo,
    files: Mutex<FileMap>,
    entries: Mutex<BTreeMap<(u64, String), u64>>,
    next: AtomicU64,
}
impl MemFiles {
    fn new(dataset: u64) -> Self {
        let root = (fa(1, FileKind::Directory, 0), vec![], vec![]);
        let info = FilesExportInfo {
            export_id: [0x33; 16],
            root: 1,
            dataset,
            write_batch_limit: None,
        };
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
        _: &FileSetAttributes,
        _: Option<[u8; 8]>,
    ) -> FilesResult<u64> {
        let i = self.next.fetch_add(1, Ordering::Relaxed);
        self.entries.lock().unwrap().insert((d, n.into()), i);
        self.files
            .lock()
            .unwrap()
            .insert(i, (fa(i, k, 0), vec![], vec![]));
        Ok(i)
    }
    fn remove(&self, d: u64, n: &str) -> FilesResult<()> {
        let i = self
            .entries
            .lock()
            .unwrap()
            .remove(&(d, n.into()))
            .ok_or(FilesError::NotFound)?;
        self.files.lock().unwrap().remove(&i);
        Ok(())
    }
    fn remove_checked(&self, d: u64, n: &str, _: EntryCondition) -> FilesResult<()> {
        self.remove(d, n)
    }
    stubs! {
        fn parent(u64) -> FilesResult<u64> = Ok(1);
        fn readdir(u64, u64, usize) -> FilesResult<DirPage> = unimpl();
        fn readdir_names(u64, Option<&str>, usize) -> FilesResult<DirPage> = unimpl();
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
        let (_, d, _) = f.get(&i).ok_or(FilesError::NotFound)?;
        let s = (off as usize).min(d.len());
        let n = (d.len() - s).min(out.len());
        out[..n].copy_from_slice(&d[s..s + n]);
        Ok(n)
    }
    fn read_version(&self, i: u64, _: u64, _: u64, o: u64, out: &mut [u8]) -> FilesResult<usize> {
        self.read(i, o, out)
    }
    fn replace_file(
        &self,
        parent: u64,
        name: &str,
        _: EntryCondition,
        _: &[u8],
        props: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        let mut data = Vec::new();
        input
            .read_to_end(&mut data)
            .map_err(|e| FilesError::io(e.to_string()))?;
        let i = self.next.fetch_add(1, Ordering::Relaxed);
        let a = fa(i, FileKind::File, data.len() as u64);
        self.entries
            .lock()
            .unwrap()
            .insert((parent, name.into()), i);
        self.files
            .lock()
            .unwrap()
            .insert(i, (a.clone(), data, props.unwrap_or(&[]).to_vec()));
        Ok(a)
    }
    stubs! {
        fn commit(u64, u64, u32) -> FilesResult<()> = Ok(());
        fn write(u64, u64, &[u8]) -> FilesResult<usize> = unimpl();
        fn write_checked(u64, u64, u64, u64, &[u8]) -> FilesResult<usize> = unimpl();
        fn write_group(&[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> = Ok(vec![]);
    }
}
impl FilesPropertyPort for MemFiles {
    fn properties_get(&self, i: u64) -> FilesResult<Vec<FileProperty>> {
        Ok(self
            .files
            .lock()
            .unwrap()
            .get(&i)
            .ok_or(FilesError::NotFound)?
            .2
            .clone())
    }
    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        _: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        let i = if name == "." {
            parent
        } else {
            self.lookup(parent, name)?
        };
        let mut f = self.files.lock().unwrap();
        let (a, _, props) = f.get_mut(&i).ok_or(FilesError::NotFound)?;
        for ch in changes {
            props
                .retain(|p| (&p.namespace, &p.name) != (&ch.property.namespace, &ch.property.name));
            if ch.set {
                props.push(ch.property.clone());
            }
        }
        a.change += 1;
        Ok(a.clone())
    }
    stubs! { fn metadata_for_version(u64, u64, u64) -> FilesResult<(Option<[u8; 32]>, Vec<u8>)> = Ok((None, vec![])); }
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
    fn list(&self, _: &str, _: Option<&str>, _: usize) -> Result<StatePage> {
        Ok(StatePage {
            keys: vec![],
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

#[tokio::test]
async fn webdav_remote_storage_and_gateway_serve_over_remote_agent() -> Result<()> {
    let share = Container {
        kind: ContainerKind::Share,
        name: "docs".into(),
        id: "docs".into(),
        dataset: 30,
        revision: 1,
        slot: 1,
        read_only: false,
    };
    let svcs = MultiplexServices::default()
        .with_files(FilesServices::new().with_dataset(DatasetId(30), Arc::new(MemFiles::new(30))))
        .with_state(
            StateServices::new()
                .with_namespace("webdav-locks", Arc::new(MemState::default()))
                .with_namespace("identity", Arc::new(MemState::default())),
        )
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![share]))));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), svcs)?;

    let pool = AgentPool::direct(
        AgentEndpoint::direct(agent.address()),
        AgentPoolConfig::loopback(AGENT_TOKEN),
    )?;
    let pf = pool.clone();
    let remote = RemoteFilesStorage::new(
        Arc::new(pool.pooled_catalog()),
        Arc::new(move |ds| Arc::new(pf.pooled_files(Some(ds))) as Arc<dyn FilesPort>),
        "localhost".into(),
        2049,
        false,
    );
    assert_eq!(remote.shares().len(), 1);
    remote.mkdir("docs", "notes")?;
    let up = remote.upload_typed(
        "docs",
        "notes/a.txt",
        &mut Cursor::new(b"webdav-hello".to_vec()),
        "text/plain",
    )?;
    assert_eq!(up.size, 12);
    let mut dl = Vec::new();
    remote.download("docs", "notes/a.txt", &up.version, &mut dl)?;
    assert_eq!(dl, b"webdav-hello");
    let p = FileProperty {
        namespace: "urn:test".into(),
        name: "author".into(),
        value: "gamja".into(),
    };
    let patched = remote.patch_properties("docs", "notes/a.txt", &up.version, &[(true, p)])?;
    assert_eq!(remote.properties("docs", "notes/a.txt")?.len(), 1);
    remote.delete("docs", "notes/a.txt", &patched.version)?;

    let lo = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let gw = WebdavGatewayNode::start(WebdavGatewayConfig {
        bind: lo,
        metrics_bind: Some(lo),
        public_origin: "http://127.0.0.1:8081".into(),
        allow_insecure_loopback: true,
        bootstrap: Some(BootstrapSettings {
            controller_seeds: vec![],
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: None,
            agent_token: Some(AGENT_TOKEN.into()),
            agent_token_file: None,
        }),
        ..WebdavGatewayConfig::default()
    })
    .await?;

    let mut probe =
        TcpStream::connect_timeout(&gw.metrics_addr().unwrap(), Duration::from_secs(2))?;
    probe.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut raw = String::new();
    probe.read_to_string(&mut raw)?;
    assert!(raw.starts_with("HTTP/1.1 200"));

    let res = reqwest::Client::new()
        .request(
            reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
            format!("http://{}/dav/docs/", gw.webdav_addr()),
        )
        .send()
        .await
        .unwrap();
    assert!(res.status() == 401 && res.headers().contains_key("www-authenticate"));

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
