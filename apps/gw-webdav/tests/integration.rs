#![allow(clippy::unwrap_used)]
use auth::user::storage::{PropertyStorage, Storage};
use bytes::Bytes;
use contracts::{
    StateCondition, StateMutation, StatePage, StateStore, StateValue,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    files::{
        DirEntry, DirPage, EntryCondition, FileAttributes, FileKind, FileProperty,
        FileSetAttributes, FileTime, FilesError, FilesExportInfo, FilesIoPort, FilesMetaPort,
        FilesPort, FilesPropertyPort, FilesResult, FilesTreePort, PropertyChange, TreeEditRequest,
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

type FileEntryMap = BTreeMap<u64, (FileAttributes, Vec<u8>, Vec<FileProperty>)>;

struct MemFiles {
    info: FilesExportInfo,
    files: Mutex<FileEntryMap>,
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
                    mode: 0o755,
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
                Vec::new(),
            ),
        );
        Self {
            info: FilesExportInfo {
                export_id: [0x33; 16],
                root: 1,
                dataset,
                write_batch_limit: None,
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
            .map(|(a, _, _)| a.clone())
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
                    mode: attributes.mode.unwrap_or(0o755),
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
                Vec::new(),
            ),
        );
        Ok(inode)
    }
    fn remove(&self, directory: u64, name: &str) -> FilesResult<()> {
        let inode = self
            .entries
            .lock()
            .unwrap()
            .remove(&(directory, name.to_owned()))
            .ok_or(FilesError::NotFound)?;
        self.files.lock().unwrap().remove(&inode);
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
    fn setattr(&self, _i: u64, _a: &FileSetAttributes) -> FilesResult<()> {
        Ok(())
    }
    fn readlink(&self, _i: u64) -> FilesResult<String> {
        Err(FilesError::Invalid {
            message: "not symlink".into(),
        })
    }
    fn link(&self, i: u64, d: u64, n: &str) -> FilesResult<()> {
        self.entries.lock().unwrap().insert((d, n.to_owned()), i);
        Ok(())
    }
    fn open(&self, _i: u64) -> FilesResult<()> {
        Ok(())
    }
    fn close(&self, _i: u64) -> FilesResult<()> {
        Ok(())
    }
}

impl FilesIoPort for MemFiles {
    fn commit(&self, _i: u64, _o: u64, _c: u32) -> FilesResult<()> {
        Ok(())
    }
    fn read(&self, inode: u64, offset: u64, output: &mut [u8]) -> FilesResult<usize> {
        let files = self.files.lock().unwrap();
        let (_, data, _) = files.get(&inode).ok_or(FilesError::NotFound)?;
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
        let (attrs, data, _) = files.get_mut(&inode).ok_or(FilesError::NotFound)?;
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
        parent: u64,
        name: &str,
        _condition: EntryCondition,
        _meta: &[u8],
        properties: Option<&[FileProperty]>,
        input: &mut dyn Read,
    ) -> FilesResult<FileAttributes> {
        let mut data = Vec::new();
        input
            .read_to_end(&mut data)
            .map_err(|e| FilesError::io(e.to_string()))?;
        let inode = self.next_inode.fetch_add(1, Ordering::Relaxed);
        let attrs = FileAttributes {
            inode,
            generation: 1,
            kind: FileKind::File,
            size: data.len() as u64,
            mode: 0o644,
            uid: 0,
            gid: 0,
            nlink: 1,
            change: 1,
            atime: FileTime::default(),
            mtime: FileTime::default(),
            ctime: FileTime::default(),
            exclusive_verifier: None,
        };
        self.entries
            .lock()
            .unwrap()
            .insert((parent, name.to_owned()), inode);
        self.files.lock().unwrap().insert(
            inode,
            (attrs.clone(), data, properties.unwrap_or(&[]).to_vec()),
        );
        Ok(attrs)
    }
    fn write_group(&self, _ops: &[WriteOp]) -> std::result::Result<Vec<usize>, WriteGroupError> {
        Ok(Vec::new())
    }
}

impl FilesPropertyPort for MemFiles {
    fn properties_get(&self, inode: u64) -> FilesResult<Vec<FileProperty>> {
        self.files
            .lock()
            .unwrap()
            .get(&inode)
            .map(|(_, _, p)| p.clone())
            .ok_or(FilesError::NotFound)
    }
    fn properties_patch(
        &self,
        parent: u64,
        name: &str,
        _condition: EntryCondition,
        changes: &[PropertyChange],
    ) -> FilesResult<FileAttributes> {
        let inode = if name == "." {
            parent
        } else {
            self.lookup(parent, name)?
        };
        let mut files = self.files.lock().unwrap();
        let (attrs, _, props) = files.get_mut(&inode).ok_or(FilesError::NotFound)?;
        for ch in changes {
            props.retain(|p| !(p.namespace == ch.property.namespace && p.name == ch.property.name));
            if ch.set {
                props.push(ch.property.clone());
            }
        }
        attrs.change += 1;
        Ok(attrs.clone())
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

#[tokio::test]
async fn webdav_remote_storage_and_gateway_serve_over_remote_agent() -> Result<()> {
    let files = Arc::new(MemFiles::new(30));
    let locks = Arc::new(MemState::default());
    let id_state = Arc::new(MemState::default());
    let catalog = Arc::new(MemCatalog(vec![Container {
        kind: ContainerKind::Share,
        name: "docs".into(),
        id: "docs".into(),
        dataset: 30,
        revision: 1,
        slot: 1,
        read_only: false,
    }]));

    let services = MultiplexServices::default()
        .with_files(FilesServices::new().with_dataset(DatasetId(30), files))
        .with_state(
            StateServices::new()
                .with_namespace("webdav-locks", locks)
                .with_namespace("identity", id_state),
        )
        .with_catalog(CatalogServices::new(catalog));
    let agent = start_multiplex(ServerConfig::loopback(0, AGENT_TOKEN), services)?;

    // 1. Test RemoteFilesStorage directly over AgentPool (FilesClient + CatalogClient).
    let pool = AgentPool::direct(
        AgentEndpoint::direct(agent.address()),
        AgentPoolConfig::loopback(AGENT_TOKEN),
    )?;
    let pool_for_files = pool.clone();
    let remote = RemoteFilesStorage::new(
        Arc::new(pool.pooled_catalog()),
        Arc::new(move |ds| Arc::new(pool_for_files.pooled_files(Some(ds))) as Arc<dyn FilesPort>),
        "localhost".into(),
        2049,
        false,
    );
    assert_eq!(remote.shares().len(), 1);
    remote.mkdir("docs", "notes")?;
    let mut payload = Cursor::new(b"webdav-hello".to_vec());
    let uploaded = remote.upload_typed("docs", "notes/a.txt", &mut payload, "text/plain")?;
    assert_eq!(uploaded.size, 12);
    let mut downloaded = Vec::new();
    remote.download("docs", "notes/a.txt", &uploaded.version, &mut downloaded)?;
    assert_eq!(downloaded, b"webdav-hello");
    let patched = remote.patch_properties(
        "docs",
        "notes/a.txt",
        &uploaded.version,
        &[(
            true,
            contracts::FileProperty {
                namespace: "urn:test".into(),
                name: "author".into(),
                value: "gamja".into(),
            },
        )],
    )?;
    assert_eq!(remote.properties("docs", "notes/a.txt")?.len(), 1);
    remote.delete("docs", "notes/a.txt", &patched.version)?;

    // 2. Test full WebdavGatewayNode HTTP listener + /readyz + 401 Basic challenge.
    let cfg = WebdavGatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        public_origin: "http://127.0.0.1:8081".into(),
        allow_insecure_loopback: true,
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
        ..WebdavGatewayConfig::default()
    };
    let gw = WebdavGatewayNode::start(cfg).await?;

    let mut probe =
        TcpStream::connect_timeout(&gw.metrics_addr().unwrap(), Duration::from_secs(2))?;
    probe.write_all(b"GET /readyz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")?;
    let mut raw = String::new();
    probe.read_to_string(&mut raw)?;
    assert!(raw.starts_with("HTTP/1.1 200"));

    let client = reqwest::Client::new();
    let res = client
        .request(
            reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
            format!("http://{}/dav/docs/", gw.webdav_addr()),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
    assert!(res.headers().contains_key("www-authenticate"));

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
