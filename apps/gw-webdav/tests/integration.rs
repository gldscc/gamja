#![allow(clippy::unwrap_used)]
#![allow(clippy::disallowed_types)]
use auth::user::storage::{PropertyStorage, Storage};
use bytes::Bytes;
use contracts::{
    StateCondition, StateMutation, StatePage, StateStore, StateValue,
    containers::{Container, Create, Directory, Kind as ContainerKind},
    files::{FileProperty, FilesPort},
    state::RecordVisit,
    test_support::MemFiles,
};
use gamja_gw_webdav::{
    RemoteFilesStorage, WebdavGatewayConfig, WebdavGatewayNode, config::BootstrapSettings,
};
use model::{DatasetId, Error, Result};
use std::{
    collections::BTreeMap,
    io::{Cursor, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};
use transport::{
    AgentEndpoint, AgentPool, AgentPoolConfig, CatalogServices, FilesServices, MultiplexServices,
    ServerConfig, StateServices, start_multiplex,
};

const AGENT_TOKEN: &str = "gamja-gw-webdav-test-token-32bytes";

macro_rules! stubs {
    ($(fn $n:ident($($a:ty),*) -> $r:ty = $e:expr;)*) => {
        $(fn $n(&self, $(_: $a),*) -> $r { $e })*
    };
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
    let files = Arc::new(
        MemFiles::new(30)
            .with_export_id([0x33; 16])
            .with_write_batch_limit(None),
    );
    let svcs = MultiplexServices::default()
        .with_files(FilesServices::new().with_dataset(DatasetId(30), files))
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

    let client = transport::http_client::HttpClient::new(Default::default()).unwrap();
    let req = transport::http_client::HttpRequest::new(
        transport::http_client::Method::from_bytes(b"PROPFIND").unwrap(),
        format!("http://{}/dav/docs/", gw.webdav_addr()),
    );
    let res = client.send(req).await.unwrap();
    assert!(res.status == 401 && res.headers.contains_key("www-authenticate"));

    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
