//! Live `gamja-edge` (`PeerRole::Edge`) -> `gw-webdav` cluster HTTP/2 + mTLS hop: WebDAV
//! `PUT`/`GET`/`PROPFIND` sent over h2c with only `:authority` must pass the gateway's Host,
//! Origin and CSRF checks exactly as over HTTP/1.1.

use super::{MemCatalog, mount_tables, test_mtls};
use bytes::Bytes;
use contracts::{
    containers::{Container, Kind as ContainerKind},
    table::PlatformTableClient,
    test_support::{MemFiles, MemTable},
};
use gamja_edge::{config::UpstreamTarget, router::EdgeRole, test_support::EdgeUnderTest};
use gamja_gw_webdav::{WebdavGatewayConfig, WebdavGatewayNode, config::BootstrapSettings};
use http::{Method, Request, StatusCode, Version};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2::SendRequest;
use model::{DatasetId, Result};
use std::{
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use transport::{
    CatalogServices, FilesServices, MultiplexServices, ServerConfig, start_multiplex_tls,
};

const AUTHORITY: &str = "127.0.0.1:8081";
const ORIGIN: &str = "https://127.0.0.1:8081";
const ADMIN_PW: &str = "Webdav-Edge-Pass-1234!";

struct Session {
    cookie: String,
    csrf: String,
}

impl Session {
    fn request(&self, method: &[u8], path: &str, body: Bytes) -> Request<Full<Bytes>> {
        Request::builder()
            .method(Method::from_bytes(method).unwrap())
            .version(Version::HTTP_2)
            .uri(format!("http://{AUTHORITY}{path}"))
            .header("x-forwarded-proto", "https")
            .header("cookie", &self.cookie)
            .header("origin", ORIGIN)
            .header("x-csrf-token", &self.csrf)
            .body(Full::new(body))
            .unwrap()
    }
}

async fn send(
    sender: &mut SendRequest<Full<Bytes>>,
    req: Request<Full<Bytes>>,
) -> (StatusCode, Bytes) {
    let res = sender.send_request(req).await.unwrap();
    assert_eq!(res.version(), Version::HTTP_2);
    let status = res.status();
    (status, res.into_body().collect().await.unwrap().to_bytes())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn edge_h2_webdav_propfind_put_get_through_live_edge() -> Result<()> {
    let share = Container {
        kind: ContainerKind::Share,
        name: "docs".into(),
        id: "docs".into(),
        dataset: 32,
        revision: 1,
        slot: 1,
        read_only: false,
        creation_token: None,
    };
    let files = Arc::new(
        MemFiles::new(32)
            .with_export_id([0x55; 16])
            .with_write_batch_limit(None),
    );
    let mem_tables = Arc::new(MemTable::new());
    let mut seed_cfg = auth::Config::new(ORIGIN)?;
    seed_cfg.providers.bootstrap_admin_password = Some(ADMIN_PW.to_owned().into());
    let seed_auth = auth::Authority::new(
        PlatformTableClient::from_unified(Arc::clone(&mem_tables)),
        seed_cfg,
    )
    .await?;
    seed_auth.quiesce(Duration::from_secs(2)).await?;
    let svcs = MultiplexServices::default()
        .with_files(FilesServices::new().with_dataset(DatasetId(32), files))
        .with_table(mount_tables(&mem_tables))
        .with_catalog(CatalogServices::new(Arc::new(MemCatalog(vec![share]))));
    let mtls = test_mtls()?;
    let agent = start_multiplex_tls(
        ServerConfig::mtls(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))),
        svcs,
        &mtls.srv_cert,
        &mtls.srv_key,
        &mtls.ca,
    )?;
    // The gateway trusts the edge's loopback hop for `X-Forwarded-*`, as production trusts the
    // edge pod CIDR; the h2c client plays the outer TLS-terminating ingress.
    let gw = WebdavGatewayNode::start(WebdavGatewayConfig {
        bind: SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
        metrics_bind: None,
        public_origin: ORIGIN.into(),
        trusted_proxy_cidrs: vec!["127.0.0.1/32".into()],
        bootstrap: Some(BootstrapSettings {
            controller_seeds: vec![],
            join_token: None,
            pki_dir: None,
            node_id: None,
            agent_addr: Some(agent.address().to_string()),
            tls_dir: Some(mtls.client_tls_dir.clone()),
            cert_dns: Vec::new(),
            cert_ips: Vec::new(),
        }),
        ..WebdavGatewayConfig::default()
    })
    .await?;

    // Session login is not an edge `/dav` route: mint it on the gateway's Edge-role hop.
    let login = mtls
        .edge_client()
        .send(
            transport::http_client::HttpRequest::post(format!(
                "https://{}/auth/local/login",
                gw.webdav_addr()
            ))
            .header("host", AUTHORITY)
            .unwrap()
            .header("x-forwarded-proto", "https")
            .unwrap()
            .header("content-type", "application/json")
            .unwrap()
            .header("origin", ORIGIN)
            .unwrap()
            .body(
                serde_json::json!({"username": "admin", "password": ADMIN_PW})
                    .to_string()
                    .into_bytes(),
            ),
        )
        .await
        .unwrap();
    assert_eq!(login.status, 200, "{:?}", login.text());
    let session = Session {
        cookie: login.headers["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned(),
        csrf: serde_json::from_slice::<serde_json::Value>(&login.body).unwrap()["csrf_token"]
            .as_str()
            .unwrap()
            .to_owned(),
    };

    let gw_addr = gw.webdav_addr().to_string();
    let edge = EdgeUnderTest::start(EdgeRole::Data, mtls.edge_slot(), |up| {
        up.gw_webdav = UpstreamTarget::new(gw_addr, "localhost");
    })
    .await;
    let mut sender = edge.h2c::<Full<Bytes>>().await;

    let doc = Bytes::from("webdav-over-edge-h2|".repeat(4096));
    let put = session.request(b"PUT", "/dav/docs/edge.txt", doc.clone());
    assert!(put.headers().get(http::header::HOST).is_none());
    let (status, body) = send(&mut sender, put).await;
    assert_eq!(status, StatusCode::CREATED, "{body:?}");
    let (status, body) = send(
        &mut sender,
        session.request(b"GET", "/dav/docs/edge.txt", Bytes::new()),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, doc);
    let mut propfind = session.request(b"PROPFIND", "/dav/docs/", Bytes::new());
    propfind
        .headers_mut()
        .insert("depth", http::HeaderValue::from_static("1"));
    let (status, body) = send(&mut sender, propfind).await;
    assert_eq!(status, StatusCode::MULTI_STATUS);
    assert!(String::from_utf8_lossy(&body).contains("edge.txt"));

    // Without the session cookie the same multiplexed hop fails closed with a challenge.
    let anon = Request::builder()
        .method(Method::from_bytes(b"PROPFIND").unwrap())
        .version(Version::HTTP_2)
        .uri(format!("http://{AUTHORITY}/dav/docs/"))
        .header("x-forwarded-proto", "https")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(send(&mut sender, anon).await.0, StatusCode::UNAUTHORIZED);

    drop(sender);
    edge.stop().await;
    gw.shutdown().await?;
    agent.shutdown()?;
    Ok(())
}
