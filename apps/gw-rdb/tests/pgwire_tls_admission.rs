//! Listener-level regression tests for PostgreSQL `pgwire` TLS admission policy.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::{BufMut, BytesMut};
use contracts::{
    controller::PeerRole,
    rdb::{
        RdbBatchExecuteResp, RdbBeginTxResp, RdbCommandTag, RdbCopyOutResp, RdbError, RdbErrorCode,
        RdbFuture, RdbIsolationLevel, RdbPort, RdbQueryResult, RdbRoleAuthInfo, RdbSessionContext,
        RdbTxId, RdbValue, ScramVerifier,
    },
};
use gamja_gw_rdb::{
    PgTlsMode, PgTlsSettings,
    auth::RdsIamVerifier,
    pgwire::{
        PgWireLimits, PgWireServer, PreAuthMemoryBudget,
        codec::{PG_PROTOCOL_V3, PG_SSL_REQUEST},
        serve_pgwire,
    },
    tls::load_pg_tls,
};
use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop, now_secs};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use transport::bootstrap::write_pki_files_atomic;

struct CountingRdbBackend {
    scram_verifier: String,
    role_lookups: AtomicUsize,
}

impl CountingRdbBackend {
    fn new(password: &str) -> Self {
        let verifier = ScramVerifier::from_password_with_salt(password, b"0123456789abcdef", 64);
        Self {
            scram_verifier: verifier.format(),
            role_lookups: AtomicUsize::new(0),
        }
    }

    fn role_lookups(&self) -> usize {
        self.role_lookups.load(Ordering::SeqCst)
    }
}

impl RdbPort for CountingRdbBackend {
    fn execute_statement<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _params: &'a [RdbValue],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async {
            Ok(RdbQueryResult {
                columns: Vec::new(),
                rows: Vec::new(),
                rows_affected: 0,
                command_tag: RdbCommandTag::Select(1),
                tx_id: None,
            })
        })
    }

    fn batch_execute<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _param_sets: &'a [Vec<RdbValue>],
    ) -> RdbFuture<'a, RdbBatchExecuteResp> {
        Box::pin(async { Err(RdbError::internal("unused in tls admission test")) })
    }

    fn begin_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _isolation: RdbIsolationLevel,
        _read_only: bool,
    ) -> RdbFuture<'a, RdbBeginTxResp> {
        Box::pin(async { Err(RdbError::internal("unused in tls admission test")) })
    }

    fn commit_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn rollback_tx<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _tx_id: RdbTxId,
    ) -> RdbFuture<'a, ()> {
        Box::pin(async { Ok(()) })
    }

    fn copy_in<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
        _payload: &'a [u8],
    ) -> RdbFuture<'a, RdbQueryResult> {
        Box::pin(async { Err(RdbError::internal("unused in tls admission test")) })
    }

    fn copy_out<'a>(
        &'a self,
        _session: &'a RdbSessionContext,
        _sql: &'a str,
    ) -> RdbFuture<'a, RdbCopyOutResp> {
        Box::pin(async { Err(RdbError::internal("unused in tls admission test")) })
    }

    fn get_role_auth_info<'a>(
        &'a self,
        _cluster: &'a str,
        role_name: &'a str,
    ) -> RdbFuture<'a, RdbRoleAuthInfo> {
        self.role_lookups.fetch_add(1, Ordering::SeqCst);
        let scram = self.scram_verifier.clone();
        let role = role_name.to_owned();
        Box::pin(async move {
            match role.as_str() {
                "scram_user" => Ok(RdbRoleAuthInfo {
                    role_name: role,
                    can_login: true,
                    is_superuser: false,
                    has_rds_iam: false,
                    scram_verifier: Some(scram),
                }),
                _ => Err(RdbError::new(
                    RdbErrorCode::InvalidAuthorization,
                    "unknown role",
                )),
            }
        })
    }
}

struct TlsFixture {
    edge_mtls_acceptor: TlsAcceptor,
    direct_acceptor: TlsAcceptor,
    ca_pem: Vec<u8>,
    edge_cert_pem: Vec<u8>,
    edge_key_pem: Vec<u8>,
    _dir: tempfile::TempDir,
}

fn build_tls_fixture() -> TlsFixture {
    let dir = tempfile::tempdir().unwrap();
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("pgwire-tls-admission-ca", now).unwrap();
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let ip_addr: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let leaf = ca
        .sign_leaf(&LeafCertSpec {
            serial: 1,
            role: PeerRole::Agent,
            node_id: "pgwire-tls-admission-server",
            dns_names: &["localhost".into()],
            ip_addrs: &[ip_addr],
            pubkey_sec1: &kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })
        .unwrap();
    let edge_kp = generate_keypair_and_pop(|pk| pk.to_vec()).unwrap();
    let edge_leaf = ca
        .sign_leaf(&LeafCertSpec {
            serial: 2,
            role: PeerRole::Edge,
            node_id: "pgwire-tls-admission-edge",
            dns_names: &["localhost".into()],
            ip_addrs: &[ip_addr],
            pubkey_sec1: &edge_kp.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now,
        })
        .unwrap();
    write_pki_files_atomic(
        dir.path(),
        &ca_pem,
        leaf.cert_pem.as_bytes(),
        kp.key_pem.as_bytes(),
    )
    .unwrap();
    let edge_mtls_acceptor = load_pg_tls(&PgTlsSettings {
        mode: PgTlsMode::EdgeMtls,
        cert_file: Some(dir.path().join("tls.crt")),
        key_file: Some(dir.path().join("tls.key")),
        ca_file: Some(dir.path().join("ca.crt")),
    })
    .unwrap()
    .expect("edge_mtls TLS acceptor");
    let direct_acceptor = load_pg_tls(&PgTlsSettings {
        mode: PgTlsMode::Direct,
        cert_file: Some(dir.path().join("tls.crt")),
        key_file: Some(dir.path().join("tls.key")),
        ca_file: None,
    })
    .unwrap()
    .expect("direct TLS acceptor");
    TlsFixture {
        edge_mtls_acceptor,
        direct_acceptor,
        ca_pem,
        edge_cert_pem: edge_leaf.cert_pem.into_bytes(),
        edge_key_pem: edge_kp.key_pem.as_bytes().to_vec(),
        _dir: dir,
    }
}

async fn start_listener(
    tls_mode: PgTlsMode,
    tls_acceptor: Option<TlsAcceptor>,
) -> (
    SocketAddr,
    Arc<CountingRdbBackend>,
    Arc<PreAuthMemoryBudget>,
    watch::Sender<bool>,
    tokio::task::JoinHandle<model::Result<()>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let backend = Arc::new(CountingRdbBackend::new("test-secret"));
    let budget = Arc::new(PreAuthMemoryBudget::new(64 * 1024));
    let iam_verifier = Arc::new(RdsIamVerifier::new("us-east-1", "default", 300, true, None));
    let limits =
        PgWireLimits::new(Duration::from_secs(5)).with_preauth_memory_budget(Arc::clone(&budget));
    let server = PgWireServer::new(
        Arc::clone(&backend) as Arc<dyn RdbPort>,
        iam_verifier,
        "default",
        tls_mode,
        tls_acceptor,
        limits,
    );
    let (stop_tx, stop_rx) = watch::channel(false);
    let handle = tokio::spawn(async move {
        serve_pgwire(listener, server, 8, Duration::from_secs(1), stop_rx).await
    });
    (addr, backend, budget, stop_tx, handle)
}

fn encode_startup_packet(params: &[(&str, &str)]) -> Vec<u8> {
    let mut buf = BytesMut::new();
    buf.put_i32(0);
    buf.put_i32(PG_PROTOCOL_V3);
    for &(k, v) in params {
        buf.put_slice(k.as_bytes());
        buf.put_u8(0);
        buf.put_slice(v.as_bytes());
        buf.put_u8(0);
    }
    buf.put_u8(0);
    let len = i32::try_from(buf.len()).unwrap();
    buf[..4].copy_from_slice(&len.to_be_bytes());
    buf.to_vec()
}

fn encode_ssl_request() -> Vec<u8> {
    let mut buf = BytesMut::with_capacity(8);
    buf.put_i32(8);
    buf.put_i32(PG_SSL_REQUEST);
    buf.to_vec()
}

async fn read_pg_frame<R: AsyncRead + Unpin>(stream: &mut R) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    timeout(Duration::from_secs(2), stream.read_exact(&mut hdr))
        .await
        .expect("frame header timeout")
        .expect("frame header read");
    let tag = hdr[0];
    let len = i32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);
    assert!(len >= 4, "invalid frame length {len}");
    let mut body = vec![0u8; usize::try_from(len - 4).unwrap()];
    timeout(Duration::from_secs(2), stream.read_exact(&mut body))
        .await
        .expect("frame body timeout")
        .expect("frame body read");
    (tag, body)
}

fn parse_error_fields(body: &[u8]) -> Vec<(u8, String)> {
    let mut fields = Vec::new();
    let mut idx = 0;
    while idx < body.len() {
        let code = body[idx];
        idx += 1;
        if code == 0 {
            break;
        }
        let end = body[idx..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(body.len() - idx);
        let value = String::from_utf8_lossy(&body[idx..idx + end]).into_owned();
        fields.push((code, value));
        idx += end + 1;
    }
    fields
}

fn build_edge_tls_connector(fixture: &TlsFixture) -> TlsConnector {
    let mut roots = RootCertStore::empty();
    let ca_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&fixture.ca_pem)
        .collect::<Result<_, _>>()
        .unwrap();
    for cert in ca_certs {
        roots.add(cert).unwrap();
    }
    let client_certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(&fixture.edge_cert_pem)
            .collect::<Result<_, _>>()
            .unwrap();
    let client_key = PrivateKeyDer::from_pem_slice(&fixture.edge_key_pem).unwrap();
    let cfg = ClientConfig::builder()
        .with_root_certificates(roots)
        .with_client_auth_cert(client_certs, client_key)
        .unwrap();
    TlsConnector::from(Arc::new(cfg))
}

#[tokio::test]
async fn edge_mtls_rejects_plaintext_startup_and_admits_authenticated_edge_tls() {
    let fixture = build_tls_fixture();
    let (addr, backend, budget, stop_tx, handle) = start_listener(
        PgTlsMode::EdgeMtls,
        Some(fixture.edge_mtls_acceptor.clone()),
    )
    .await;

    // 1. Plaintext StartupMessage must be rejected before database authentication.
    let mut plain = TcpStream::connect(addr).await.unwrap();
    plain
        .write_all(&encode_startup_packet(&[
            ("user", "scram_user"),
            ("database", "app"),
        ]))
        .await
        .unwrap();
    plain.flush().await.unwrap();

    let (tag, body) = read_pg_frame(&mut plain).await;
    assert_eq!(tag, b'E', "expected ErrorResponse for plaintext startup");
    let fields = parse_error_fields(&body);
    let sqlstate = fields
        .iter()
        .find(|(k, _)| *k == b'C')
        .map(|(_, v)| v.as_str());
    let message = fields
        .iter()
        .find(|(k, _)| *k == b'M')
        .map(|(_, v)| v.as_str())
        .unwrap_or("");
    assert_eq!(sqlstate, Some("28000"));
    assert!(
        message.contains("TLS") && message.contains("edge_mtls"),
        "unexpected error message: {message}"
    );

    let mut trailing = [0u8; 16];
    let n = timeout(Duration::from_secs(2), plain.read(&mut trailing))
        .await
        .expect("close timeout")
        .expect("close read");
    assert_eq!(
        n, 0,
        "server must close connection after rejecting plaintext startup"
    );
    assert_eq!(
        backend.role_lookups(),
        0,
        "plaintext startup in edge_mtls mode must never reach database auth"
    );
    assert_eq!(budget.used(), 0, "pre-auth budget must be released");

    // 2. Authenticated Edge mTLS upgrade on the same listener reaches database auth.
    let mut tls_raw = TcpStream::connect(addr).await.unwrap();
    tls_raw.write_all(&encode_ssl_request()).await.unwrap();
    tls_raw.flush().await.unwrap();
    let mut ack = [0u8; 1];
    timeout(Duration::from_secs(2), tls_raw.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ack, *b"S");

    let connector = build_edge_tls_connector(&fixture);
    let server_name = ServerName::try_from("localhost").unwrap().to_owned();
    let mut tls_stream = connector.connect(server_name, tls_raw).await.unwrap();
    tls_stream
        .write_all(&encode_startup_packet(&[
            ("user", "scram_user"),
            ("database", "app"),
        ]))
        .await
        .unwrap();
    tls_stream.flush().await.unwrap();

    let (auth_tag, _) = read_pg_frame(&mut tls_stream).await;
    assert_eq!(
        auth_tag, b'R',
        "authenticated Edge mTLS session should reach SCRAM auth"
    );
    assert_eq!(backend.role_lookups(), 1);

    drop(tls_stream);
    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn edge_mtls_without_acceptor_fails_closed_on_ssl_request() {
    let (addr, backend, _budget, stop_tx, handle) = start_listener(PgTlsMode::EdgeMtls, None).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(&encode_ssl_request()).await.unwrap();
    stream.flush().await.unwrap();

    let mut ack = [0u8; 1];
    timeout(Duration::from_secs(2), stream.read_exact(&mut ack))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(ack, *b"N");

    // Attempt to send plaintext Startup after SSL refusal; server must have closed.
    let _ = stream
        .write_all(&encode_startup_packet(&[
            ("user", "scram_user"),
            ("database", "app"),
        ]))
        .await;
    let mut buf = [0u8; 16];
    let res = timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .expect("close timeout");
    match res {
        Ok(0) | Err(_) => {}
        Ok(n) => panic!("expected EOF/reset after fail-closed SSL refusal, read {n} bytes"),
    }
    assert_eq!(
        backend.role_lookups(),
        0,
        "edge_mtls without acceptor must never fall back to plaintext database auth"
    );

    let _ = stop_tx.send(true);
    handle.await.unwrap().unwrap();
}

#[tokio::test]
async fn direct_mode_preserves_plaintext_startup_with_and_without_tls_acceptor() {
    let fixture = build_tls_fixture();
    for acceptor in [None, Some(fixture.direct_acceptor.clone())] {
        let (addr, backend, _budget, stop_tx, handle) =
            start_listener(PgTlsMode::Direct, acceptor).await;

        let mut plain = TcpStream::connect(addr).await.unwrap();
        plain
            .write_all(&encode_startup_packet(&[
                ("user", "scram_user"),
                ("database", "app"),
            ]))
            .await
            .unwrap();
        plain.flush().await.unwrap();

        let (tag, _) = read_pg_frame(&mut plain).await;
        assert_eq!(
            tag, b'R',
            "direct mode must continue admitting plaintext startup to database auth"
        );
        assert_eq!(backend.role_lookups(), 1);

        drop(plain);
        let _ = stop_tx.send(true);
        handle.await.unwrap().unwrap();
    }
}
