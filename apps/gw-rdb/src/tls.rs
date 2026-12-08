//! Optional server-side TLS / Edge mTLS acceptor for `:5432` PostgreSQL `SSLRequest` upgrades.
//!
//! Supports two explicit modes via [`PgTlsMode`]:
//! - [`PgTlsMode::Direct`]: standard server-authenticated TLS (cert + key, no client cert).
//! - [`PgTlsMode::EdgeMtls`]: cluster mTLS authenticating connecting `gamja-edge` peers via the
//!   cluster CA and enforcing [`pki::PeerRole::Edge`] during the TLS handshake.

use crate::config::{PgTlsMode, PgTlsSettings};
use model::{Error, Result, fs::read_bounded};
use pki::{PeerRole, extract_peer_principal};
use rustls::{
    CertificateError, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme,
    client::danger::HandshakeSignatureValid,
    pki_types::{CertificateDer, PrivateKeyDer, UnixTime, pem::PemObject},
    server::{
        WebPkiClientVerifier,
        danger::{ClientCertVerified, ClientCertVerifier},
    },
};
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

const MAX_PEM_BYTES: usize = 256 * 1024;

/// Cluster mTLS client certificate verifier enforcing both CA trust and [`PeerRole::Edge`].
#[derive(Debug)]
struct EdgeClientCertVerifier {
    inner: Arc<dyn ClientCertVerifier>,
}

impl EdgeClientCertVerifier {
    fn new(client_ca_pem: &[u8]) -> Result<Self> {
        let roots = pki::tls::parse_root_cert_store(client_ca_pem)?;
        let inner = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            pki::tls::ring_crypto_provider(),
        )
        .build()
        .map_err(|_| Error::InvalidArgument("invalid PostgreSQL mTLS client CA bundle".into()))?;
        Ok(Self { inner })
    }
}

impl ClientCertVerifier for EdgeClientCertVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let principal = extract_peer_principal(end_entity.as_ref()).map_err(|_| {
            rustls::Error::InvalidCertificate(CertificateError::ApplicationVerificationFailure)
        })?;
        if principal.role != PeerRole::Edge {
            return Err(rustls::Error::InvalidCertificate(
                CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

fn parse_server_identity(
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    let certs = pki::tls::parse_cert_chain(cert_pem)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem)
        .map_err(|_| Error::InvalidArgument("invalid PostgreSQL TLS private key PEM".into()))?;
    Ok((certs, key))
}

/// Build a direct server-side [`TlsAcceptor`] from PEM server certificate chain and private key
/// without requiring client certificates.
pub fn build_pg_tls_acceptor(cert_pem: &[u8], key_pem: &[u8]) -> Result<TlsAcceptor> {
    let (certs, key) = parse_server_identity(cert_pem, key_pem)?;
    let cfg = ServerConfig::builder_with_provider(pki::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::InvalidArgument("failed to configure PostgreSQL TLS versions".into()))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| Error::InvalidArgument("PostgreSQL TLS cert/key mismatch".into()))?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Build a cluster mTLS [`TlsAcceptor`] from PEM server certificate chain, private key,
/// and cluster CA bundle, authenticating connecting peers as [`PeerRole::Edge`].
pub fn build_pg_edge_mtls_acceptor(
    cert_pem: &[u8],
    key_pem: &[u8],
    client_ca_pem: &[u8],
) -> Result<TlsAcceptor> {
    let (certs, key) = parse_server_identity(cert_pem, key_pem)?;
    let verifier = Arc::new(EdgeClientCertVerifier::new(client_ca_pem)?);
    let cfg = ServerConfig::builder_with_provider(pki::tls::ring_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|_| Error::InvalidArgument("failed to configure PostgreSQL TLS versions".into()))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .map_err(|_| Error::InvalidArgument("PostgreSQL TLS cert/key mismatch".into()))?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Load an optional PostgreSQL [`TlsAcceptor`] from configured file paths according to
/// [`PgTlsSettings::mode`].
pub fn load_pg_tls(settings: &PgTlsSettings) -> Result<Option<TlsAcceptor>> {
    settings.validate()?;
    match settings.mode {
        PgTlsMode::Direct => {
            let (Some(cert_path), Some(key_path)) = (&settings.cert_file, &settings.key_file)
            else {
                return Ok(None);
            };
            let cert = read_bounded(cert_path, MAX_PEM_BYTES)?;
            let key = read_bounded(key_path, MAX_PEM_BYTES)?;
            build_pg_tls_acceptor(&cert, &key).map(Some)
        }
        PgTlsMode::EdgeMtls => {
            let (Some(cert_path), Some(key_path), Some(ca_path)) =
                (&settings.cert_file, &settings.key_file, &settings.ca_file)
            else {
                return Err(Error::InvalidArgument(
                    "pg_tls.mode = \"edge_mtls\" requires pg_tls.cert_file, pg_tls.key_file, and pg_tls.ca_file"
                        .into(),
                ));
            };
            let cert = read_bounded(cert_path, MAX_PEM_BYTES)?;
            let key = read_bounded(key_path, MAX_PEM_BYTES)?;
            let ca = read_bounded(ca_path, MAX_PEM_BYTES)?;
            build_pg_edge_mtls_acceptor(&cert, &key, &ca).map(Some)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pki::{CaAuthority, LEAF_CERT_TTL_SECS, LeafCertSpec, generate_keypair_and_pop};
    use rustls::ClientConfig;
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio_rustls::TlsConnector;

    fn sign_role(ca: &CaAuthority, now: u64, serial: u64, role: PeerRole) -> (Vec<u8>, Vec<u8>) {
        let kp = generate_keypair_and_pop(|pk| pk.to_vec()).expect("keypair");
        let leaf = ca
            .sign_leaf(&LeafCertSpec {
                serial,
                role,
                node_id: "test-node",
                dns_names: &["localhost".into()],
                ip_addrs: &["127.0.0.1".parse().expect("ip")],
                pubkey_sec1: &kp.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now,
            })
            .expect("sign leaf");
        (leaf.cert_pem.into_bytes(), kp.key_pem.as_bytes().to_vec())
    }

    async fn handshake_with_client(
        acceptor: TlsAcceptor,
        client_cfg: Arc<ClientConfig>,
    ) -> std::result::Result<(), String> {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (stream, _) = streaming::net::accept_resilient(&listener).await;
            let mut tls = acceptor.accept(stream).await.map_err(|e| e.to_string())?;
            let mut buf = [0u8; 4];
            tls.read_exact(&mut buf).await.map_err(|e| e.to_string())?;
            tls.write_all(&buf).await.map_err(|e| e.to_string())?;
            tls.flush().await.map_err(|e| e.to_string())?;
            Ok::<(), String>(())
        });
        let raw = TcpStream::connect(addr).await.expect("connect");
        let mut client = TlsConnector::from(client_cfg)
            .connect(ServerName::try_from("localhost").expect("sni"), raw)
            .await
            .map_err(|e| e.to_string())?;
        client.write_all(b"ping").await.map_err(|e| e.to_string())?;
        client.flush().await.map_err(|e| e.to_string())?;
        let mut resp = [0u8; 4];
        client
            .read_exact(&mut resp)
            .await
            .map_err(|e| e.to_string())?;
        assert_eq!(&resp, b"ping");
        srv.await.expect("join")
    }

    #[tokio::test]
    async fn pg_tls_direct_mode_succeeds_without_ca_and_accepts_direct_clients() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now = model::time::now_secs();
        let (_, ca) = CaAuthority::generate("pg-direct-ca", now).expect("ca");
        let ca_pem = ca.cert_pem().as_bytes().to_vec();
        let (srv_cert, srv_key) = sign_role(&ca, now, 1, PeerRole::GatewayRdb);
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        let ca_path = dir.path().join("ca.crt");
        model::fs::atomic_write(&cert_path, &srv_cert, None).expect("write cert");
        model::fs::atomic_write(&key_path, &srv_key, None).expect("write key");
        model::fs::atomic_write(&ca_path, &ca_pem, None).expect("write ca");

        // Direct mode with cert+key and no CA succeeds and accepts direct TLS clients.
        let acceptor = load_pg_tls(&PgTlsSettings {
            mode: PgTlsMode::Direct,
            cert_file: Some(cert_path.clone()),
            key_file: Some(key_path.clone()),
            ca_file: None,
        })
        .expect("direct tls load")
        .expect("direct tls acceptor");
        let roots = pki::tls::parse_root_cert_store(&ca_pem).expect("roots");
        let direct_cfg = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_no_client_auth();
        handshake_with_client(acceptor, Arc::new(direct_cfg))
            .await
            .expect("direct TLS client without client cert must be accepted");

        // Direct mode with ca_file set fails closed to prevent silent mTLS misconfiguration.
        assert!(
            load_pg_tls(&PgTlsSettings {
                mode: PgTlsMode::Direct,
                cert_file: Some(cert_path),
                key_file: Some(key_path),
                ca_file: Some(ca_path),
            })
            .is_err(),
            "direct mode must reject ca_file"
        );
    }

    #[tokio::test]
    async fn pg_tls_edge_mtls_fails_closed_without_ca_and_enforces_edge_role() {
        let dir = tempfile::tempdir().expect("tempdir");
        let now = model::time::now_secs();
        let (_, ca) = CaAuthority::generate("pg-mtls-ca", now).expect("ca");
        let ca_pem = ca.cert_pem().as_bytes().to_vec();
        let (srv_cert, srv_key) = sign_role(&ca, now, 1, PeerRole::GatewayRdb);
        let (edge_cert, edge_key) = sign_role(&ca, now, 2, PeerRole::Edge);
        let (wrong_cert, wrong_key) = sign_role(&ca, now, 3, PeerRole::GatewayRdb);
        let cert_path = dir.path().join("tls.crt");
        let key_path = dir.path().join("tls.key");
        let ca_path = dir.path().join("ca.crt");
        model::fs::atomic_write(&cert_path, &srv_cert, None).expect("write cert");
        model::fs::atomic_write(&key_path, &srv_key, None).expect("write key");
        model::fs::atomic_write(&ca_path, &ca_pem, None).expect("write ca");

        // Edge mTLS without client CA fails closed.
        assert!(
            load_pg_tls(&PgTlsSettings {
                mode: PgTlsMode::EdgeMtls,
                cert_file: Some(cert_path.clone()),
                key_file: Some(key_path.clone()),
                ca_file: None,
            })
            .is_err(),
            "edge_mtls mode must fail closed without ca_file"
        );

        let acceptor = load_pg_tls(&PgTlsSettings {
            mode: PgTlsMode::EdgeMtls,
            cert_file: Some(cert_path),
            key_file: Some(key_path),
            ca_file: Some(ca_path),
        })
        .expect("pg mtls load")
        .expect("pg mtls acceptor");
        let roots = pki::tls::parse_root_cert_store(&ca_pem).expect("roots");

        // 1. PeerRole::Edge client certificate succeeds.
        let edge_cfg = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots.clone())
            .with_client_auth_cert(
                pki::tls::parse_cert_chain(&edge_cert).expect("edge cert"),
                PrivateKeyDer::from_pem_slice(&edge_key).expect("edge key"),
            )
            .expect("edge client cfg");
        handshake_with_client(acceptor.clone(), Arc::new(edge_cfg))
            .await
            .expect("PeerRole::Edge must be accepted");

        // 2. Missing client certificate is rejected.
        let no_auth_cfg = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        assert!(
            handshake_with_client(acceptor.clone(), Arc::new(no_auth_cfg))
                .await
                .is_err(),
            "missing client certificate must be rejected"
        );

        // 3. Valid cluster CA cert with wrong PeerRole is rejected.
        let wrong_role_cfg = ClientConfig::builder_with_provider(pki::tls::ring_crypto_provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_root_certificates(roots)
            .with_client_auth_cert(
                pki::tls::parse_cert_chain(&wrong_cert).expect("wrong cert"),
                PrivateKeyDer::from_pem_slice(&wrong_key).expect("wrong key"),
            )
            .expect("wrong client cfg");
        assert!(
            handshake_with_client(acceptor, Arc::new(wrong_role_cfg))
                .await
                .is_err(),
            "non-Edge peer role must be rejected"
        );
    }
}
