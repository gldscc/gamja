//! Cluster HTTP peer TLS authority: one leaf generation is parsed once into
//! [`ClusterPeerMaterial`] (leaf chain, key, cluster CA list) plus the fixed
//! [`CLUSTER_HTTP_PEER_POLICY`] (ALPN list and verification policy). The paired listener
//! acceptor, the `ClusterHttpClient` connector and the edge's Pingora upstream peers are all
//! derived from that single material/policy, so a single hot-reload slot drives every cluster
//! HTTP hop.

use super::{
    ALPN_H2, ALPN_HTTP11, invalid, mtls_client_config, parse_cert_chain, ring_crypto_provider,
    server_http_mtls_config,
};
use model::Result;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// ALPN offer and server-certificate verification policy for cluster HTTP peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterPeerPolicy {
    /// ALPN identifiers offered in preference order.
    pub alpn: &'static [&'static [u8]],
    /// Verify the peer chain against the cluster CA.
    pub verify_cert: bool,
    /// Verify the peer DNS/IP SAN against the dialed server name.
    pub verify_hostname: bool,
}

/// The only cluster HTTP peer policy: `h2` preferred, `http/1.1` fallback, full verification.
pub const CLUSTER_HTTP_PEER_POLICY: ClusterPeerPolicy = ClusterPeerPolicy {
    alpn: &[ALPN_H2, ALPN_HTTP11],
    verify_cert: true,
    verify_hostname: true,
};

/// One parsed leaf generation shared (as `Arc`) by every cluster HTTP client of the process.
#[derive(Debug)]
pub struct ClusterPeerMaterial {
    /// Leaf certificate followed by any intermediates (DER).
    pub cert_chain: Vec<CertificateDer<'static>>,
    /// Leaf private key (DER).
    pub key: PrivateKeyDer<'static>,
    /// Cluster CA certificates trusted for peers (DER).
    pub ca: Vec<CertificateDer<'static>>,
    /// Policy every consumer must apply with this material.
    pub policy: ClusterPeerPolicy,
}

impl ClusterPeerMaterial {
    /// Parse one leaf generation from PEM (fails closed on empty or malformed input).
    pub fn from_pem(certificate: &[u8], key: &[u8], cluster_ca: &[u8]) -> Result<Self> {
        Ok(Self {
            cert_chain: parse_cert_chain(certificate)?,
            key: PrivateKeyDer::from_pem_slice(key).map_err(|_| invalid())?,
            ca: parse_cert_chain(cluster_ca)?,
            policy: CLUSTER_HTTP_PEER_POLICY,
        })
    }

    /// Strict mTLS [`ClientConfig`] built from this material and its policy.
    pub fn client_config(&self) -> Result<Arc<ClientConfig>> {
        let mut roots = RootCertStore::empty();
        for ca in &self.ca {
            roots.add(ca.clone()).map_err(|_| invalid())?;
        }
        mtls_client_config(
            ring_crypto_provider(),
            Arc::new(roots),
            self.cert_chain.clone(),
            self.key.clone_key(),
            self.policy.alpn.iter().map(|p| p.to_vec()).collect(),
            false,
        )
    }
}

/// Cluster HTTP mTLS material for one leaf generation: the `h2` + `http/1.1` listener
/// acceptor, the matching client connector, and the parsed material/policy they came from.
#[derive(Clone)]
pub struct ClusterHttpTls {
    /// Listener acceptor requiring a cluster-CA-signed client certificate.
    pub acceptor: TlsAcceptor,
    /// Outbound connector presenting the same leaf and verifying peers against the cluster CA.
    pub connector: TlsConnector,
    /// Parsed leaf/CA material and policy for consumers that build their own TLS session
    /// (Pingora upstream peers).
    pub material: Arc<ClusterPeerMaterial>,
    /// Process-unique, strictly increasing build generation. Pooled upstream connections keyed
    /// by it (Pingora `HttpPeer::group_key`) are never reused across a leaf rotation.
    pub generation: u64,
}

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

/// Build a strict mTLS [`ClientConfig`] for cluster HTTP peers (see [`ClusterPeerMaterial`]).
pub fn client_http_mtls_config(
    certificate: &[u8],
    key: &[u8],
    cluster_ca: &[u8],
) -> Result<Arc<ClientConfig>> {
    ClusterPeerMaterial::from_pem(certificate, key, cluster_ca)?.client_config()
}

/// Build the paired [`ClusterHttpTls`] acceptor + connector from one leaf generation.
pub fn cluster_http_mtls(
    certificate: &[u8],
    key: &[u8],
    cluster_ca: &[u8],
) -> Result<ClusterHttpTls> {
    let material = Arc::new(ClusterPeerMaterial::from_pem(certificate, key, cluster_ca)?);
    let server = server_http_mtls_config(certificate, key, cluster_ca)?;
    let client = material.client_config()?;
    Ok(ClusterHttpTls {
        acceptor: TlsAcceptor::from(server),
        connector: TlsConnector::from(client),
        material,
        generation: NEXT_GENERATION.fetch_add(1, Ordering::Relaxed),
    })
}
