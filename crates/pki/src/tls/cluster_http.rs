//! Paired cluster HTTP mTLS server acceptor + client connector built once from the same
//! rotated leaf certificate, private key and cluster CA bundle, so a single hot-reload slot
//! drives both the listener and outbound peer connections.

use super::{
    ALPN_H2, ALPN_HTTP11, invalid, mtls_client_config, parse_cert_chain, parse_root_cert_store,
    ring_crypto_provider, server_http_mtls_config,
};
use model::Result;
use rustls::{
    ClientConfig,
    pki_types::{PrivateKeyDer, pem::PemObject},
};
use std::sync::Arc;
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// Cluster HTTP mTLS material for one leaf generation: the `h2` + `http/1.1` listener
/// acceptor and the matching client connector presenting the same leaf.
#[derive(Clone)]
pub struct ClusterHttpTls {
    /// Listener acceptor requiring a cluster-CA-signed client certificate.
    pub acceptor: TlsAcceptor,
    /// Outbound connector presenting the same leaf and verifying peers against the cluster CA.
    pub connector: TlsConnector,
}

/// Build a strict mTLS [`ClientConfig`] for cluster HTTP peers: presents `certificate`/`key`,
/// trusts only `cluster_ca`, verifies the peer DNS/IP SAN against the dialed server name
/// (WebPKI), and offers `h2` preferred with `http/1.1` fallback.
pub fn client_http_mtls_config(
    certificate: &[u8],
    key: &[u8],
    cluster_ca: &[u8],
) -> Result<Arc<ClientConfig>> {
    let roots = Arc::new(parse_root_cert_store(cluster_ca)?);
    let chain = parse_cert_chain(certificate)?;
    let key = PrivateKeyDer::from_pem_slice(key).map_err(|_| invalid())?;
    mtls_client_config(
        ring_crypto_provider(),
        roots,
        chain,
        key,
        vec![ALPN_H2.to_vec(), ALPN_HTTP11.to_vec()],
        false,
    )
}

/// Build the paired [`ClusterHttpTls`] acceptor + connector from one leaf generation.
pub fn cluster_http_mtls(
    certificate: &[u8],
    key: &[u8],
    cluster_ca: &[u8],
) -> Result<ClusterHttpTls> {
    let server = server_http_mtls_config(certificate, key, cluster_ca)?;
    let client = client_http_mtls_config(certificate, key, cluster_ca)?;
    Ok(ClusterHttpTls {
        acceptor: TlsAcceptor::from(server),
        connector: TlsConnector::from(client),
    })
}
