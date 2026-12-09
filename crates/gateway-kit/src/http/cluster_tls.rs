//! Hot-reloadable cluster mTLS acceptor slot and fail-closed API listener dispatch shared by
//! `gateway-kit`-served API gateways (`h2` + `http/1.1` with bounded [`super::Http2Tuning`]).

use super::server::{HttpServerConfig, serve_http, serve_http_mtls};
use arc_swap::{ArcSwap, ArcSwapOption};
use bytes::Bytes;
use http::{Request, Response};
use hyper::body::{Body, Incoming};
use model::Result;
use pki::tls::ClusterHttpTls;
use std::{future::Future, net::SocketAddr, sync::Arc};
use tokio::{net::TcpListener, sync::watch};
use transport::{BootstrapHandle, TlsReloadCallback};

/// Hot-reloadable cluster mTLS material: the `h2` + `http/1.1` listener acceptor and the
/// matching outbound peer connector, swapped together on every leaf rotation.
pub type ClusterTlsSlot = Arc<ArcSwap<ClusterHttpTls>>;

/// Rotation target that rebuilds the [`ClusterTlsSlot`] whenever `transport` bootstrap renews
/// the gateway's cluster leaf certificate.
#[derive(Clone, Default)]
pub struct ClusterTlsReloader {
    target: Arc<ArcSwapOption<ArcSwap<ClusterHttpTls>>>,
}

impl ClusterTlsReloader {
    /// Create an empty reloader; rotations before [`Self::install`] are picked up by `install`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Bootstrap rotation callback swapping a freshly built acceptor + connector pair.
    pub fn callback(&self) -> TlsReloadCallback {
        let target = Arc::clone(&self.target);
        Arc::new(move |cert_pem, key_pem, ca_pem| {
            let next = pki::tls::cluster_http_mtls(cert_pem, key_pem, ca_pem)?;
            if let Some(slot) = target.load().as_ref() {
                slot.store(Arc::new(next));
            }
            Ok(())
        })
    }

    /// Build the live slot from the bootstrap PKI material, or `None` when the active bootstrap
    /// mode carries no cluster PKI (plaintext listeners then fail closed on non-loopback binds).
    pub fn install(&self, handle: &BootstrapHandle) -> Result<Option<ClusterTlsSlot>> {
        let Some(mat) = handle.pki() else {
            return Ok(None);
        };
        self.install_material(&mat.cert_pem, &mat.key_pem, &mat.ca_pem)
            .map(Some)
    }

    /// Build and publish the live slot from one enrolled leaf generation (PEM bytes).
    pub fn install_material(
        &self,
        cert_pem: &[u8],
        key_pem: &[u8],
        ca_pem: &[u8],
    ) -> Result<ClusterTlsSlot> {
        let tls = pki::tls::cluster_http_mtls(cert_pem, key_pem, ca_pem)?;
        let slot = Arc::new(ArcSwap::from_pointee(tls));
        self.target.store(Some(Arc::clone(&slot)));
        Ok(slot)
    }
}

/// Verified mTLS client identity attached to every request served by [`serve_api_http`] over
/// cluster mTLS (absent on loopback plaintext test listeners). Only the listener inserts it.
#[derive(Clone, Debug)]
pub struct VerifiedPeer(pub pki::PeerPrincipal);

/// The verified mTLS peer principal of a request served by [`serve_api_http`], if any.
pub fn verified_peer(extensions: &http::Extensions) -> Option<&pki::PeerPrincipal> {
    extensions.get::<VerifiedPeer>().map(|p| &p.0)
}

/// Serve an API gateway listener: cluster mTLS ([`serve_http_mtls`]) with the fail-closed
/// `config.allowed_roles` allowlist when `tls` is present, otherwise plaintext [`serve_http`]
/// that always rejects non-loopback binds (in-process tests only).
pub async fn serve_api_http<H, Fut, B>(
    listener: TcpListener,
    tls: Option<ClusterTlsSlot>,
    config: HttpServerConfig,
    stopping: watch::Receiver<bool>,
    handler: H,
) -> Result<()>
where
    H: Fn(Request<Incoming>, Option<SocketAddr>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    match tls {
        Some(tls) => {
            serve_http_mtls(
                listener,
                tls,
                config,
                stopping,
                move |mut req: Request<Incoming>, principal, peer| {
                    req.extensions_mut().insert(VerifiedPeer(principal));
                    handler(req, Some(peer))
                },
            )
            .await
        }
        None => {
            let config = config.with_require_tls_on_non_loopback(true);
            serve_http(listener, config, stopping, handler).await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Full;
    use std::time::Duration;

    /// Without cluster mTLS the API listener fails closed on non-loopback binds even when the
    /// caller config opted out of the loopback guard.
    #[tokio::test]
    async fn serve_api_http_without_tls_fails_closed_on_non_loopback() {
        let listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
        let (_tx, rx) = watch::channel(false);
        let cfg = HttpServerConfig::api(4, Duration::from_secs(1), Duration::from_secs(1))
            .with_require_tls_on_non_loopback(false);
        let err = serve_api_http(listener, None, cfg, rx, |_req, _peer| async {
            Response::new(Full::new(Bytes::new()))
        })
        .await
        .unwrap_err();
        assert_eq!(err.kind(), model::ErrorKind::InvalidArgument);
    }
}
