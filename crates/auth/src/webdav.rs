//! Authenticated WebDAV service port; protocol implementation owns no login or policy decisions.
pub(crate) mod credentials;
use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use hyper::{Request, Response, body::Incoming};
use model::Result;
use std::{future::Future, pin::Pin, sync::Arc};
pub type Reply = Response<UnsyncBoxBody<Bytes, std::io::Error>>;
pub type Work = Pin<Box<dyn Future<Output = Result<Reply>> + Send>>;
/// Scoped authorization predicate evaluated by WebDAV protocol handlers against a share path.
///
/// The authentication authority owns all session and policy evaluation and supplies an
/// immutable [`Permissions`] handle inside [`Context`] so protocol handlers remain
/// policy-agnostic.
pub trait Permissions: Send + Sync {
    fn allows(&self, share: &str, path: &str, action: &str) -> bool;
    fn subtree(&self, share: &str, path: &str, actions: &[&str]) -> bool;
}
pub struct Context {
    pub owner: String,
    pub origin: String,
    pub permissions: Arc<dyn Permissions>,
    pub admission: tokio::sync::OwnedSemaphorePermit,
}
/// Authenticated WebDAV HTTP handler port invoked after the authority completes
/// authentication, authorization scoping, and concurrency admission.
///
/// Implementations process a single HTTP request with the pre-authorized [`Context`] and
/// support bounded graceful drain via [`Service::quiesce`].
pub trait Service: Send + Sync {
    fn handle(&self, request: Request<Incoming>, context: Context) -> Work;
    fn quiesce(
        &self,
        timeout: std::time::Duration,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + '_>>;
}
