use http::HeaderMap;
use model::Result;
use std::net::IpAddr;
/// Discover is authentication/ping, distinct from repository/catalog enumeration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Discover,
    Pull,
    Push,
    Delete,
    Catalog,
}
/// Asynchronous OCI Distribution v2 request authorizer and `WWW-Authenticate` challenger.
///
/// Evaluates client IP, HTTP headers, target repository, and [`Action`] fail-closed
/// (`Ok(None)` denies without any implicit anonymous fallback) and formats RFC 7235
/// challenge headers via [`Authorizer::challenge`].
#[async_trait::async_trait]
pub trait Authorizer: Send + Sync {
    /// Return a stable principal (1..=256 UTF8 bytes) or None to deny. No implicit anonymous grant.
    async fn authorize(
        &self,
        peer: IpAddr,
        headers: &HeaderMap,
        repository: Option<&str>,
        action: Action,
    ) -> Result<Option<String>>;
    fn challenge(&self, repository: Option<&str>, action: Action) -> String;
}
