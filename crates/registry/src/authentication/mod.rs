use gateway_kit::http::{PeerPrincipal, verified_peer};
use http::HeaderMap;
use model::Result;
use std::net::{IpAddr, Ipv4Addr};

/// Direct connection identity of one registry request: the TLS socket address plus the
/// verified cluster mTLS principal attached by the listener (`None` on loopback plaintext test
/// listeners). Authorizers resolve forwarded headers from it only through the forwarded-trust
/// SSOT (`gateway_kit::http::forwarded`), which honors them solely from `PeerRole::Edge`.
#[derive(Clone, Debug)]
pub struct ClientPeer {
    pub ip: IpAddr,
    pub principal: Option<PeerPrincipal>,
}

impl ClientPeer {
    /// Capture the socket `peer` and the listener-verified principal of `request`.
    pub fn from_request<B>(request: &http::Request<B>, peer: Option<IpAddr>) -> Self {
        Self {
            ip: peer.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            principal: verified_peer(request.extensions()).cloned(),
        }
    }
}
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
        peer: &ClientPeer,
        headers: &HeaderMap,
        repository: Option<&str>,
        action: Action,
    ) -> Result<Option<String>>;
    fn challenge(&self, repository: Option<&str>, action: Action) -> String;

    /// Cheap fail-closed admission check for an AWS ECR JSON 1.1 request before its body is
    /// buffered. Signature-bound authorizers verify the full request in [`Self::authorize_ecr`].
    async fn admit_ecr(&self, peer: &ClientPeer, headers: &HeaderMap) -> Result<bool> {
        Ok(self
            .authorize(peer, headers, None, Action::Discover)
            .await?
            .is_some())
    }

    /// Authorize one AWS ECR JSON 1.1 operation over its fully buffered (signed) body.
    /// `Ok(None)` means unauthenticated; `Err` means authenticated but denied.
    async fn authorize_ecr(
        &self,
        peer: &ClientPeer,
        headers: &HeaderMap,
        request: &EcrAuthzRequest<'_>,
    ) -> Result<Option<EcrGrant>> {
        let mut principal = None;
        if request.repositories.is_empty() {
            principal = self.authorize(peer, headers, None, request.action).await?;
        }
        for repo in request.repositories {
            principal = self
                .authorize(peer, headers, Some(repo), request.action)
                .await?;
            if principal.is_none() {
                return Ok(None);
            }
        }
        Ok(principal.map(|principal| EcrGrant {
            principal,
            account: DEFAULT_ECR_ACCOUNT.to_owned(),
        }))
    }
}

/// Default ECR registry account (AWS root alias) when the authorizer has no namespace scope.
pub const DEFAULT_ECR_ACCOUNT: &str = "000000000000";

/// One AWS ECR JSON 1.1 operation to authorize: its wire name (e.g. `"PutImage"`), the
/// equivalent OCI [`Action`], targeted repositories (empty = account/catalog scope), and
/// the fully buffered request body (covered by SigV4 payload signing).
#[derive(Clone, Copy, Debug)]
pub struct EcrAuthzRequest<'a> {
    pub operation: &'a str,
    pub action: Action,
    pub repositories: &'a [&'a str],
    pub body: &'a [u8],
}

/// Authorized ECR caller: stable principal plus the registry account/namespace used for
/// `registryId` and repository ARNs in wire responses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EcrGrant {
    pub principal: String,
    pub account: String,
}
