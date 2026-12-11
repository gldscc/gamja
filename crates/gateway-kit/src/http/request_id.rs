//! Single Request-ID extractor and structured log span wrapper for all stateless gateways (#1489).
//!
//! Trusts `x-gamja-request-id` ONLY when the connection carries a cryptographically verified
//! `PeerRole::Edge` mTLS client certificate (`VerifiedPeer` in `parts.extensions`) and the header
//! is a single strict 26-char Crockford Base32 ULID. In direct mode (plaintext loopback or any
//! non-Edge mTLS peer), or when the header is missing/malformed/duplicated, a fresh [`RequestId`]
//! is minted locally so client-supplied headers are never trusted.

use contracts::{RequestId, RequestIdError, headers};
use http::request::Parts;
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

/// Extract the canonical [`RequestId`] for an incoming gateway HTTP request.
///
/// - Verified `PeerRole::Edge` mTLS hop + single valid `x-gamja-request-id`: returns the edge ID.
/// - Direct mode (no verified edge peer) or missing/invalid/duplicated header: mints a fresh ID.
pub fn request_id(parts: &Parts) -> Result<RequestId, RequestIdError> {
    extract_or_mint(parts, RequestId::try_new).inspect_err(|_| {
        model::log::error("gateway", "request ID entropy unavailable", &[]);
    })
}

fn extract_or_mint(
    parts: &Parts,
    mint: impl FnOnce() -> Result<RequestId, RequestIdError>,
) -> Result<RequestId, RequestIdError> {
    if is_verified_edge_peer(parts) {
        let mut values = parts.headers.get_all(headers::REQUEST_ID).iter();
        if let Some(first) = values.next()
            && values.next().is_none()
            && let Ok(raw) = first.to_str()
            && let Ok(parsed) = RequestId::parse_strict(raw)
        {
            return Ok(parsed);
        }
    }
    mint()
}

/// Reject admission if no canonical ID could be minted. There is no ID to echo in this
/// exceptional response; in particular, never issue a sentinel or duplicate correlation key.
pub fn request_id_unavailable_response<B: Default>() -> http::Response<B> {
    let mut response = http::Response::new(B::default());
    *response.status_mut() = http::StatusCode::SERVICE_UNAVAILABLE;
    response
}

#[cfg(feature = "http-mtls")]
fn is_verified_edge_peer(parts: &Parts) -> bool {
    super::cluster_tls::verified_peer(&parts.extensions)
        .is_some_and(|peer| peer.role == pki::PeerRole::Edge)
}

#[cfg(not(feature = "http-mtls"))]
fn is_verified_edge_peer(_parts: &Parts) -> bool {
    false
}

/// Future wrapper that enters [`model::log::with_request_id`] on every poll, keeping the active
/// `request_id` bound to the structured log span across `.await` points and Tokio thread switches.
pub struct RequestIdSpan<F> {
    request_id: String,
    fut: Pin<Box<F>>,
}

impl<F: Future> Future for RequestIdSpan<F> {
    type Output = F::Output;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        model::log::with_request_id(&this.request_id, || this.fut.as_mut().poll(cx))
    }
}

/// Bind `id` to the active structured log span for the entire lifetime of `fut`.
pub fn with_request_id_span<F: Future>(id: RequestId, fut: F) -> RequestIdSpan<F> {
    RequestIdSpan {
        request_id: id.to_string(),
        fut: Box::pin(fut),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderValue, Request};

    #[test]
    fn direct_mode_never_trusts_client_request_id_header() {
        let client_id = RequestId::try_new().unwrap();
        let req = Request::builder()
            .header(headers::REQUEST_ID, client_id.to_string())
            .body(())
            .unwrap();
        let (parts, _) = req.into_parts();
        let extracted = request_id(&parts).unwrap();
        assert_ne!(extracted, client_id);
        assert_eq!(extracted.to_string().len(), contracts::ULID_STR_LEN);
    }

    #[test]
    fn minting_failure_rejects_admission_without_a_synthetic_id() {
        let (parts, _) = Request::new(()).into_parts();
        assert_eq!(
            extract_or_mint(&parts, || Err(RequestIdError::EntropyUnavailable)),
            Err(RequestIdError::EntropyUnavailable)
        );
        let response = request_id_unavailable_response::<http_body_util::Full<bytes::Bytes>>();
        assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(!response.headers().contains_key(headers::REQUEST_ID));
        assert!(!response.headers().contains_key(headers::amz::REQUEST_ID));
    }

    #[cfg(feature = "http-mtls")]
    #[test]
    fn verified_edge_peer_header_is_trusted_when_strictly_valid() {
        use crate::http::VerifiedPeer;
        use pki::{PeerPrincipal, PeerRole};

        let edge_id = RequestId::try_new().unwrap();
        let mut req = Request::builder()
            .header(headers::REQUEST_ID, edge_id.to_string())
            .body(())
            .unwrap();
        req.extensions_mut().insert(VerifiedPeer(PeerPrincipal {
            fingerprint: [0x22; 16],
            role: PeerRole::Edge,
            node_id: "edge-1".into(),
        }));
        let (parts, _) = req.into_parts();
        assert_eq!(request_id(&parts).unwrap(), edge_id);
        assert_eq!(
            extract_or_mint(&parts, || Err(RequestIdError::EntropyUnavailable)),
            Ok(edge_id)
        );

        // Non-Edge mTLS peer (e.g. GatewayFunction) cannot spoof x-gamja-request-id.
        let mut fn_req = Request::builder()
            .header(headers::REQUEST_ID, edge_id.to_string())
            .body(())
            .unwrap();
        fn_req.extensions_mut().insert(VerifiedPeer(PeerPrincipal {
            fingerprint: [0x33; 16],
            role: PeerRole::GatewayFunction,
            node_id: "fn-1".into(),
        }));
        let (fn_parts, _) = fn_req.into_parts();
        assert_ne!(request_id(&fn_parts).unwrap(), edge_id);

        // Malformed or duplicated edge header falls back to a freshly minted RequestId.
        let mut bad_req = Request::builder()
            .header(headers::REQUEST_ID, "not-a-ulid")
            .body(())
            .unwrap();
        bad_req.extensions_mut().insert(VerifiedPeer(PeerPrincipal {
            fingerprint: [0x22; 16],
            role: PeerRole::Edge,
            node_id: "edge-1".into(),
        }));
        let (bad_parts, _) = bad_req.into_parts();
        let minted = request_id(&bad_parts).unwrap();
        assert_ne!(minted.to_string(), "not-a-ulid");

        let mut dup_req = Request::builder().body(()).unwrap();
        dup_req.headers_mut().append(
            headers::REQUEST_ID,
            HeaderValue::from_str(&edge_id.to_string()).unwrap(),
        );
        dup_req.headers_mut().append(
            headers::REQUEST_ID,
            HeaderValue::from_str(&RequestId::try_new().unwrap().to_string()).unwrap(),
        );
        dup_req.extensions_mut().insert(VerifiedPeer(PeerPrincipal {
            fingerprint: [0x22; 16],
            role: PeerRole::Edge,
            node_id: "edge-1".into(),
        }));
        let (dup_parts, _) = dup_req.into_parts();
        assert_ne!(request_id(&dup_parts).unwrap(), edge_id);
    }

    #[test]
    fn blocking_authorization_span_restores_previous_context_on_error() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let id = RequestId::try_new().unwrap();
        let expected = id.to_string();
        runtime.block_on(async {
            tokio::task::spawn_blocking(move || {
                assert_eq!(model::log::current_request_id(), None);
                model::log::with_request_id("previous", || {
                    let result = crate::with_blocking_request_id(Some(id), || {
                        assert_eq!(
                            model::log::current_request_id().as_deref(),
                            Some(expected.as_str())
                        );
                        Err::<(), _>("authorization denied")
                    });
                    assert_eq!(result, Err("authorization denied"));
                    assert_eq!(
                        model::log::current_request_id().as_deref(),
                        Some("previous")
                    );
                });
                assert_eq!(model::log::current_request_id(), None);
            })
            .await
            .unwrap();
            tokio::task::spawn_blocking(|| {
                assert_eq!(model::log::current_request_id(), None);
            })
            .await
            .unwrap();
        });
    }

    #[tokio::test]
    async fn with_request_id_span_binds_current_log_span_across_awaits() {
        let id = RequestId::try_new().unwrap();
        let expected = id.to_string();
        assert_eq!(model::log::current_request_id(), None);
        let observed = with_request_id_span(id, async {
            let before = model::log::current_request_id();
            tokio::task::yield_now().await;
            let after = model::log::current_request_id();
            (before, after)
        })
        .await;
        assert_eq!(observed.0.as_deref(), Some(expected.as_str()));
        assert_eq!(observed.1.as_deref(), Some(expected.as_str()));
        assert_eq!(model::log::current_request_id(), None);
    }
}
