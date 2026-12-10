//! Forwarded-header trust SSOT for every edge-fronted cluster mTLS gateway (#646, #989).
//!
//! `X-Forwarded-For` / `X-Forwarded-Proto` are honored ONLY when the connection's verified mTLS
//! peer is `PeerRole::Edge`: `gamja-edge` sanitizes `X-Forwarded-For` to exactly one end-client
//! IP and sets `X-Forwarded-Proto`. Any other admitted peer (for example `GatewayFunction` ->
//! `gw-s3`) or a loopback plaintext test listener resolves from its socket address, and
//! `secure_transport` reflects the direct hop (mTLS or plaintext). There is no proxy IP/CIDR
//! trust; configured proxy IPs/CIDRs fail boot via `EnvReader::apply_edge_origin_env`.

use super::cluster_tls::verified_peer;
use auth::http::front_door::{FrontDoorTransport, single_header};
use http::{HeaderMap, Request};
use pki::{PeerPrincipal, PeerRole};
use std::net::IpAddr;

/// Return `true` iff `principal` is a cryptographically verified mTLS `PeerRole::Edge` proxy.
pub fn is_edge_peer(principal: Option<&PeerPrincipal>) -> bool {
    principal.is_some_and(|p| p.role == PeerRole::Edge)
}

/// Resolve `aws:SourceIp` / `aws:SecureTransport` from the direct socket `peer`, its verified
/// mTLS `principal` and the request `headers` (see the module docs for the trust rule).
pub fn resolve_edge_transport(
    peer: Option<IpAddr>,
    principal: Option<&PeerPrincipal>,
    headers: &HeaderMap,
) -> FrontDoorTransport {
    if !is_edge_peer(principal) {
        return FrontDoorTransport {
            source_ip: peer,
            secure_transport: Some(principal.is_some()),
        };
    }
    let forwarded = single_header(headers, "x-forwarded-for")
        .filter(|v| !v.contains(','))
        .and_then(|v| v.trim().parse::<IpAddr>().ok());
    let https = single_header(headers, "x-forwarded-proto")
        .is_some_and(|proto| proto.trim().eq_ignore_ascii_case("https"));
    FrontDoorTransport {
        source_ip: forwarded.or(peer),
        secure_transport: Some(https),
    }
}

/// [`resolve_edge_transport`] for a request served by [`super::serve_api_http`], reading the
/// verified principal the listener attached to the request extensions.
pub fn request_edge_transport<B>(request: &Request<B>, peer: Option<IpAddr>) -> FrontDoorTransport {
    resolve_edge_transport(peer, verified_peer(request.extensions()), request.headers())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::VerifiedPeer;
    use http::HeaderValue;
    use std::net::Ipv4Addr;

    fn principal(role: PeerRole) -> PeerPrincipal {
        PeerPrincipal {
            fingerprint: [0x11; 16],
            role,
            node_id: "peer-01".into(),
        }
    }

    fn forwarded_headers(xff: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static(xff));
        headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        headers
    }

    #[test]
    fn only_verified_edge_peers_are_forwarded_header_authorities() {
        let peer = IpAddr::V4(Ipv4Addr::new(10, 244, 3, 9));
        let client = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77));
        let headers = forwarded_headers("203.0.113.77");
        let edge = principal(PeerRole::Edge);
        assert!(is_edge_peer(Some(&edge)));
        assert_eq!(
            resolve_edge_transport(Some(peer), Some(&edge), &headers),
            FrontDoorTransport {
                source_ip: Some(client),
                secure_transport: Some(true),
            }
        );
        // Admitted non-Edge roles (e.g. GatewayFunction -> gw-s3) cannot spoof XFF/XFP: the
        // TLS peer address is the client and the direct mTLS hop is the secure transport.
        for role in [
            PeerRole::GatewayFunction,
            PeerRole::GatewayS3,
            PeerRole::Agent,
        ] {
            let other = principal(role);
            assert!(!is_edge_peer(Some(&other)));
            assert_eq!(
                resolve_edge_transport(Some(peer), Some(&other), &headers),
                FrontDoorTransport {
                    source_ip: Some(peer),
                    secure_transport: Some(true),
                }
            );
        }
        // An unverified (plaintext loopback) peer is never trusted, whatever its address.
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert!(!is_edge_peer(None));
        assert_eq!(
            resolve_edge_transport(Some(loopback), None, &headers),
            FrontDoorTransport::direct_plaintext(loopback)
        );
    }

    #[test]
    fn edge_forwarded_values_fail_closed_to_the_socket_peer() {
        let peer = IpAddr::V4(Ipv4Addr::new(10, 244, 3, 9));
        let edge = principal(PeerRole::Edge);
        // Multi-hop chains and garbage are not a sanitized client IP.
        for xff in ["1.2.3.4, 203.0.113.77", "not-an-ip"] {
            let headers = forwarded_headers(xff);
            assert_eq!(
                resolve_edge_transport(Some(peer), Some(&edge), &headers).source_ip,
                Some(peer)
            );
        }
        // Edge without `X-Forwarded-Proto: https` is not a secure transport.
        let mut plain = forwarded_headers("203.0.113.77");
        plain.insert("x-forwarded-proto", HeaderValue::from_static("http"));
        assert_eq!(
            resolve_edge_transport(Some(peer), Some(&edge), &plain).secure_transport,
            Some(false)
        );
    }

    #[test]
    fn request_transport_reads_the_listener_verified_peer_extension() {
        let peer = IpAddr::V4(Ipv4Addr::new(10, 244, 3, 9));
        let mut request = Request::builder()
            .header("x-forwarded-for", "198.51.100.4")
            .header("x-forwarded-proto", "https")
            .body(())
            .unwrap();
        assert_eq!(
            request_edge_transport(&request, Some(peer)),
            FrontDoorTransport {
                source_ip: Some(peer),
                secure_transport: Some(false),
            }
        );
        request
            .extensions_mut()
            .insert(VerifiedPeer(principal(PeerRole::Edge)));
        assert_eq!(
            request_edge_transport(&request, Some(peer)).source_ip,
            Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4)))
        );
    }
}
