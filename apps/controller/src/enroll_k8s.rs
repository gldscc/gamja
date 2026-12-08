//! Zero-Touch Kubernetes Projected ServiceAccount JWT Auto-Enrollment (`POST /v1/ctrl/enroll-k8s`).
//!
//! Verifies:
//! 1. K8s Projected SA JWT (`aud = "gamja-enroll"` or configured audience, valid issuer,
//!    and `sub = "system:serviceaccount:<ns>:<fullname>-<component>"` allowlist).
//! 2. ECDSA P-256 Proof-of-Possession (`pubkey_sec1` + `pop_signature` over `enroll_k8s_pop_message`).
//! 3. Signs leaf cert with SPIFFE SAN `spiffe://gamja.local/role/<role>/id/<node_id>` and commits
//!    via Raft quorum (`ControllerCommand::RenewCert`).

use crate::{
    api::{ApiState, error_json, error_response, ok_json, propose_error_response},
    audit::AuditInput,
    ca,
    store::ControllerCommand,
};
use contracts::controller::{EnrollK8sRequest, EnrollReply, PeerRole};
use model::{Error, Result, fs::read_text};
use pki::{
    LEAF_CERT_TTL_SECS, LeafCertSpec, enroll_k8s_pop_message,
    jwks::{AudClaim, JwksDoc, verify_jwt_with_jwks},
    now_secs, verify_pop,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
use transport::{
    ControllerHttpResponse,
    http_client::{HttpClient, HttpClientConfig, HttpRequest, Method, TlsMode},
};

pub const DEFAULT_K8S_ENROLL_AUDIENCE: &str = "gamja-enroll";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct K8sEnrollConfig {
    #[serde(default)]
    pub enabled: bool,
    pub namespace: String,
    pub fullname_prefix: String,
    #[serde(default = "default_aud")]
    pub audience: String,
    #[serde(default)]
    pub issuers: Vec<String>,
    #[serde(default)]
    pub jwks_json: Option<String>,
    #[serde(default)]
    pub jwks_file: Option<PathBuf>,
    #[serde(default)]
    pub jwks_url: Option<String>,
    #[serde(default)]
    pub allow_loopback_jwks: bool,
}

fn default_aud() -> String {
    DEFAULT_K8S_ENROLL_AUDIENCE.to_owned()
}

impl K8sEnrollConfig {
    pub fn load_for_state_dir(state_dir: &Path) -> Option<Self> {
        let cfg_path = state_dir.join("k8s-enroll.json");
        if cfg_path.is_file()
            && let Ok(txt) = read_text(&cfg_path, 256 * 1024)
            && let Ok(cfg) = serde_json::from_str::<Self>(&txt)
            && cfg.enabled
        {
            return Some(cfg);
        }
        Self::from_env_with(|k| std::env::var(k).ok())
    }

    pub fn from_env_with(get: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let enabled = get("GAMJA_K8S_ENROLL_ENABLED").is_some_and(|v| {
            matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
        });
        if !enabled {
            return None;
        }
        let namespace = get("GAMJA_K8S_ENROLL_NAMESPACE")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "default".to_owned());
        let fullname_prefix = get("GAMJA_K8S_ENROLL_FULLNAME")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "gamja".to_owned());
        let audience = get("GAMJA_K8S_ENROLL_AUDIENCE")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(default_aud);
        let issuers = get("GAMJA_K8S_ENROLL_ISSUERS")
            .map(|s| {
                s.split(',')
                    .map(|i| i.trim().trim_end_matches('/').to_owned())
                    .filter(|i| !i.is_empty())
                    .collect()
            })
            .unwrap_or_else(|| vec!["https://kubernetes.default.svc.cluster.local".to_owned()]);
        Some(Self {
            enabled: true,
            namespace,
            fullname_prefix,
            audience,
            issuers,
            jwks_json: get("GAMJA_K8S_ENROLL_JWKS_JSON"),
            jwks_file: get("GAMJA_K8S_ENROLL_JWKS_FILE").map(PathBuf::from),
            jwks_url: get("GAMJA_K8S_ENROLL_JWKS_URL"),
            allow_loopback_jwks: false,
        })
    }
}

#[derive(Clone, Debug, Deserialize)]
struct K8sSaClaims {
    iss: String,
    sub: String,
    #[serde(default)]
    aud: AudClaim,
    #[serde(rename = "kubernetes.io", default)]
    kubernetes_io: Option<K8sIoClaim>,
}

#[derive(Clone, Debug, Deserialize)]
struct K8sIoClaim {
    #[serde(default)]
    namespace: Option<String>,
    #[serde(default)]
    pod: Option<K8sNameRef>,
}

#[derive(Clone, Debug, Deserialize)]
struct K8sNameRef {
    #[serde(default)]
    name: Option<String>,
}

pub(crate) fn handle_enroll_k8s(state: &ApiState, req: EnrollK8sRequest) -> ControllerHttpResponse {
    if let Err(err) = state.consensus.require_leader() {
        return propose_error_response(err);
    }
    if let Err(err) = req.validate() {
        return error_response(err);
    }
    let Some(cfg) = &state.k8s_enroll else {
        return error_json(403, "Kubernetes SA auto-enrollment is not enabled");
    };
    let (role, verified_node_id) = match verify_k8s_jwt_and_pop(cfg, &req) {
        Ok(pair) => pair,
        Err(err) => return error_response(err),
    };

    let _sign_guard = state.ca_sign_lock.lock();
    let now_s = now_secs();
    let now_ms = now_s.saturating_mul(1_000);
    let ca_root = match state.consensus.store().get_ca_root() {
        Ok(Some(root)) => root,
        Ok(None) => return error_json(503, "controller Root CA is not initialized"),
        Err(err) => return error_response(err),
    };
    let parsed_ips = match LeafCertSpec::parse_ip_sans(&req.ip_addrs) {
        Ok(ips) => ips,
        Err(err) => return error_response(err),
    };
    let (signed, cert_record) = match ca::sign_workload_leaf(
        &ca_root,
        &LeafCertSpec {
            serial: ca_root.next_serial,
            role,
            node_id: &verified_node_id,
            dns_names: &req.dns_names,
            ip_addrs: &parsed_ips,
            pubkey_sec1: &req.pubkey_sec1,
            ttl_secs: LEAF_CERT_TTL_SECS,
            now_unix_secs: now_s,
        },
    ) {
        Ok(pair) => pair,
        Err(err) => return error_response(err),
    };

    let audit = AuditInput {
        timestamp_ms: now_ms,
        actor: verified_node_id.clone(),
        actor_role: role,
        action: "cert_enroll_k8s".into(),
        target: format!("{}:{verified_node_id}", role.as_str()),
        confirmation_digest: None,
        outcome: "ok".into(),
        detail: format!("serial={}", signed.serial),
    };

    let committed = match state.consensus.propose(ControllerCommand::RenewCert {
        cert_record: Box::new(cert_record),
        audit: Box::new(audit),
    }) {
        Ok(outcome) => outcome,
        Err(err) => return propose_error_response(err),
    };
    if let Err(err) = committed.into_result() {
        return error_response(err);
    }

    ok_json(&EnrollReply {
        cluster_id: ca_root.cluster_id.clone(),
        role,
        node_id: verified_node_id,
        serial: signed.serial,
        ca_cert_pem: ca_root.root_cert_pem.clone(),
        cert_pem: signed.cert_pem,
        issued_at_ms: signed.issued_at_ms,
        expires_at_ms: signed.expires_at_ms,
    })
}

pub fn verify_k8s_jwt_and_pop(
    cfg: &K8sEnrollConfig,
    req: &EnrollK8sRequest,
) -> Result<(PeerRole, String)> {
    let pop_msg = enroll_k8s_pop_message(&req.jwt, &req.pubkey_sec1);
    verify_pop(&req.pubkey_sec1, &pop_msg, &req.pop_signature)?;

    let jwks = load_jwks(cfg)?;
    let claims: K8sSaClaims = verify_jwt_with_jwks(&req.jwt, &jwks, |val| {
        val.validate_aud = false;
        val.set_issuer(&cfg.issuers);
    })?;
    if !cfg.issuers.is_empty() && !cfg.issuers.iter().any(|iss| iss == &claims.iss) {
        return Err(Error::Unauthorized);
    }

    if !claims.aud.contains(&cfg.audience) {
        return Err(Error::Unauthorized);
    }
    let expected_prefix = format!("system:serviceaccount:{}:", cfg.namespace);
    let sa_name = claims
        .sub
        .strip_prefix(&expected_prefix)
        .ok_or(Error::Unauthorized)?;
    if let Some(k8s_ns) = claims
        .kubernetes_io
        .as_ref()
        .and_then(|k| k.namespace.as_deref())
        && k8s_ns != cfg.namespace
    {
        return Err(Error::Unauthorized);
    }

    let role = resolve_role_for_service_account(&cfg.fullname_prefix, sa_name)?;
    let node_id = claims
        .kubernetes_io
        .as_ref()
        .and_then(|k| k.pod.as_ref())
        .and_then(|p| p.name.as_deref())
        .filter(|n| !n.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| req.node_id.clone());
    Ok((role, node_id))
}

fn resolve_role_for_service_account(fullname: &str, sa_name: &str) -> Result<PeerRole> {
    let prefix = format!("{fullname}-");
    let component = sa_name.strip_prefix(&prefix).ok_or(Error::Unauthorized)?;
    let map: BTreeMap<&str, PeerRole> = BTreeMap::from([
        ("agent", PeerRole::Agent),
        ("controller", PeerRole::Controller),
        ("console", PeerRole::Console),
        ("gw-s3", PeerRole::GatewayS3),
        ("gw-nfs", PeerRole::GatewayNfs),
        ("gw-table", PeerRole::GatewayTable),
        ("gw-registry", PeerRole::GatewayRegistry),
        ("gw-webdav", PeerRole::GatewayWebdav),
        ("gw-sqs", PeerRole::GatewaySqs),
        ("gw-rdb", PeerRole::GatewayRdb),
        ("gw-function", PeerRole::GatewayFunction),
        ("id-vault", PeerRole::IdVault),
        ("id", PeerRole::IdVault),
        ("autopilot", PeerRole::Autopilot),
        ("csi-node", PeerRole::CsiNode),
        ("csi-controller", PeerRole::CsiController),
        ("edge", PeerRole::Edge),
    ]);
    map.get(component).copied().ok_or(Error::Unauthorized)
}

fn load_jwks(cfg: &K8sEnrollConfig) -> Result<JwksDoc> {
    let raw = if let Some(json) = &cfg.jwks_json {
        json.clone()
    } else if let Some(path) = &cfg.jwks_file {
        read_text(path, 512 * 1024)?
    } else if let Some(url) = &cfg.jwks_url {
        contracts::ssrf::validate_external_url(url, cfg.allow_loopback_jwks)?;
        let client = HttpClient::new(HttpClientConfig {
            tls: TlsMode::WebPki,
            https_only: !cfg.allow_loopback_jwks,
            ..HttpClientConfig::default()
        })?;
        let resp = client
            .send_blocking(HttpRequest::new(Method::GET, url.clone()))
            .map_err(|_| Error::Unauthorized)?;
        if !resp.status.is_success() {
            return Err(Error::Unauthorized);
        }
        String::from_utf8(resp.body.to_vec()).map_err(|_| Error::Unauthorized)?
    } else {
        return Err(Error::Unauthorized);
    };
    serde_json::from_str(&raw).map_err(|_| Error::Unauthorized)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use pki::generate_keypair_and_pop;

    fn b64url(bytes: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let b0 = chunk[0] as u32;
            let b1 = *chunk.get(1).unwrap_or(&0) as u32;
            let b2 = *chunk.get(2).unwrap_or(&0) as u32;
            let n = (b0 << 16) | (b1 << 8) | b2;
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            if chunk.len() > 1 {
                out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            }
            if chunk.len() > 2 {
                out.push(TABLE[(n & 0x3f) as usize] as char);
            }
        }
        out
    }

    fn sign_k8s_jwt(
        kid: &str,
        enc: &EncodingKey,
        iss: &str,
        sub: &str,
        aud: &str,
        pod_name: Option<&str>,
    ) -> String {
        let mut hdr = Header::new(Algorithm::ES256);
        hdr.kid = Some(kid.to_owned());
        let exp = now_secs() + 600;
        let claims = serde_json::json!({
            "iss": iss,
            "sub": sub,
            "aud": [aud],
            "exp": exp,
            "kubernetes.io": {
                "namespace": "gamja",
                "pod": pod_name.map(|n| serde_json::json!({ "name": n }))
            }
        });
        encode(&hdr, &claims, enc).expect("sign test jwt")
    }

    #[test]
    fn k8s_sa_jwt_and_pop_verifies_spiffe_role_and_rejects_bad_claims() {
        let issuer_kp = generate_keypair_and_pop(|pk| pk.to_vec()).expect("issuer keygen");
        let x = b64url(&issuer_kp.pubkey_sec1[1..33]);
        let y = b64url(&issuer_kp.pubkey_sec1[33..65]);
        let jwks = serde_json::json!({
            "keys": [{ "kty": "EC", "crv": "P-256", "kid": "k8s-sa-1", "x": x, "y": y }]
        })
        .to_string();
        let cfg = K8sEnrollConfig {
            enabled: true,
            namespace: "gamja".into(),
            fullname_prefix: "release".into(),
            audience: DEFAULT_K8S_ENROLL_AUDIENCE.into(),
            issuers: vec!["https://kubernetes.default.svc.cluster.local".into()],
            jwks_json: Some(jwks),
            jwks_file: None,
            jwks_url: None,
            allow_loopback_jwks: false,
        };
        let enc = EncodingKey::from_ec_der(&issuer_kp.key_pkcs8_der);
        let jwt = sign_k8s_jwt(
            "k8s-sa-1",
            &enc,
            "https://kubernetes.default.svc.cluster.local",
            "system:serviceaccount:gamja:release-id-vault",
            DEFAULT_K8S_ENROLL_AUDIENCE,
            Some("release-id-vault-0"),
        );
        let node_kp =
            generate_keypair_and_pop(|pk| enroll_k8s_pop_message(&jwt, pk)).expect("node keygen");
        let req = EnrollK8sRequest {
            jwt: jwt.clone(),
            node_id: "fallback-node".into(),
            dns_names: vec!["release-id-vault".into()],
            ip_addrs: vec![],
            pubkey_sec1: node_kp.pubkey_sec1.clone(),
            pop_signature: node_kp.pop_signature.clone(),
        };
        let (role, node_id) = verify_k8s_jwt_and_pop(&cfg, &req).expect("valid enrollment");
        assert_eq!(role, PeerRole::IdVault);
        assert_eq!(node_id, "release-id-vault-0");

        let mut bad_pop = req.clone();
        bad_pop.pop_signature[0] ^= 0xff;
        assert!(verify_k8s_jwt_and_pop(&cfg, &bad_pop).is_err());

        let wrong_aud = sign_k8s_jwt(
            "k8s-sa-1",
            &enc,
            "https://kubernetes.default.svc.cluster.local",
            "system:serviceaccount:gamja:release-id-vault",
            "other-aud",
            Some("release-id-vault-0"),
        );
        let wrong_aud_kp = generate_keypair_and_pop(|pk| enroll_k8s_pop_message(&wrong_aud, pk))
            .expect("wrong aud keygen");
        assert!(
            verify_k8s_jwt_and_pop(
                &cfg,
                &EnrollK8sRequest {
                    jwt: wrong_aud,
                    node_id: "n".into(),
                    dns_names: vec![],
                    ip_addrs: vec![],
                    pubkey_sec1: wrong_aud_kp.pubkey_sec1,
                    pop_signature: wrong_aud_kp.pop_signature,
                },
            )
            .is_err()
        );

        let wrong_sa = sign_k8s_jwt(
            "k8s-sa-1",
            &enc,
            "https://kubernetes.default.svc.cluster.local",
            "system:serviceaccount:gamja:evil-id-vault",
            DEFAULT_K8S_ENROLL_AUDIENCE,
            Some("evil-0"),
        );
        let wrong_sa_kp = generate_keypair_and_pop(|pk| enroll_k8s_pop_message(&wrong_sa, pk))
            .expect("wrong sa keygen");
        assert!(
            verify_k8s_jwt_and_pop(
                &cfg,
                &EnrollK8sRequest {
                    jwt: wrong_sa,
                    node_id: "n".into(),
                    dns_names: vec![],
                    ip_addrs: vec![],
                    pubkey_sec1: wrong_sa_kp.pubkey_sec1,
                    pop_signature: wrong_sa_kp.pop_signature,
                },
            )
            .is_err()
        );
    }

    #[test]
    fn k8s_enrollment_maps_edge_and_signs_gateway_server_auth_certs_with_sans() {
        let issuer_kp = generate_keypair_and_pop(|pk| pk.to_vec()).expect("issuer keygen");
        let x = b64url(&issuer_kp.pubkey_sec1[1..33]);
        let y = b64url(&issuer_kp.pubkey_sec1[33..65]);
        let jwks = serde_json::json!({
            "keys": [{ "kty": "EC", "crv": "P-256", "kid": "k8s-sa-1", "x": x, "y": y }]
        })
        .to_string();
        let cfg = K8sEnrollConfig {
            enabled: true,
            namespace: "gamja".into(),
            fullname_prefix: "release".into(),
            audience: DEFAULT_K8S_ENROLL_AUDIENCE.into(),
            issuers: vec!["https://kubernetes.default.svc.cluster.local".into()],
            jwks_json: Some(jwks),
            jwks_file: None,
            jwks_url: None,
            allow_loopback_jwks: false,
        };
        let enc = EncodingKey::from_ec_der(&issuer_kp.key_pkcs8_der);
        let now = now_secs();
        let (ca_mat, _) = pki::CaAuthority::generate("cluster-k8s-test", now).expect("ca");
        let ca_root = crate::ca::CaRootRecord {
            cluster_id: "cluster-k8s-test".into(),
            root_cert_pem: ca_mat.cert_pem,
            root_key_pkcs8_der: ca_mat.key_pkcs8_der.to_vec(),
            ski: ca_mat.ski,
            ca_sha256_pin: ca_mat.sha256_pin,
            next_serial: 2,
        };

        // 1. Edge pod enrolls with PeerRole::Edge (clientAuth-only).
        let edge_jwt = sign_k8s_jwt(
            "k8s-sa-1",
            &enc,
            "https://kubernetes.default.svc.cluster.local",
            "system:serviceaccount:gamja:release-edge",
            DEFAULT_K8S_ENROLL_AUDIENCE,
            Some("release-edge-0"),
        );
        let edge_kp = generate_keypair_and_pop(|pk| enroll_k8s_pop_message(&edge_jwt, pk))
            .expect("edge keygen");
        let edge_req = EnrollK8sRequest {
            jwt: edge_jwt,
            node_id: "fallback".into(),
            dns_names: vec![],
            ip_addrs: vec![],
            pubkey_sec1: edge_kp.pubkey_sec1.clone(),
            pop_signature: edge_kp.pop_signature.clone(),
        };
        let (edge_role, edge_node) =
            verify_k8s_jwt_and_pop(&cfg, &edge_req).expect("edge enrollment");
        assert_eq!(edge_role, PeerRole::Edge);
        assert_eq!(edge_node, "release-edge-0");
        assert!(!edge_role.needs_server_auth());
        let (edge_signed, edge_rec) = ca::sign_workload_leaf(
            &ca_root,
            &LeafCertSpec {
                serial: 2,
                role: edge_role,
                node_id: &edge_node,
                dns_names: &edge_req.dns_names,
                ip_addrs: &[],
                pubkey_sec1: &edge_req.pubkey_sec1,
                ttl_secs: LEAF_CERT_TTL_SECS,
                now_unix_secs: now,
            },
        )
        .expect("sign edge leaf");
        let edge_principal = pki::extract_peer_principal(&edge_signed.cert_der).expect("principal");
        assert_eq!(edge_principal.role, PeerRole::Edge);
        assert_eq!(edge_principal.node_id, "release-edge-0");
        assert_eq!(edge_rec.role, PeerRole::Edge);

        // 2. All 9 HTTP gateway/service roles enroll and receive serverAuth certs + DNS/IP SANs.
        let gateway_cases = [
            ("console", PeerRole::Console),
            ("gw-s3", PeerRole::GatewayS3),
            ("gw-table", PeerRole::GatewayTable),
            ("gw-registry", PeerRole::GatewayRegistry),
            ("gw-webdav", PeerRole::GatewayWebdav),
            ("gw-sqs", PeerRole::GatewaySqs),
            ("gw-rdb", PeerRole::GatewayRdb),
            ("gw-function", PeerRole::GatewayFunction),
            ("id-vault", PeerRole::IdVault),
        ];
        for (idx, (component, expected_role)) in gateway_cases.into_iter().enumerate() {
            let sa = format!("system:serviceaccount:gamja:release-{component}");
            let pod = format!("release-{component}-0");
            let jwt = sign_k8s_jwt(
                "k8s-sa-1",
                &enc,
                "https://kubernetes.default.svc.cluster.local",
                &sa,
                DEFAULT_K8S_ENROLL_AUDIENCE,
                Some(&pod),
            );
            let kp =
                generate_keypair_and_pop(|pk| enroll_k8s_pop_message(&jwt, pk)).expect("gw keygen");
            let dns_names = vec![
                format!("release-{component}"),
                format!("release-{component}.gamja.svc.cluster.local"),
            ];
            let ip_addrs = vec!["127.0.0.1".to_owned()];
            let req = EnrollK8sRequest {
                jwt,
                node_id: "fallback".into(),
                dns_names: dns_names.clone(),
                ip_addrs: ip_addrs.clone(),
                pubkey_sec1: kp.pubkey_sec1.clone(),
                pop_signature: kp.pop_signature.clone(),
            };
            let (role, node_id) = verify_k8s_jwt_and_pop(&cfg, &req).expect("gw enrollment");
            assert_eq!(role, expected_role);
            assert_eq!(node_id, pod);
            assert!(role.needs_server_auth());

            let parsed_ips = LeafCertSpec::parse_ip_sans(&req.ip_addrs).expect("parse ip");
            let (signed, rec) = ca::sign_workload_leaf(
                &ca_root,
                &LeafCertSpec {
                    serial: 10 + idx as u64,
                    role,
                    node_id: &node_id,
                    dns_names: &req.dns_names,
                    ip_addrs: &parsed_ips,
                    pubkey_sec1: &req.pubkey_sec1,
                    ttl_secs: LEAF_CERT_TTL_SECS,
                    now_unix_secs: now,
                },
            )
            .expect("sign gw leaf");
            assert_eq!(rec.dns_names, dns_names);
            assert_eq!(rec.ip_addrs, ip_addrs);
            assert!(
                pki::tls::server_http_mtls(
                    signed.cert_pem.as_bytes(),
                    kp.key_pem.as_bytes(),
                    ca_root.root_cert_pem.as_bytes(),
                )
                .is_ok()
            );
        }
    }
}
