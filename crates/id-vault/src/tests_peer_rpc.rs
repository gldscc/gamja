//! Internal STS peer RPCs over real cluster mTLS on the id-vault listener composition:
//! `GatewayFunction` mints and revokes through `IdVaultStsClient`; every other peer role is
//! denied fail-closed on both RPCs; peer-RPC-only roles never reach the public front door; and
//! roles outside the listener admission set are rejected before routing.

use crate::{
    crypto::StaticAutoUnseal,
    http::{handle_hyper_request, listener_peer_roles},
    tests::{TestVaultHandle, open_test_vault},
};
use auth::authz::{ActorAuthority, UpsertNamespaceInput, UpsertRoleInput};
use bytes::Bytes;
use gateway_kit::http::{
    ClusterHttpClient, ClusterHttpClientConfig, HttpServerConfig, IdVaultStsClient, PeerRole,
    serve_api_http, test_support::ClusterTestPki, verified_peer,
};
use http::{Method, Request, StatusCode, header};
use http_body_util::Full;
use model::Error;
use serde_json::json;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use transport::id_vault_rpc::{AssumeRoleAsServiceRequest, IdVaultRpc, LAMBDA_SERVICE_PRINCIPAL};

pub(crate) const EXEC_ROLE: &str = "arn:gamja:iam::root:role/lambda-exec";

struct Listener {
    _vault: TestVaultHandle,
    pki: ClusterTestPki,
    addr: SocketAddr,
    stop: watch::Sender<bool>,
    task: JoinHandle<model::Result<()>>,
}

impl Listener {
    async fn start() -> Self {
        let vault = open_test_vault(Arc::new(StaticAutoUnseal::from_bytes([0x5au8; 32])))
            .await
            .unwrap();
        vault.svc.bootstrap_auto_unseal().unwrap();
        seed_lambda_exec_role(&vault.svc.authority);
        let pki = ClusterTestPki::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopping) = watch::channel(false);
        let svc = Arc::clone(&vault.svc);
        // Same composition and admission set as the id-vault node `:8084` listener.
        let task = tokio::spawn(serve_api_http(
            listener,
            Some(pki.slot(PeerRole::IdVault, "id-vault-0")),
            HttpServerConfig::api(8, Duration::from_secs(5), Duration::from_millis(200))
                .with_allowed_roles(listener_peer_roles()),
            stopping,
            move |req: http::Request<hyper::body::Incoming>, peer: Option<SocketAddr>| {
                let svc = Arc::clone(&svc);
                async move {
                    let principal = verified_peer(req.extensions()).cloned();
                    handle_hyper_request(svc, req, peer.map(|p| p.ip()), principal.as_ref()).await
                }
            },
        ));
        Self {
            _vault: vault,
            pki,
            addr,
            stop,
            task,
        }
    }

    fn origin(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }

    fn sts_client(&self, role: PeerRole) -> IdVaultStsClient {
        let slot = self.pki.slot(role, &format!("{role}-0"));
        IdVaultStsClient::new(&self.origin(), Some(slot)).unwrap()
    }

    async fn raw_status(&self, role: PeerRole, path: &str) -> StatusCode {
        let client = ClusterHttpClient::new(
            Some(self.pki.slot(role, &format!("{role}-raw"))),
            ClusterHttpClientConfig::default(),
        );
        let request = Request::builder()
            .method(Method::POST)
            .uri(format!("{}{path}", self.origin()))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Full::new(Bytes::from_static(
                b"Action=GetCallerIdentity&Version=2011-06-15",
            )))
            .unwrap();
        client.send(request).await.unwrap().status()
    }

    fn authority(&self) -> &Arc<auth::Authority> {
        &self._vault.svc.authority
    }

    async fn shutdown(self) {
        self.stop.send(true).unwrap();
        self.task.await.unwrap().unwrap();
    }
}

/// Seed the `root` namespace and the `lambda-exec` role trusted by the Lambda service principal.
pub(crate) fn seed_lambda_exec_role(authority: &auth::Authority) {
    let store = authority.authz_store();
    store
        .upsert_namespace(
            &ActorAuthority::root(),
            UpsertNamespaceInput {
                namespace: "root".into(),
                display_name: None,
                description: None,
                boundary_policy_json: None,
            },
        )
        .unwrap();
    store
        .upsert_role(
            &ActorAuthority::root(),
            UpsertRoleInput {
                namespace: "root".into(),
                name: "lambda-exec".into(),
                description: None,
                trust_policy_json: json!({"Version":"2012-10-17","Statement":[{
                    "Effect":"Allow",
                    "Principal":{"Service":LAMBDA_SERVICE_PRINCIPAL},
                    "Action":"sts:AssumeRole",
                }]})
                .to_string(),
                attached_policies: vec![],
                inline_policy_json: None,
                permission_boundary: None,
                max_session_secs: 3600,
                allow_console_admin: false,
                enabled: true,
            },
        )
        .unwrap();
    let _ = authority.sync_authz_epoch().unwrap();
}

pub(crate) fn assume_request() -> AssumeRoleAsServiceRequest {
    AssumeRoleAsServiceRequest {
        role_arn: EXEC_ROLE.into(),
        role_session_name: "function-orders".into(),
        duration_seconds: 3600,
        policy: None,
        tags: Vec::new(),
    }
}

#[tokio::test]
async fn gateway_function_mints_and_revokes_service_sessions_over_mtls() {
    let listener = Listener::start().await;
    let client = listener.sts_client(PeerRole::GatewayFunction);
    let minted = client
        .assume_role_as_service(&assume_request())
        .await
        .unwrap();
    assert!(auth::sts::is_sts_access_key(&minted.access_key_id));
    assert_eq!(
        minted.assumed_role_arn.split('/').nth(1),
        Some("lambda-exec")
    );
    assert!(
        listener
            .authority()
            .signing_session(&minted.access_key_id)
            .await
            .unwrap()
            .is_some(),
        "id-vault persisted the minted session"
    );
    assert!(minted.expiration > model::time::now_secs() + 3000);

    client
        .revoke_sts_credential(&minted.access_key_id)
        .await
        .unwrap();
    assert!(
        listener
            .authority()
            .signing_session(&minted.access_key_id)
            .await
            .unwrap()
            .is_none()
    );
    // Revocation is idempotent.
    client
        .revoke_sts_credential(&minted.access_key_id)
        .await
        .unwrap();
    listener.shutdown().await;
}

#[tokio::test]
async fn other_peer_roles_are_denied_on_both_peer_rpcs() {
    let listener = Listener::start().await;
    let minted = listener
        .sts_client(PeerRole::GatewayFunction)
        .assume_role_as_service(&assume_request())
        .await
        .unwrap();
    for role in [PeerRole::GatewayS3, PeerRole::Edge] {
        let client = listener.sts_client(role);
        let denied = client.assume_role_as_service(&assume_request()).await;
        assert!(
            matches!(denied, Err(Error::Unauthorized)),
            "{role}: {denied:?}"
        );
        let denied = client.revoke_sts_credential(&minted.access_key_id).await;
        assert!(
            matches!(denied, Err(Error::Unauthorized)),
            "{role}: {denied:?}"
        );
    }
    assert!(
        listener
            .authority()
            .signing_session(&minted.access_key_id)
            .await
            .unwrap()
            .is_some(),
        "a denied revoke must leave the session intact"
    );
    listener.shutdown().await;
}

#[tokio::test]
async fn peer_rpc_only_roles_are_kept_off_the_front_door_and_unlisted_roles_off_the_listener() {
    let listener = Listener::start().await;
    assert_eq!(
        listener.raw_status(PeerRole::GatewayFunction, "/").await,
        StatusCode::UNAUTHORIZED
    );
    for rpc in IdVaultRpc::ALL {
        assert_eq!(
            listener.raw_status(PeerRole::Agent, rpc.path()).await,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        listener.raw_status(PeerRole::Agent, "/").await,
        StatusCode::FORBIDDEN
    );
    listener.shutdown().await;
}
