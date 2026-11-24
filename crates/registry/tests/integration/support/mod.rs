pub mod client;
use model::{DatasetId, Error, Result};
use registry::{Action, Authorizer, Config, Gateway};
use std::{
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::Arc,
    time::Duration,
};
pub const DATASET: DatasetId = DatasetId(7);
pub struct TestAuth;
#[async_trait::async_trait]
impl Authorizer for TestAuth {
    async fn authorize(
        &self,
        _peer: IpAddr,
        headers: &http::HeaderMap,
        repository: Option<&str>,
        action: Action,
    ) -> Result<Option<String>> {
        let token = headers
            .get("authorization")
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("Bearer "));
        match token {
            None => Ok(None),
            Some("writer" | "other") => Ok(token.map(str::to_owned)),
            Some("reader") if matches!(action, Action::Discover | Action::Pull) => {
                Ok(Some("reader".into()))
            }
            Some("destination")
                if action == Action::Discover || repository == Some("destination") =>
            {
                Ok(Some("destination".into()))
            }
            _ => Err(Error::Unauthorized),
        }
    }
    fn challenge(&self, _repository: Option<&str>, _action: Action) -> String {
        "Basic realm=\"registry-test\", charset=\"UTF-8\"".into()
    }
}
pub struct Running {
    pub gateway: Gateway,
    pub address: SocketAddr,
    stop: tokio::sync::oneshot::Sender<()>,
    task: tokio::task::JoinHandle<Result<()>>,
}
impl Running {
    pub async fn start(pool: &pool::Pool, spool: &Path) -> Self {
        Self::configured(pool, spool, |_| {}).await
    }
    pub async fn configured(
        pool: &pool::Pool,
        spool: &Path,
        adjust: impl FnOnce(&mut Config),
    ) -> Self {
        let mut config = Config::new(DATASET, spool.to_owned());
        adjust(&mut config);
        let gateway = Gateway::new(
            pool.tenant_protocol_objects("registry-blobs").unwrap(),
            pool.protocol_records("registry-state").unwrap(),
            config,
            Arc::new(TestAuth),
        )
        .unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (stop, receive) = tokio::sync::oneshot::channel();
        let server = gateway.clone();
        let task = tokio::spawn(async move {
            server
                .serve(listener, async {
                    let _ = receive.await;
                })
                .await
        });
        Self {
            gateway,
            address,
            stop,
            task,
        }
    }
    pub async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        self.gateway.quiesce(Duration::from_secs(5)).await.unwrap();
    }
}
pub fn pool(path: &Path) -> pool::Pool {
    pool::Pool::create_image(path, 256 * 1024 * 1024, volume::Limits::default()).unwrap()
}
pub async fn begin(address: SocketAddr, repository: &str, principal: &str) -> String {
    let response = client::call(
        address,
        "POST",
        &format!("/v2/{repository}/blobs/uploads/"),
        &[],
        &[],
        Some(principal),
    )
    .await;
    assert_eq!(
        response.status,
        202,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    response.location()
}
pub async fn blob(address: SocketAddr, repository: &str, bytes: &[u8]) -> String {
    let location = begin(address, repository, "writer").await;
    let digest = client::digest(bytes);
    let response = client::call(
        address,
        "PUT",
        &client::parameter(&location, "digest", &digest),
        bytes,
        &[("content-type", "application/octet-stream")],
        Some("writer"),
    )
    .await;
    assert_eq!(
        response.status,
        201,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    assert!(response.location().contains(&digest));
    digest
}
pub const IMAGE: &str = "application/vnd.oci.image.manifest.v1+json";
pub fn manifest(
    config: &str,
    config_size: usize,
    layer: &str,
    layer_size: usize,
    subject: Option<&str>,
) -> Vec<u8> {
    let mut value = serde_json::json!({"schemaVersion":2,"mediaType":IMAGE,"config":{"mediaType":"application/vnd.oci.empty.v1+json","digest":config,"size":config_size},"layers":[{"mediaType":"application/octet-stream","digest":layer,"size":layer_size}]});
    if let Some(subject) = subject {
        value["artifactType"] = "application/vnd.gamja.test".into();
        value["subject"] = serde_json::json!({"mediaType":IMAGE,"digest":subject,"size":123});
        value["annotations"] =
            serde_json::json!({"org.opencontainers.image.description":"test referrer"});
    }
    let mut bytes = b" \n".to_vec();
    bytes.extend(serde_json::to_vec_pretty(&value).unwrap());
    bytes.push(b'\n');
    bytes
}
pub async fn put_manifest(
    address: SocketAddr,
    repo: &str,
    reference: &str,
    bytes: &[u8],
) -> client::Response {
    client::call(
        address,
        "PUT",
        &format!("/v2/{repo}/manifests/{reference}"),
        bytes,
        &[("content-type", IMAGE)],
        Some("writer"),
    )
    .await
}
