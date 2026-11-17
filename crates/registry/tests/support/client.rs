use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use std::net::SocketAddr;
pub struct Response {
    pub status: u16,
    pub headers: http::HeaderMap,
    pub body: Vec<u8>,
}
impl Response {
    pub fn json(&self) -> serde_json::Value {
        serde_json::from_slice(&self.body)
            .unwrap_or_else(|error| panic!("status {} invalid JSON:{error}", self.status))
    }
    pub fn location(&self) -> String {
        self.headers
            .get(http::header::LOCATION)
            .expect("Location")
            .to_str()
            .unwrap()
            .to_owned()
    }
    pub fn error_code(&self) -> String {
        self.json()["errors"][0]["code"]
            .as_str()
            .expect("OCI error code")
            .to_owned()
    }
}
pub fn path(location: &str) -> String {
    let uri = location.parse::<http::Uri>().expect("valid Location URI");
    uri.path_and_query()
        .expect("Location path/query")
        .as_str()
        .to_owned()
}
pub fn parameter(location: &str, name: &str, value: &str) -> String {
    let mut target = path(location);
    target.push(if target.contains('?') { '&' } else { '?' });
    target.push_str(name);
    target.push('=');
    target.push_str(value);
    target
}
pub fn digest(bytes: &[u8]) -> String {
    use sha2::Digest;
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(bytes)))
}
pub async fn call(
    address: SocketAddr,
    method: &str,
    target: &str,
    body: &[u8],
    headers: &[(&str, &str)],
    principal: Option<&str>,
) -> Response {
    let stream = tokio::net::TcpStream::connect(address).await.unwrap();
    let io = hyper_util::rt::TokioIo::new(stream);
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let mut request = http::Request::builder()
        .method(method)
        .uri(target)
        .header("host", address.to_string())
        .header("connection", "close")
        .header("content-length", body.len());
    if let Some(principal) = principal {
        request = request.header("authorization", format!("Bearer {principal}"));
    }
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let response = sender
        .send_request(
            request
                .body(Full::new(Bytes::copy_from_slice(body)))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    let body = Limited::new(response.into_body(), 8 * 1024 * 1024)
        .collect()
        .await
        .expect("bounded registry response")
        .to_bytes()
        .to_vec();
    Response {
        status,
        headers,
        body,
    }
}
