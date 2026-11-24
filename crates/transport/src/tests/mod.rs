mod capabilities;
mod concurrency;
mod errors;
mod roundtrip;
mod security;
mod streaming;

use crate::{
    BlobClient, ClientConfig, MetadataClient, ServerConfig, ServerHandle, start_blob,
    start_metadata,
    wire::{self, Encoder},
};
use contracts::{BlobPort, MetadataPort, NamespacePort};
use model::{
    ChunkId, CommittedObject, DatasetId, OperationDecision, OperationId, PreparedReceipt, Result,
    UploadRequest,
};
use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpStream},
    sync::Arc,
    time::Duration,
};

const TOKEN: &str = "0123456789abcdef0123456789abcdef";
fn config() -> ServerConfig {
    let mut config = ServerConfig::loopback(0, TOKEN);
    config.request_timeout = Duration::from_secs(3);
    config.max_workers = 2;
    config.max_connections = 4;
    config
}
fn blob_server() -> (
    tempfile::TempDir,
    Arc<pool::blob::NativeBlob>,
    ServerHandle,
    BlobClient,
) {
    let parent = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        parent.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let backend = pool.blob();
    let server = start_blob(config(), backend.clone()).unwrap();
    let client = BlobClient::new(server.address(), TOKEN).unwrap();
    (parent, backend, server, client)
}
fn metadata_server() -> (
    tempfile::TempDir,
    Arc<metadata::MetadataStore>,
    ServerHandle,
    MetadataClient,
) {
    let parent = tempfile::tempdir().unwrap();
    let pool = pool::Pool::create_image(
        parent.path().join("pool.img"),
        128 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let backend = pool.metadata();
    let server = start_metadata(config(), backend.clone()).unwrap();
    let client = MetadataClient::new(server.address(), TOKEN).unwrap();
    (parent, backend, server, client)
}
fn request(operation: OperationId, key: &str) -> UploadRequest {
    UploadRequest {
        dataset_id: DatasetId(7),
        operation_id: operation,
        key: key.into(),
        expected_generation: 0,
    }
}
fn committed(receipt: &PreparedReceipt) -> OperationDecision {
    OperationDecision::Committed(CommittedObject {
        dataset_id: receipt.dataset_id,
        key: "file".into(),
        generation: 1,
        receipt: receipt.clone(),
    })
}
fn raw(address: SocketAddr, path: &str, body: &[u8], token: Option<&str>) -> Result<Vec<u8>> {
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/x-gamja-rpc\r\nContent-Length: {}\r\n{auth}Connection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    fixed_response(&mut stream)
}
// Header-only authorization rejects can reset a socket with an unread request body.
// Read the declared response, rather than waiting for an unrelated orderly TCP EOF.
fn fixed_response(reader: &mut impl Read) -> Result<Vec<u8>> {
    let invalid = || {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid test HTTP response",
        )
    };
    let mut response = Vec::new();
    while !response.ends_with(b"\r\n\r\n") {
        if response.len() == 8192 {
            return Err(invalid().into());
        }
        let mut byte = [0];
        reader.read_exact(&mut byte)?;
        response.push(byte[0]);
    }
    let headers = std::str::from_utf8(&response).map_err(|_| invalid())?;
    let lengths: Vec<_> = headers
        .lines()
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .collect();
    if lengths.len() != 1 {
        return Err(invalid().into());
    }
    let length = lengths[0]
        .1
        .trim()
        .parse::<usize>()
        .map_err(|_| invalid())?;
    if length > wire::MAX_MESSAGE {
        return Err(invalid().into());
    }
    let start = response.len();
    response.resize(start + length, 0);
    reader.read_exact(&mut response[start..])?;
    Ok(response)
}

#[test]
fn raw_http_client_accepts_complete_framed_rejection_and_rejects_truncated_body() {
    struct Reset(std::io::Cursor<Vec<u8>>);
    impl Read for Reset {
        fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
            let n = self.0.read(out)?;
            if n == 0 && !out.is_empty() {
                return Err(std::io::ErrorKind::ConnectionReset.into());
            }
            Ok(n)
        }
    }
    let complete = b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 3\r\n\r\nno!";
    assert_eq!(
        fixed_response(&mut Reset(std::io::Cursor::new(complete.to_vec()))).unwrap(),
        complete
    );
    let truncated = b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 4\r\n\r\nno!";
    assert!(fixed_response(&mut Reset(std::io::Cursor::new(truncated.to_vec()))).is_err());
}
fn lost_reply(address: SocketAddr, path: &str, body: &[u8]) -> Result<()> {
    let mut stream = TcpStream::connect(address)?;
    write!(
        stream,
        "POST {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/x-gamja-rpc\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)?;
    stream.shutdown(Shutdown::Both)?;
    Ok(())
}

fn retry_prepare(
    client: &BlobClient,
    operation: OperationId,
    bytes: &[u8],
) -> Result<PreparedReceipt> {
    let mut last = model::Error::OutcomeUnknown("retry budget exhausted".into());
    for _ in 0..100 {
        match client.prepare(DatasetId(7), operation, &mut &bytes[..]) {
            Ok(receipt) => return Ok(receipt),
            Err(error @ (model::Error::ResourceExhausted(_) | model::Error::OutcomeUnknown(_))) => {
                last = error;
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(error),
        }
    }
    Err(last)
}
