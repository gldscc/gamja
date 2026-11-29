#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
mod capabilities;
mod concurrency;
mod errors;
mod roundtrip;
mod rpc_mux;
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
fn raw(
    address: SocketAddr,
    path: &str,
    body: &[u8],
    token: Option<&str>,
) -> Result<(u16, Vec<u8>)> {
    raw_with_headers(address, path, body, token, &[], None, true)
}

fn raw_with_headers(
    address: SocketAddr,
    path: &str,
    body: &[u8],
    token: Option<&str>,
    extra_headers: &[(&str, &str)],
    declared_len: Option<u64>,
    send_body: bool,
) -> Result<(u16, Vec<u8>)> {
    use crate::rpc::{
        frame::{FLAG_FIN, FrameHeader, HEADER_BYTES, RequestHead, ResponseHead},
        qos::{opcode_for_route, tier_for_route},
    };
    let mut stream = TcpStream::connect(address)?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut headers = Vec::new();
    headers.push((
        "content-type".to_owned(),
        b"application/x-gamja-rpc".to_vec(),
    ));
    if let Some(t) = token {
        headers.push((
            "authorization".to_owned(),
            format!("Bearer {t}").into_bytes(),
        ));
    }
    for (k, v) in extra_headers {
        headers.push(((*k).to_owned(), v.as_bytes().to_vec()));
    }
    let head = RequestHead {
        path: path.to_owned(),
        declared_len: declared_len.or(Some(body.len() as u64)),
        headers,
    }
    .encode()?;
    let mut payload = head;
    if send_body {
        payload.extend_from_slice(body);
    }
    let flags = if send_body { FLAG_FIN } else { 0 };
    let hdr = FrameHeader::new(
        tier_for_route(path),
        flags,
        opcode_for_route(path),
        1,
        payload.len() as u32,
        1024,
    )?;
    stream.write_all(&hdr.encode())?;
    stream.write_all(&payload)?;

    let mut out_body = Vec::new();
    let mut status = None;
    loop {
        let mut raw_hdr = [0u8; HEADER_BYTES];
        stream.read_exact(&mut raw_hdr)?;
        let resp_hdr = FrameHeader::decode(&raw_hdr)?;
        let mut frame_payload = vec![0u8; resp_hdr.payload_len as usize];
        if !frame_payload.is_empty() {
            stream.read_exact(&mut frame_payload)?;
        }
        if resp_hdr.is_credit() {
            continue;
        }
        if status.is_none() {
            let (resp_head, consumed) = ResponseHead::decode(&frame_payload)?;
            status = Some(resp_head.status);
            out_body.extend_from_slice(&frame_payload[consumed..]);
        } else {
            out_body.extend_from_slice(&frame_payload);
        }
        if resp_hdr.is_fin() {
            break;
        }
    }
    Ok((status.unwrap_or(500), out_body))
}

fn lost_reply(address: SocketAddr, path: &str, body: &[u8]) -> Result<()> {
    use crate::rpc::{
        frame::{FLAG_FIN, FrameHeader, RequestHead},
        qos::{opcode_for_route, tier_for_route},
    };
    let mut stream = TcpStream::connect(address)?;
    let head = RequestHead {
        path: path.to_owned(),
        declared_len: Some(body.len() as u64),
        headers: vec![
            (
                "content-type".to_owned(),
                b"application/x-gamja-rpc".to_vec(),
            ),
            (
                "authorization".to_owned(),
                format!("Bearer {TOKEN}").into_bytes(),
            ),
        ],
    }
    .encode()?;
    let mut payload = head;
    payload.extend_from_slice(body);
    let hdr = FrameHeader::new(
        tier_for_route(path),
        FLAG_FIN,
        opcode_for_route(path),
        1,
        payload.len() as u32,
        1024,
    )?;
    stream.write_all(&hdr.encode())?;
    stream.write_all(&payload)?;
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
