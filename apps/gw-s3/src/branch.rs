//! HTTP `x-gamja-branch` & `x-gamja-as-of` parsing, RBAC enforcement, and branch S3 proxy.

use crate::branch_http::{
    RawHttpRequest, authorize_and_verify, branch_response_headers, map_object_error,
    parse_bucket_key_query, parse_request_head, percent_decode, proxy_to_inner, read_full_body,
    read_http_head, write_error_xml, xml_escape,
};
use contracts::{
    ObjectService,
    branch::{BranchId, BranchSelector, MAIN_BRANCH},
    containers::Directory,
};
use model::{ChunkId, DatasetId, Error, ObjectCondition, Result};
use std::{collections::BTreeMap, net::SocketAddr, sync::Arc};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, TcpStream},
    sync::watch,
};

pub const HDR_GAMJA_BRANCH: &str = "x-gamja-branch";
pub const HDR_GAMJA_AS_OF: &str = "x-gamja-as-of";
const BRANCH_ENVELOPE_PREFIX: &str = "\x1ebr\x1e";

#[derive(Clone)]
pub(crate) struct BranchProxyState {
    pub objects: Arc<dyn ObjectService>,
    pub catalog: Arc<dyn Directory + Send + Sync>,
    pub buckets: BTreeMap<String, DatasetId>,
    pub static_credentials: Vec<s3::Credential>,
    pub authority: Option<Arc<auth::Authority>>,
    pub quarantine: Arc<auth::QuarantineSet>,
    pub writers: Arc<crate::shield::RecentWriterTracker>,
    pub inner_s3_addr: SocketAddr,
}

/// Parse and validate `x-gamja-branch` and `x-gamja-as-of` from HTTP headers.
pub fn parse_branch_headers(headers: &[(String, String)]) -> Result<BranchSelector> {
    let mut branch_name: Option<String> = None;
    let mut as_of_ms: Option<u64> = None;
    let mut seen_branch = false;
    let mut seen_as_of = false;

    for (k, v) in headers {
        if k.eq_ignore_ascii_case(HDR_GAMJA_BRANCH) {
            if seen_branch {
                return Err(Error::InvalidArgument("duplicate x-gamja-branch header"));
            }
            seen_branch = true;
            let trimmed = v.trim();
            let parsed = BranchId::parse(trimmed)?;
            if !parsed.is_main() {
                branch_name = Some(parsed.as_str().to_owned());
            }
        } else if k.eq_ignore_ascii_case(HDR_GAMJA_AS_OF) {
            if seen_as_of {
                return Err(Error::InvalidArgument("duplicate x-gamja-as-of header"));
            }
            seen_as_of = true;
            let trimmed = v.trim();
            if trimmed.eq_ignore_ascii_case("latest") {
                as_of_ms = None;
            } else if !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit()) {
                let ts = trimmed
                    .parse::<u64>()
                    .map_err(|_| Error::InvalidArgument("invalid x-gamja-as-of timestamp"))?;
                as_of_ms = Some(ts);
            } else {
                return Err(Error::InvalidArgument(
                    "x-gamja-as-of must be a Unix millisecond integer or 'latest'",
                ));
            }
        }
    }

    Ok(BranchSelector {
        branch_name,
        as_of_ms,
    })
}

fn encode_branch_key_envelope(selector: &BranchSelector, key: &str) -> Result<String> {
    selector.validate()?;
    if key.contains('\x1e') {
        return Err(Error::InvalidArgument(
            "object key must not contain control separator",
        ));
    }
    let branch = selector.branch_name.as_deref().unwrap_or(MAIN_BRANCH);
    let as_of = selector
        .as_of_ms
        .map(|ts| ts.to_string())
        .unwrap_or_default();
    Ok(format!(
        "{BRANCH_ENVELOPE_PREFIX}{branch}\x1e{as_of}\x1e{key}"
    ))
}

fn strip_branch_prefix<'a>(raw_key: &'a str, selector: &BranchSelector) -> &'a str {
    let branch = selector.branch_name.as_deref().unwrap_or(MAIN_BRANCH);
    let as_of = selector
        .as_of_ms
        .map(|ts| ts.to_string())
        .unwrap_or_default();
    let expected = format!("{BRANCH_ENVELOPE_PREFIX}{branch}\x1e{as_of}\x1e");
    raw_key.strip_prefix(&expected).unwrap_or(raw_key)
}

pub(crate) async fn serve_branch_proxy(
    listener: TcpListener,
    state: Arc<BranchProxyState>,
    mut stopping: watch::Receiver<bool>,
) -> Result<()> {
    loop {
        tokio::select! {
            biased;
            _ = stopping.changed() => {
                if *stopping.borrow() {
                    return Ok(());
                }
            }
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    handle_connection(stream, st).await;
                });
            }
        }
    }
}

async fn handle_connection(mut client: TcpStream, state: Arc<BranchProxyState>) {
    let (buf, head_end) = match read_http_head(&mut client).await {
        Ok(v) => v,
        Err(err) => {
            write_error_xml(
                &mut client,
                400,
                "Bad Request",
                "InvalidArgument",
                &err.to_string(),
            )
            .await;
            return;
        }
    };
    let head_bytes = &buf[..head_end];
    let body_prefix = &buf[head_end + 4..];

    let (method, target, headers) = match parse_request_head(head_bytes) {
        Ok(v) => v,
        Err(err) => {
            write_error_xml(
                &mut client,
                400,
                "Bad Request",
                "InvalidArgument",
                &err.to_string(),
            )
            .await;
            return;
        }
    };

    let selector = match parse_branch_headers(&headers) {
        Ok(s) => s,
        Err(err) => {
            write_error_xml(
                &mut client,
                400,
                "Bad Request",
                "InvalidArgument",
                &err.to_string(),
            )
            .await;
            return;
        }
    };

    let (raw_path, _) = target.split_once('?').unwrap_or((target.as_str(), ""));
    if let Ok(decoded_path) = percent_decode(raw_path)
        && decoded_path.contains('\x1e')
    {
        write_error_xml(
            &mut client,
            400,
            "Bad Request",
            "InvalidArgument",
            "object key must not contain control separator",
        )
        .await;
        return;
    }

    if selector.is_main_latest() {
        proxy_to_inner(&mut client, head_bytes, body_prefix, state.inner_s3_addr).await;
        return;
    }

    let body = match read_full_body(&mut client, &headers, body_prefix).await {
        Ok(b) => b,
        Err(err) => {
            write_error_xml(
                &mut client,
                400,
                "Bad Request",
                "InvalidArgument",
                &err.to_string(),
            )
            .await;
            return;
        }
    };
    let req = RawHttpRequest {
        method,
        target,
        headers,
        body,
    };
    handle_branched_request(&mut client, &state, &selector, &req).await;
}

async fn handle_branched_request(
    client: &mut TcpStream,
    state: &BranchProxyState,
    selector: &BranchSelector,
    req: &RawHttpRequest,
) {
    let (bucket, key_opt, query) = match parse_bucket_key_query(req) {
        Ok(v) => v,
        Err(err) => {
            write_error_xml(
                client,
                400,
                "Bad Request",
                "InvalidArgument",
                &err.to_string(),
            )
            .await;
            return;
        }
    };
    if let Err((status, reason, code, msg)) = authorize_and_verify(
        state.authority.as_deref(),
        &state.quarantine,
        &state.writers,
        &state.static_credentials,
        req,
        &bucket,
        key_opt.as_deref(),
    )
    .await
    {
        write_error_xml(client, status, reason, code, &msg).await;
        return;
    }

    let is_write = !matches!(req.method.as_str(), "GET" | "HEAD");
    if is_write && selector.as_of_ms.is_some() {
        write_error_xml(
            client,
            400,
            "Bad Request",
            "InvalidArgument",
            "cannot mutate historical x-gamja-as-of branch view",
        )
        .await;
        return;
    }

    let ds = match resolve_bucket_dataset(state, &bucket).await {
        Ok(d) => d,
        Err(Error::NotFound) => {
            write_error_xml(client, 404, "Not Found", "NoSuchBucket", "bucket not found").await;
            return;
        }
        Err(err) => {
            write_error_xml(
                client,
                500,
                "Internal Server Error",
                "InternalError",
                &err.to_string(),
            )
            .await;
            return;
        }
    };

    let branch_hdr = branch_response_headers(selector);
    match (req.method.as_str(), key_opt) {
        ("GET", None) => {
            let prefix = query.get("prefix").cloned().unwrap_or_default();
            let after = query
                .get("continuation-token")
                .or_else(|| query.get("marker"))
                .cloned();
            let limit = query
                .get("max-keys")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(128)
                .clamp(1, 128);
            let env_prefix = match encode_branch_key_envelope(selector, &prefix) {
                Ok(p) => p,
                Err(err) => {
                    write_error_xml(
                        client,
                        400,
                        "Bad Request",
                        "InvalidArgument",
                        &err.to_string(),
                    )
                    .await;
                    return;
                }
            };
            let env_after = match after
                .as_deref()
                .map(|a| encode_branch_key_envelope(selector, a))
                .transpose()
            {
                Ok(a) => a,
                Err(err) => {
                    write_error_xml(
                        client,
                        400,
                        "Bad Request",
                        "InvalidArgument",
                        &err.to_string(),
                    )
                    .await;
                    return;
                }
            };
            let objects = Arc::clone(&state.objects);
            let page_res = tokio::task::spawn_blocking(move || {
                objects.list_objects(ds, &env_prefix, env_after.as_deref(), limit)
            })
            .await;
            match page_res {
                Ok(Ok(page)) => {
                    let mut contents = String::new();
                    for obj in &page.objects {
                        let clean_key = strip_branch_prefix(&obj.key, selector);
                        let etag = chunk_etag(obj.content_hash);
                        contents.push_str(&format!(
                            "<Contents><Key>{}</Key><Size>{}</Size><ETag>\"{}\"</ETag></Contents>",
                            xml_escape(clean_key),
                            obj.size,
                            xml_escape(&etag)
                        ));
                    }
                    let truncated = page.next_cursor.is_some();
                    let next_xml = page
                        .next_cursor
                        .as_deref()
                        .map(|c| {
                            format!(
                                "<NextContinuationToken>{}</NextContinuationToken>",
                                xml_escape(strip_branch_prefix(c, selector))
                            )
                        })
                        .unwrap_or_default();
                    let xml = format!(
                        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult><Name>{}</Name><Prefix>{}</Prefix><KeyCount>{}</KeyCount><MaxKeys>{}</MaxKeys><IsTruncated>{}</IsTruncated>{}{}</ListBucketResult>",
                        xml_escape(&bucket),
                        xml_escape(&prefix),
                        page.objects.len(),
                        limit,
                        truncated,
                        next_xml,
                        contents
                    );
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/xml\r\nContent-Length: {}\r\n{}Connection: close\r\n\r\n",
                        xml.len(),
                        branch_hdr
                    );
                    let _ = client.write_all(hdr.as_bytes()).await;
                    let _ = client.write_all(xml.as_bytes()).await;
                }
                Ok(Err(err)) => map_object_error(client, err).await,
                Err(_) => {
                    write_error_xml(
                        client,
                        500,
                        "Internal Server Error",
                        "InternalError",
                        "worker failed",
                    )
                    .await
                }
            }
        }
        ("HEAD", Some(key)) => {
            let env_key = match encode_branch_key_envelope(selector, &key) {
                Ok(k) => k,
                Err(err) => {
                    write_error_xml(
                        client,
                        400,
                        "Bad Request",
                        "InvalidArgument",
                        &err.to_string(),
                    )
                    .await;
                    return;
                }
            };
            let objects = Arc::clone(&state.objects);
            let res = tokio::task::spawn_blocking(move || objects.head_object(ds, &env_key)).await;
            match res {
                Ok(Ok(info)) => {
                    let etag = chunk_etag(info.content_hash);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"{}\"\r\n{}Connection: close\r\n\r\n",
                        info.size, etag, branch_hdr
                    );
                    let _ = client.write_all(hdr.as_bytes()).await;
                }
                Ok(Err(err)) => map_object_error(client, err).await,
                Err(_) => {
                    write_error_xml(
                        client,
                        500,
                        "Internal Server Error",
                        "InternalError",
                        "worker failed",
                    )
                    .await
                }
            }
        }
        ("GET", Some(key)) => {
            let env_key = match encode_branch_key_envelope(selector, &key) {
                Ok(k) => k,
                Err(err) => {
                    write_error_xml(
                        client,
                        400,
                        "Bad Request",
                        "InvalidArgument",
                        &err.to_string(),
                    )
                    .await;
                    return;
                }
            };
            let objects = Arc::clone(&state.objects);
            let res = tokio::task::spawn_blocking(move || {
                let info = objects.head_object(ds, &env_key)?;
                let mut out = Vec::with_capacity(info.size as usize);
                objects.get_range(&info, 0, info.size, &mut out)?;
                Ok::<_, Error>((info, out))
            })
            .await;
            match res {
                Ok(Ok((info, data))) => {
                    let etag = chunk_etag(info.content_hash);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nETag: \"{}\"\r\n{}Connection: close\r\n\r\n",
                        data.len(),
                        etag,
                        branch_hdr
                    );
                    let _ = client.write_all(hdr.as_bytes()).await;
                    let _ = client.write_all(&data).await;
                }
                Ok(Err(err)) => map_object_error(client, err).await,
                Err(_) => {
                    write_error_xml(
                        client,
                        500,
                        "Internal Server Error",
                        "InternalError",
                        "worker failed",
                    )
                    .await
                }
            }
        }
        ("PUT", Some(key)) => {
            let env_key = match encode_branch_key_envelope(selector, &key) {
                Ok(k) => k,
                Err(err) => {
                    write_error_xml(
                        client,
                        400,
                        "Bad Request",
                        "InvalidArgument",
                        &err.to_string(),
                    )
                    .await;
                    return;
                }
            };
            let objects = Arc::clone(&state.objects);
            let payload = req.body.clone();
            let res = tokio::task::spawn_blocking(move || {
                objects.put_object_bytes(ds, &env_key, &payload, ObjectCondition::Any, &[])
            })
            .await;
            match res {
                Ok(Ok(info)) => {
                    let etag = chunk_etag(info.content_hash);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nETag: \"{}\"\r\n{}Connection: close\r\n\r\n",
                        etag, branch_hdr
                    );
                    let _ = client.write_all(hdr.as_bytes()).await;
                }
                Ok(Err(err)) => map_object_error(client, err).await,
                Err(_) => {
                    write_error_xml(
                        client,
                        500,
                        "Internal Server Error",
                        "InternalError",
                        "worker failed",
                    )
                    .await
                }
            }
        }
        ("DELETE", Some(key)) => {
            let env_key = match encode_branch_key_envelope(selector, &key) {
                Ok(k) => k,
                Err(err) => {
                    write_error_xml(
                        client,
                        400,
                        "Bad Request",
                        "InvalidArgument",
                        &err.to_string(),
                    )
                    .await;
                    return;
                }
            };
            let objects = Arc::clone(&state.objects);
            let res = tokio::task::spawn_blocking(move || {
                objects.delete_object(ds, &env_key, ObjectCondition::Any)
            })
            .await;
            match res {
                Ok(Ok(())) | Ok(Err(Error::NotFound)) => {
                    let hdr = format!(
                        "HTTP/1.1 204 No Content\r\n{}Connection: close\r\n\r\n",
                        branch_hdr
                    );
                    let _ = client.write_all(hdr.as_bytes()).await;
                }
                Ok(Err(err)) => map_object_error(client, err).await,
                Err(_) => {
                    write_error_xml(
                        client,
                        500,
                        "Internal Server Error",
                        "InternalError",
                        "worker failed",
                    )
                    .await
                }
            }
        }
        _ => {
            write_error_xml(
                client,
                405,
                "Method Not Allowed",
                "MethodNotAllowed",
                "unsupported branch S3 operation",
            )
            .await;
        }
    }
}

fn chunk_etag(hash: Option<ChunkId>) -> String {
    match hash {
        Some(h) => auth::sigv4::hex_encode_lower(&h.0),
        None => String::new(),
    }
}

async fn resolve_bucket_dataset(state: &BranchProxyState, bucket: &str) -> Result<DatasetId> {
    if let Some(&ds) = state.buckets.get(bucket) {
        return Ok(ds);
    }
    let catalog = Arc::clone(&state.catalog);
    let bname = bucket.to_owned();
    tokio::task::spawn_blocking(move || catalog.bucket(&bname))
        .await
        .map_err(|_| Error::ResourceExhausted("catalog lookup worker failed".into()))?
}
