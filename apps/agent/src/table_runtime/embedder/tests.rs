#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
};

fn read_http_request(stream: &mut std::net::TcpStream) -> Option<String> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let mut hdr_end = None;
    let mut content_len = 0usize;
    while let Ok(n) = stream.read(&mut buf) {
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        if hdr_end.is_none()
            && let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n")
        {
            hdr_end = Some(pos + 4);
            for line in String::from_utf8_lossy(&raw[..pos]).split("\r\n") {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
        }
        if let Some(end) = hdr_end
            && raw.len() >= end + content_len
        {
            break;
        }
    }
    hdr_end.map(|_| String::from_utf8_lossy(&raw).into_owned())
}

#[test]
fn ssrf_guard_and_secret_redaction() -> Result<()> {
    let bad = EmbedEndpointConfig {
        endpoint_url: "http://169.254.169.254/latest/meta-data".into(),
        model: "m".into(),
        api_key: Some("sk-secret-value-1234".into()),
        dimensions: 4,
        allow_local_loopback: true,
    };
    assert!(HttpChunkEmbedder::new(&bad).is_err());

    let valid = EmbedEndpointConfig {
        endpoint_url: "http://127.0.0.1:8080/v1/embeddings".into(),
        model: "text-embedding-3-small".into(),
        api_key: Some("sk-secret-value-1234".into()),
        dimensions: 4,
        allow_local_loopback: true,
    };
    let embedder = HttpChunkEmbedder::new(&valid)?;
    let dbg = format!("{embedder:?}");
    assert!(!dbg.contains("sk-secret-value-1234"));
    assert!(dbg.contains("[REDACTED]"));
    assert!(
        !embedder
            .scrub_secret("Bearer sk-secret-value-1234 denied".into())
            .contains("sk-secret-value-1234")
    );
    Ok(())
}

#[test]
fn custom_dns_resolver_enforces_ssrf_and_pins_resolved_ip() -> Result<()> {
    let rt = embed_runtime()?;
    let resolve = |resolver: &SsrfSafeDnsResolver, host: &str| {
        let name: Name = host.parse().expect("valid DNS name");
        rt.block_on(resolver.resolve(name))
            .map(|addrs| addrs.collect::<Vec<_>>())
    };

    // Reject loopback when allow_local_loopback = false.
    let r_no_loop = SsrfSafeDnsResolver::with_override(
        true,
        false,
        vec![SocketAddr::from(([127, 0, 0, 1], 443))],
    );
    assert!(resolve(&r_no_loop, "evil.example.com").is_err());

    // Reject IPv6 loopback and IPv4-mapped loopback when allow_local_loopback = false.
    let r_v6_loop = SsrfSafeDnsResolver::with_override(
        true,
        false,
        vec![SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 443)],
    );
    assert!(resolve(&r_v6_loop, "evil.example.com").is_err());

    let r_mapped_loop = SsrfSafeDnsResolver::with_override(
        true,
        false,
        vec![SocketAddr::new(
            IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped()),
            443,
        )],
    );
    assert!(resolve(&r_mapped_loop, "evil.example.com").is_err());

    // Reject private / link-local / CGNAT / ULA targets even over HTTPS.
    for forbidden_ip in [
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
        IpAddr::V4(Ipv4Addr::new(172, 16, 0, 5)),
        IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6("fe80::1".parse().expect("valid v6")),
        IpAddr::V6("fd00::1".parse().expect("valid v6")),
    ] {
        let resolver = SsrfSafeDnsResolver::with_override(
            true,
            true,
            vec![SocketAddr::new(forbidden_ip, 443)],
        );
        assert!(
            resolve(&resolver, "rebind.example.com").is_err(),
            "expected {forbidden_ip} to be rejected"
        );
    }

    // Reject mixed public + private DNS responses (fail closed).
    let r_mixed = SsrfSafeDnsResolver::with_override(
        true,
        true,
        vec![
            SocketAddr::from(([93, 184, 216, 34], 443)),
            SocketAddr::from(([169, 254, 169, 254], 443)),
        ],
    );
    assert!(resolve(&r_mixed, "mixed.example.com").is_err());

    // Reject empty resolution and non-HTTPS public resolution.
    let r_empty = SsrfSafeDnsResolver::with_override(true, true, Vec::new());
    assert!(resolve(&r_empty, "empty.example.com").is_err());

    let r_plain_public = SsrfSafeDnsResolver::with_override(
        false,
        true,
        vec![SocketAddr::from(([93, 184, 216, 34], 80))],
    );
    assert!(resolve(&r_plain_public, "localhost").is_err());

    // Pin verified public IP addresses when valid.
    let expected = vec![SocketAddr::from(([93, 184, 216, 34], 443))];
    let r_ok = SsrfSafeDnsResolver::with_override(true, false, expected.clone());
    assert_eq!(
        resolve(&r_ok, "api.openai.com").expect("valid public resolution"),
        expected
    );

    // Pin loopback via DNS override on an HttpChunkEmbedder request to localhost.
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let req_txt = read_http_request(&mut stream).expect("http request");
        assert!(req_txt.contains("POST /v1/embeddings HTTP/1.1"));
        let json = r#"{"data":[{"index":0,"embedding":[0.25,0.75]}]}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
            json.len()
        );
        stream.write_all(resp.as_bytes()).expect("write");
        let _ = stream.flush();
    });

    let cfg = EmbedEndpointConfig {
        endpoint_url: format!("http://localhost:{}/v1/embeddings", addr.port()),
        model: "m".into(),
        api_key: None,
        dimensions: 2,
        allow_local_loopback: true,
    };
    let embedder = HttpChunkEmbedder::new(&cfg)?.with_dns_override(vec![addr])?;
    let vecs = embedder.embed_batch(&["pinned"])?;
    assert_eq!(vecs, vec![vec![0.25, 0.75]]);
    server.join().expect("server thread");
    Ok(())
}

#[test]
fn posts_openai_embeddings_and_handles_chunked_and_errors() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let handle = std::thread::spawn(move || {
        for idx in 0..2 {
            let (mut stream, _) = listener.accept().expect("accept");
            let req_txt = read_http_request(&mut stream).expect("http request");
            assert!(req_txt.contains("POST /v1/embeddings HTTP/1.1"));
            assert!(
                req_txt.contains("authorization: Bearer sk-test-9876")
                    || req_txt.contains("Authorization: Bearer sk-test-9876")
            );
            if idx == 0 {
                let json = r#"{"data":[{"index":1,"embedding":[0.0,1.0,0.0,0.0]},{"index":0,"embedding":[1.0,0.0,0.0,0.0]}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{json}\r\n0\r\n\r\n",
                    json.len()
                );
                stream.write_all(resp.as_bytes()).expect("write");
            } else {
                let body = "upstream error sk-test-9876";
                let resp = format!(
                    "HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).expect("write");
            }
            let _ = stream.flush();
            let _ = stream.shutdown(std::net::Shutdown::Write);
        }
    });

    let cfg = EmbedEndpointConfig {
        endpoint_url: format!("http://{addr}/v1/embeddings"),
        model: "nomic-embed-text".into(),
        api_key: Some("sk-test-9876".into()),
        dimensions: 4,
        allow_local_loopback: true,
    };
    let embedder = HttpChunkEmbedder::new(&cfg)?;
    let vecs = embedder.embed_batch(&["alpha", "beta"])?;
    assert_eq!(
        vecs,
        vec![vec![1.0, 0.0, 0.0, 0.0], vec![0.0, 1.0, 0.0, 0.0]]
    );

    let err = embedder.embed_batch(&["gamma"]).expect_err("expected 503");
    let msg = err.to_string();
    assert!(
        !msg.contains("sk-test-9876"),
        "secret leaked in error: {msg}"
    );
    handle.join().expect("server thread");
    Ok(())
}

#[test]
fn reuses_http_keep_alive_connection_across_batches() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("single keep-alive accept");
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        for step in 0..3 {
            let req_txt = read_http_request(&mut stream).expect("request on pooled socket");
            assert!(req_txt.contains("POST /v1/embeddings HTTP/1.1"));
            let json = format!(
                r#"{{"data":[{{"index":0,"embedding":[{}.0,1.0]}}]}}"#,
                step + 1
            );
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{json}",
                json.len()
            );
            stream.write_all(resp.as_bytes()).expect("write");
            stream.flush().expect("flush");
        }
    });

    let cfg = EmbedEndpointConfig {
        endpoint_url: format!("http://{addr}/v1/embeddings"),
        model: "nomic-embed-text".into(),
        api_key: None,
        dimensions: 2,
        allow_local_loopback: true,
    };
    let embedder = HttpChunkEmbedder::new(&cfg)?;
    assert_eq!(embedder.embed_batch(&["one"])?, vec![vec![1.0, 1.0]]);
    assert_eq!(embedder.embed_batch(&["two"])?, vec![vec![2.0, 1.0]]);

    // Also verify calling inside an active Tokio runtime shares the same keep-alive pool.
    let rt_ct = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let third = rt_ct.block_on(async { embedder.embed_batch(&["three"]) })?;
    assert_eq!(third, vec![vec![3.0, 1.0]]);

    handle.join().expect("server thread");
    Ok(())
}

#[test]
fn rejects_redirects_and_oversized_responses() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let handle = std::thread::spawn(move || {
        // 1. 302 redirect attempt to metadata IP must not be followed.
        {
            let (mut stream, _) = listener.accept().expect("accept 1");
            let _ = read_http_request(&mut stream);
            let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data\r\nContent-Length: 8\r\nConnection: close\r\n\r\nredirect";
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
        // 2. Oversized Content-Length header (> 16 MiB) rejected before buffering.
        {
            let (mut stream, _) = listener.accept().expect("accept 2");
            let _ = read_http_request(&mut stream);
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                MAX_EMBED_RESPONSE_BYTES + 1
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
        // 3. Oversized chunked body (> 16 MiB) without Content-Length rejected while streaming.
        {
            let (mut stream, _) = listener.accept().expect("accept 3");
            let _ = read_http_request(&mut stream);
            let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
            let _ = stream.write_all(head.as_bytes());
            let chunk_data = vec![b'a'; 1024 * 1024];
            let chunk_hdr = format!("{:x}\r\n", chunk_data.len());
            for _ in 0..17 {
                if stream.write_all(chunk_hdr.as_bytes()).is_err()
                    || stream.write_all(&chunk_data).is_err()
                    || stream.write_all(b"\r\n").is_err()
                {
                    break;
                }
            }
            let _ = stream.flush();
        }
    });

    let cfg = EmbedEndpointConfig {
        endpoint_url: format!("http://{addr}/v1/embeddings"),
        model: "nomic-embed-text".into(),
        api_key: None,
        dimensions: 2,
        allow_local_loopback: true,
    };
    let embedder = HttpChunkEmbedder::new(&cfg)?;

    let err_redir = embedder
        .embed_batch(&["redir"])
        .expect_err("expected 302 rejection");
    assert!(
        matches!(err_redir, Error::Backend(_)) && err_redir.to_string().contains("HTTP 302"),
        "unexpected redirect error: {err_redir}"
    );

    let err_cl = embedder
        .embed_batch(&["oversize-cl"])
        .expect_err("expected oversized content-length rejection");
    assert!(
        matches!(err_cl, Error::ResourceExhausted(_)),
        "unexpected content-length error: {err_cl}"
    );

    let err_chunked = embedder
        .embed_batch(&["oversize-chunked"])
        .expect_err("expected oversized chunked rejection");
    assert!(
        matches!(err_chunked, Error::ResourceExhausted(_)),
        "unexpected chunked error: {err_chunked}"
    );

    handle.join().expect("server thread");
    Ok(())
}

#[test]
fn validates_response_shape_and_handles_timeout() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;

    let handle = std::thread::spawn(move || {
        // 1. Dimension mismatch.
        {
            let (mut stream, _) = listener.accept().expect("accept 1");
            let _ = read_http_request(&mut stream);
            let json = r#"{"data":[{"index":0,"embedding":[1.0]}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
        // 2. Duplicate index.
        {
            let (mut stream, _) = listener.accept().expect("accept 2");
            let _ = read_http_request(&mut stream);
            let json =
                r#"{"data":[{"index":0,"embedding":[1.0,2.0]},{"index":0,"embedding":[3.0,4.0]}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{json}",
                json.len()
            );
            let _ = stream.write_all(resp.as_bytes());
            let _ = stream.flush();
        }
        // 3. Stalled response to trigger request timeout.
        {
            let (mut stream, _) = listener.accept().expect("accept 3");
            let _ = read_http_request(&mut stream);
            std::thread::sleep(Duration::from_millis(250));
        }
    });

    let cfg = EmbedEndpointConfig {
        endpoint_url: format!("http://{addr}/v1/embeddings"),
        model: "nomic-embed-text".into(),
        api_key: None,
        dimensions: 2,
        allow_local_loopback: true,
    };
    let embedder = HttpChunkEmbedder::new(&cfg)?.with_timeout(Duration::from_millis(80));

    let err_dim = embedder
        .embed_batch(&["dim"])
        .expect_err("expected dimension mismatch");
    assert!(matches!(err_dim, Error::InvalidArgument(_)));

    let err_dup = embedder
        .embed_batch(&["a", "b"])
        .expect_err("expected duplicate index");
    assert!(matches!(err_dup, Error::InvalidArgument(_)));

    let err_timeout = embedder
        .embed_batch(&["slow"])
        .expect_err("expected request timeout");
    assert!(matches!(err_timeout, Error::Backend(_)));

    handle.join().expect("server thread");
    Ok(())
}
