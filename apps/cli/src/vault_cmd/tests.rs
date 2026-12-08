use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
};

#[test]
fn vault_run_injects_secrets_zero_disk_into_child_env() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock vault");
    let port = listener.local_addr().expect("addr").port();
    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 2048];
        let n = stream.read(&mut buf).expect("read req");
        let req = String::from_utf8_lossy(&buf[..n]);
        assert!(req.contains("GET /v1/secret/data/app/db HTTP/1.1"), "{req}");
        assert!(
            req.to_ascii_lowercase()
                .contains("x-vault-token: tok-zero-disk"),
            "{req}"
        );
        let body = r#"{"data":{"data":{"DB_PASS":"s3cr3t-pass","DB_PORT":5432}}}"#;
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(resp.as_bytes()).expect("write resp");
    });

    let args = [
        "--addr",
        &format!("http://127.0.0.1:{port}"),
        "--token",
        "tok-zero-disk",
        "--path",
        "app/db",
        "--",
        "/bin/sh",
        "-c",
        "test \"$DB_PASS\" = \"s3cr3t-pass\" && test \"$DB_PORT\" = \"5432\"",
    ]
    .into_iter()
    .map(OsString::from)
    .collect::<Vec<_>>();

    cmd_run(&args).expect("vault run child succeeded with injected env");
    server.join().expect("server thread");
}

#[test]
fn vault_put_and_get_reject_missing_args() {
    let err = cmd_put(&[OsString::from("app/db")], OutputFormat::Json).unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)));
    let err = cmd_run(&[OsString::from("--path"), OsString::from("a")]).unwrap_err();
    assert!(matches!(err, Error::InvalidArgument(_)));
}

#[test]
fn vault_init_and_unseal_send_operator_token_to_sealed_vault() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock sealed vault");
    let port = listener.local_addr().expect("addr").port();
    let server = thread::spawn(move || {
        for (expected_path, body) in [
            (
                "/v1/sys/init",
                r#"{"initialized":true,"sealed":true,"shares":["1:abc"]}"#,
            ),
            (
                "/v1/sys/unseal",
                r#"{"sealed":false,"progress":1,"threshold":1}"#,
            ),
        ] {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).expect("read");
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(
                req.contains(&format!("POST {expected_path} HTTP/1.1")),
                "{req}"
            );
            let (status, payload) = if req.to_ascii_lowercase().contains("x-vault-token: op-tok") {
                ("200 OK", body)
            } else {
                ("401 Unauthorized", r#"{"error":"unauthorized"}"#)
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                payload.len()
            );
            stream.write_all(resp.as_bytes()).expect("write");
        }
    });
    let addr = format!("http://127.0.0.1:{port}");
    let init_args: Vec<_> = ["--addr", &addr, "--token", "op-tok"]
        .into_iter()
        .map(OsString::from)
        .collect();
    cmd_init(&init_args, OutputFormat::Json).expect("init with operator token succeeds");
    let unseal_args: Vec<_> = ["1:abc", "--addr", &addr, "--token", "op-tok"]
        .into_iter()
        .map(OsString::from)
        .collect();
    cmd_unseal(&unseal_args, OutputFormat::Json).expect("unseal with operator token succeeds");
    server.join().expect("server thread");
}
