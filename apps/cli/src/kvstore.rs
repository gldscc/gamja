//! `gamja kvstore` CLI management subcommands (`create`, `list`, `get`, `delete`)
//! calling the Gamja native `/v1/kvstore/clusters` JSON API.

use crate::{
    http_client::{HttpResponse, http_post_json, http_request},
    output::{OutputFormat, print_output},
    text,
};
use model::{Error, Result};
use serde_json::{Value, json};
use std::{collections::BTreeMap, env, ffi::OsString, time::Duration};

const DEFAULT_KVSTORE_API_ADDR: &str = "https://localhost";
const HTTP_TIMEOUT: Duration = Duration::from_secs(15);

pub fn run(args: &[OsString], format: OutputFormat) -> Result<()> {
    let [sub_os, rest @ ..] = args else {
        return Err(Error::InvalidArgument(usage().into()));
    };
    match text(sub_os)? {
        "create" => cmd_create(rest, format),
        "list" => cmd_list(rest, format),
        "get" => cmd_get(rest, format),
        "delete" => cmd_delete(rest, format),
        "-h" | "--help" | "help" => {
            println!("{}", usage());
            Ok(())
        }
        other => Err(Error::InvalidArgument(
            format!("unknown kvstore subcommand `{other}`\n{}", usage()).into(),
        )),
    }
}

fn usage() -> &'static str {
    "Usage:\n  gamja kvstore create <cluster-id> [--engine <kvstore|valkey>] [--tls <true|false>] [--tag <k=v>...] [--addr <url>] [--token <tok>]\n  gamja kvstore list [--limit <1..100>] [--next-token <token>] [--addr <url>] [--token <tok>]\n  gamja kvstore get <cluster-id> [--addr <url>] [--token <tok>]\n  gamja kvstore delete <cluster-id> [--addr <url>] [--token <tok>]\nRESP uses the configured shared Edge endpoint and sessions are namespace-scoped until per-cluster binding lands (https://github.com/sigee-hub/gamja/issues/1452). Use the returned next_token for the next list page."
}

#[derive(Default)]
struct KvstoreOpts {
    addr: Option<String>,
    token: Option<String>,
}

impl KvstoreOpts {
    fn resolve_addr(&self) -> String {
        self.addr
            .clone()
            .or_else(|| env::var("GAMJA_KVSTORE_API_URL").ok())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| DEFAULT_KVSTORE_API_ADDR.to_owned())
            .trim_end_matches('/')
            .to_owned()
    }

    fn resolve_token(&self) -> Option<String> {
        self.token
            .clone()
            .or_else(|| env::var("GAMJA_KVSTORE_TOKEN").ok())
            .or_else(|| env::var("GAMJA_TOKEN").ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    }

    fn auth_header(&self) -> Option<String> {
        self.resolve_token().map(|tok| {
            if tok.starts_with("Bearer ") || tok.starts_with("bearer ") {
                tok
            } else {
                format!("Bearer {tok}")
            }
        })
    }
}

fn consume_common_opt(
    flag: &str,
    args: &[OsString],
    idx: &mut usize,
    opts: &mut KvstoreOpts,
) -> Result<bool> {
    match flag {
        "--addr" => {
            *idx += 1;
            let val = args
                .get(*idx)
                .ok_or_else(|| Error::InvalidArgument("--addr requires a value".into()))?;
            opts.addr = Some(text(val)?.to_owned());
            Ok(true)
        }
        "--token" => {
            *idx += 1;
            let val = args
                .get(*idx)
                .ok_or_else(|| Error::InvalidArgument("--token requires a value".into()))?;
            opts.token = Some(text(val)?.to_owned());
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn cmd_create(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut opts = KvstoreOpts::default();
    let mut cluster_id: Option<String> = None;
    let mut engine: Option<String> = None;
    let mut tls_enabled: Option<bool> = None;
    let mut tags = BTreeMap::new();

    let mut i = 0;
    while i < args.len() {
        let s = text(&args[i])?;
        if consume_common_opt(s, args, &mut i, &mut opts)? {
            i += 1;
            continue;
        }
        match s {
            "--engine" => {
                i += 1;
                engine = Some(next_str(args, i, "--engine")?.to_owned());
            }
            "--tls" => {
                i += 1;
                let raw = next_str(args, i, "--tls")?;
                tls_enabled = Some(match raw {
                    "true" | "1" => true,
                    "false" | "0" => false,
                    _ => {
                        return Err(Error::InvalidArgument(
                            "--tls must be 'true' or 'false'".into(),
                        ));
                    }
                });
            }
            "--tag" => {
                i += 1;
                let raw = next_str(args, i, "--tag")?;
                let Some((k, v)) = raw.split_once('=') else {
                    return Err(Error::InvalidArgument(
                        "--tag must be formatted as k=v".into(),
                    ));
                };
                tags.insert(k.to_owned(), v.to_owned());
            }
            other if !other.starts_with('-') && cluster_id.is_none() => {
                cluster_id = Some(other.to_owned());
            }
            other => {
                return Err(Error::InvalidArgument(
                    format!("unexpected argument `{other}`").into(),
                ));
            }
        }
        i += 1;
    }

    let cluster_id = cluster_id
        .ok_or_else(|| Error::InvalidArgument("kvstore create requires <cluster-id>".into()))?;
    let mut payload = serde_json::Map::new();
    payload.insert("cluster_id".into(), json!(cluster_id));
    if let Some(eng) = engine {
        payload.insert("engine".into(), json!(eng));
    }
    if let Some(tls) = tls_enabled {
        payload.insert("tls_enabled".into(), json!(tls));
    }
    if !tags.is_empty() {
        payload.insert("tags".into(), json!(tags));
    }

    let url = format!("{}/v1/kvstore/clusters", opts.resolve_addr());
    let auth = opts.auth_header();
    let headers = auth_headers(auth.as_deref());
    let resp = http_post_json(&url, &headers, &Value::Object(payload), HTTP_TIMEOUT)?;
    render_api_response(resp, format)
}

fn cmd_list(args: &[OsString], format: OutputFormat) -> Result<()> {
    let mut opts = KvstoreOpts::default();
    let mut limit = None;
    let mut next_token = None;
    let mut i = 0;
    while i < args.len() {
        let s = text(&args[i])?;
        if consume_common_opt(s, args, &mut i, &mut opts)? {
            i += 1;
            continue;
        }
        match s {
            "--limit" if limit.is_none() => {
                i += 1;
                let raw = next_str(args, i, "--limit")?;
                let n = raw
                    .parse::<usize>()
                    .map_err(|_| Error::InvalidArgument("invalid --limit".into()))?;
                limit = Some(n);
            }
            "--next-token" if next_token.is_none() => {
                i += 1;
                next_token = Some(next_str(args, i, "--next-token")?.to_owned());
            }
            _ => {
                return Err(Error::InvalidArgument(
                    format!("unexpected argument `{s}`").into(),
                ));
            }
        }
        i += 1;
    }
    let mut params = Vec::new();
    if let Some(n) = limit {
        params.push(format!("limit={n}"));
    }
    if let Some(token) = next_token {
        params.push(format!(
            "next_token={}",
            model::encoding::uri_encode(token.as_bytes())
        ));
    }
    let mut url = format!("{}/v1/kvstore/clusters", opts.resolve_addr());
    if !params.is_empty() {
        url.push('?');
        url.push_str(&params.join("&"));
    }
    let auth = opts.auth_header();
    let headers = auth_headers(auth.as_deref());
    let resp = http_request("GET", &url, &headers, &[], HTTP_TIMEOUT)?;
    render_api_response(resp, format)
}

fn cmd_get(args: &[OsString], format: OutputFormat) -> Result<()> {
    let (cluster_id, opts) = parse_id_and_opts(args, "get")?;
    let url = format!("{}/v1/kvstore/clusters/{cluster_id}", opts.resolve_addr());
    let auth = opts.auth_header();
    let headers = auth_headers(auth.as_deref());
    let resp = http_request("GET", &url, &headers, &[], HTTP_TIMEOUT)?;
    render_api_response(resp, format)
}

fn cmd_delete(args: &[OsString], format: OutputFormat) -> Result<()> {
    let (cluster_id, opts) = parse_id_and_opts(args, "delete")?;
    let url = format!("{}/v1/kvstore/clusters/{cluster_id}", opts.resolve_addr());
    let auth = opts.auth_header();
    let headers = auth_headers(auth.as_deref());
    let resp = http_request("DELETE", &url, &headers, &[], HTTP_TIMEOUT)?;
    render_api_response(resp, format)
}

fn parse_id_and_opts(args: &[OsString], sub: &str) -> Result<(String, KvstoreOpts)> {
    let mut opts = KvstoreOpts::default();
    let mut cluster_id: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let s = text(&args[i])?;
        if consume_common_opt(s, args, &mut i, &mut opts)? {
            i += 1;
            continue;
        }
        if !s.starts_with('-') && cluster_id.is_none() {
            cluster_id = Some(s.to_owned());
        } else {
            return Err(Error::InvalidArgument(
                format!("unexpected argument `{s}`").into(),
            ));
        }
        i += 1;
    }
    let id = cluster_id.ok_or_else(|| {
        Error::InvalidArgument(format!("kvstore {sub} requires <cluster-id>").into())
    })?;
    if id.contains('/') || id.contains("..") {
        return Err(Error::InvalidArgument("invalid cluster-id".into()));
    }
    Ok((id, opts))
}

fn next_str<'a>(args: &'a [OsString], idx: usize, flag: &str) -> Result<&'a str> {
    let raw = args
        .get(idx)
        .ok_or_else(|| Error::InvalidArgument(format!("{flag} requires a value").into()))?;
    text(raw)
}

fn auth_headers(auth: Option<&str>) -> Vec<(&'static str, &str)> {
    match auth {
        Some(v) => vec![("Authorization", v)],
        None => Vec::new(),
    }
}

fn render_api_response(resp: HttpResponse, format: OutputFormat) -> Result<()> {
    let parsed: Value = serde_json::from_slice(&resp.body).unwrap_or_else(
        |_| json!({ "status": resp.status, "body": String::from_utf8_lossy(&resp.body) }),
    );
    if resp.status >= 400 {
        let msg = parsed
            .get("error")
            .and_then(|e| e.get("message"))
            .and_then(Value::as_str)
            .unwrap_or("kvstore API request failed")
            .to_owned();
        return match resp.status {
            401 | 403 => Err(Error::Unauthorized),
            404 => Err(Error::NotFound),
            409 => Err(Error::Conflict(msg.into())),
            400 => Err(Error::InvalidArgument(msg.into())),
            _ => Err(Error::backend_message(format!(
                "kvstore API returned HTTP {}: {msg}",
                resp.status
            ))),
        };
    }
    print_output(format, &parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn rejects_unknown_subcommand_and_missing_id() {
        assert!(run(&os(&["bogus"]), OutputFormat::Json).is_err());
        assert!(run(&os(&["create"]), OutputFormat::Json).is_err());
        assert!(run(&os(&["get"]), OutputFormat::Json).is_err());
        assert!(run(&os(&["delete"]), OutputFormat::Json).is_err());
        assert!(run(&os(&["get", "../escape"]), OutputFormat::Json).is_err());
    }

    #[test]
    fn help_succeeds() {
        run(&os(&["--help"]), OutputFormat::Json).expect("help");
    }

    #[test]
    fn create_list_get_delete_round_trip_over_http() {
        use std::io::{Read, Write};
        use std::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock server");
        let addr = format!("http://{}", listener.local_addr().expect("addr"));
        let handle = std::thread::spawn(move || {
            let mut seen = Vec::new();
            for _ in 0..5 {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).expect("read");
                let req = String::from_utf8_lossy(&buf[..n]);
                let first_line = req.lines().next().unwrap_or("").to_owned();
                seen.push(first_line.clone());
                let (status, body) = if first_line.starts_with("POST /v1/kvstore/clusters ") {
                    (
                        "201 Created",
                        r#"{"arn":"arn:gamja:kvstore:us-east-1:acme:cluster:c1","cluster_id":"c1","status":"available","engine":"kvstore","endpoint_host":"127.0.0.1","endpoint_port":6379,"tls_enabled":true}"#,
                    )
                } else if first_line.starts_with("GET /v1/kvstore/clusters?limit=1&next_token=c1 ")
                {
                    (
                        "200 OK",
                        r#"{"clusters":[{"cluster_id":"c2"}],"next_token":null}"#,
                    )
                } else if first_line.starts_with("GET /v1/kvstore/clusters ") {
                    (
                        "200 OK",
                        r#"{"clusters":[{"arn":"arn:gamja:kvstore:us-east-1:acme:cluster:c1","cluster_id":"c1","status":"available","engine":"kvstore","endpoint_host":"127.0.0.1","endpoint_port":6379,"tls_enabled":true}],"next_token":"c1"}"#,
                    )
                } else {
                    (
                        "200 OK",
                        r#"{"arn":"arn:gamja:kvstore:us-east-1:acme:cluster:c1","cluster_id":"c1","status":"available","engine":"kvstore","endpoint_host":"127.0.0.1","endpoint_port":6379,"tls_enabled":true}"#,
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).expect("write");
            }
            seen
        });

        run(
            &os(&[
                "create", "c1", "--tag", "env=dev", "--addr", &addr, "--token", "tok1",
            ]),
            OutputFormat::Json,
        )
        .expect("create");
        run(
            &os(&["list", "--addr", &addr, "--token", "tok1"]),
            OutputFormat::Table,
        )
        .expect("list");
        run(
            &os(&[
                "list",
                "--limit",
                "1",
                "--next-token",
                "c1",
                "--addr",
                &addr,
                "--token",
                "tok1",
            ]),
            OutputFormat::Json,
        )
        .expect("next page");
        run(
            &os(&["get", "c1", "--addr", &addr, "--token", "tok1"]),
            OutputFormat::Json,
        )
        .expect("get");
        run(
            &os(&["delete", "c1", "--addr", &addr, "--token", "tok1"]),
            OutputFormat::Json,
        )
        .expect("delete");

        let seen = handle.join().expect("server thread");
        assert!(seen[0].starts_with("POST /v1/kvstore/clusters "));
        assert!(seen[1].starts_with("GET /v1/kvstore/clusters "));
        assert!(seen[2].starts_with("GET /v1/kvstore/clusters?limit=1&next_token=c1 "));
        assert!(seen[3].starts_with("GET /v1/kvstore/clusters/c1 "));
        assert!(seen[4].starts_with("DELETE /v1/kvstore/clusters/c1 "));
    }
}
