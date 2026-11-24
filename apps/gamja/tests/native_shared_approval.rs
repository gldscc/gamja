//! End-to-end integration, SIGKILL crash recovery, linearizability, Block Cold/Relocation,
//! and offline CLI tests for `apps/gamja` running on shared-approval `pool::approval::Runtime`.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use contracts::{
    block::{
        Access, Attachment, BlockAdmin, BlockOwner, Relocation, RelocationAction,
        RelocationRequest, RelocationState, SECTOR_BYTES, VolumeId,
    },
    routing::{OwnerEpoch, ShardId},
};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use hmac::{Hmac, Mac};
use nfs_v4::{
    ArgOp, AttrRequest, CreateMode4, Fattr4, Nfs4Client, OpenClaim4, OpenFlag4, OpenOwner4,
    ResOpData,
};
use onc_rpc_client::{AuthSys, DirectTransport, transport::tokio::TokioIo};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener},
    path::Path,
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use transport::{BlockAdminClient, BlockClient, ClientConfig};

const WRITER_HEX: &str = "11223344556677889900aabbccddeeff";
const WRITER_ID: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const VOLUME_HEX: &str = "0102030405060708090a0b0c0d0e0f10";
const VOLUME_ID: VolumeId = VolumeId([
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
]);
const BLOCK_TOKEN: &str = "0123456789abcdef0123456789abcdef";

struct ProcessGuard(Child);

impl ProcessGuard {
    fn kill_and_wait(&mut self) {
        self.0.kill().unwrap();
        let status = self.0.wait().unwrap();
        assert!(!status.success(), "expected non-zero exit after SIGKILL");
    }

    fn drain_stderr(&mut self) -> String {
        let mut text = String::new();
        if let Some(mut stderr) = self.0.stderr.take() {
            let _ = stderr.read_to_string(&mut text);
        }
        text
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if std::thread::panicking() {
            let stderr = self.drain_stderr();
            if !stderr.is_empty() {
                eprintln!("child stderr: {stderr}");
            }
        }
    }
}

fn gamja_cmd(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_gamja"))
        .args(args)
        .output()
        .unwrap()
}

fn gamja_ok(args: &[&str]) -> Output {
    let output = gamja_cmd(args);
    assert!(
        output.status.success(),
        "gamja {args:?} failed ({}):\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn spawn_daemon(config: &Path) -> ProcessGuard {
    ProcessGuard(
        Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", "serve"])
            .arg(config)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    )
}

fn control_json(socket: &Path, action: &str) -> Result<Value, String> {
    let output = Command::new(env!("CARGO_BIN_EXE_gamja"))
        .args(["native", "control"])
        .arg(socket)
        .arg(action)
        .output()
        .unwrap();
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).into_owned());
    }
    serde_json::from_slice(&output.stdout).map_err(|error| error.to_string())
}

fn wait_ready(owner: &mut ProcessGuard, socket: &Path) -> Value {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(status) = owner.0.try_wait().unwrap() {
            let stderr = owner.drain_stderr();
            panic!("daemon exited early with {status}: {stderr}");
        }
        if let Ok(reply) = control_json(socket, "status")
            && reply["ok"] == true
            && reply["phase"] == "serving"
        {
            return reply;
        }
        assert!(Instant::now() < deadline, "daemon did not become ready");
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn drain_daemon(owner: &mut ProcessGuard, socket: &Path) {
    let reply = control_json(socket, "drain").unwrap();
    assert_eq!(reply["ok"], true, "drain failed: {reply}");
    let status = owner.0.wait().unwrap();
    assert!(status.success(), "daemon did not exit cleanly: {status}");
}

fn free_loopback_addr() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn parse_addr(value: &Value, key: &str) -> SocketAddr {
    value[key].as_str().unwrap().parse().unwrap()
}

fn path_str(path: &Path) -> &str {
    path.to_str().unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Idp {
    issuer: String,
    key: SigningKey,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Idp {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let key = SigningKey::from_bytes(&[77; 32]);
        let jwks = json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "alg": "EdDSA",
                "kid": "shared-approval-test",
                "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            }]
        });
        let stop = Arc::new(AtomicBool::new(false));
        let (endpoint, stopping) = (issuer.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(_) => break,
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut request = Vec::new();
                let mut byte = [0u8; 1];
                while request.len() < 8192 && !request.ends_with(b"\r\n\r\n") {
                    match stream.read(&mut byte) {
                        Ok(0) => break,
                        Ok(_) => request.push(byte[0]),
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                if !request.ends_with(b"\r\n\r\n") {
                    continue;
                }
                let path = String::from_utf8_lossy(&request)
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("")
                    .to_owned();
                let body = if path == "/.well-known/openid-configuration" {
                    json!({
                        "issuer": endpoint,
                        "authorization_endpoint": format!("{endpoint}/authorize"),
                        "token_endpoint": format!("{endpoint}/token"),
                        "jwks_uri": format!("{endpoint}/jwks"),
                        "code_challenge_methods_supported": ["S256"],
                    })
                } else {
                    jwks.clone()
                }
                .to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
            }
        });
        Self {
            issuer,
            key,
            stop,
            thread: Some(thread),
        }
    }

    fn token(&self) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = json!({
            "iss": self.issuer,
            "sub": "shared-approval-user",
            "aud": "native-console",
            "iat": now.saturating_sub(1),
            "exp": now + 600,
            "groups": ["operators"],
        });
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.kid = Some("shared-approval-test".into());
        let der = self.key.to_pkcs8_der().unwrap();
        jsonwebtoken::encode(
            &header,
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_der(der.as_bytes()),
        )
        .unwrap()
    }
}

impl Drop for Idp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct Credentials {
    access: String,
    secret: String,
    token: String,
}

fn xml_tag(xml: &str, name: &str) -> String {
    xml.split_once(&format!("<{name}>"))
        .unwrap()
        .1
        .split_once(&format!("</{name}>"))
        .unwrap()
        .0
        .to_owned()
}

async fn sts(client: &reqwest::Client, address: SocketAddr, token: &str) -> Credentials {
    let response = client
        .post(format!("http://{address}/sts"))
        .form(&[
            ("Action", "AssumeRoleWithWebIdentity"),
            ("Version", "2011-06-15"),
            ("RoleArn", "arn:aws:iam::123456789012:role/native"),
            ("RoleSessionName", "shared-client"),
            ("WebIdentityToken", token),
            ("DurationSeconds", "900"),
        ])
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let xml = response.text().await.unwrap();
    Credentials {
        access: xml_tag(&xml, "AccessKeyId"),
        secret: xml_tag(&xml, "SecretAccessKey"),
        token: xml_tag(&xml, "SessionToken"),
    }
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

async fn s3_signed(
    client: &reqwest::Client,
    address: SocketAddr,
    credentials: &Credentials,
    method: &str,
    path: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> reqwest::Response {
    let output = Command::new("date")
        .args(["-u", "+%Y%m%dT%H%M%SZ"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let time = String::from_utf8(output.stdout).unwrap();
    let time = time.trim();
    let date = &time[..8];
    let scope = format!("{date}/us-east-1/s3/aws4_request");
    let payload = hex(&Sha256::digest(body));

    let mut headers: Vec<(String, String)> = vec![
        ("host".into(), address.to_string()),
        ("x-amz-content-sha256".into(), payload.clone()),
        ("x-amz-date".into(), time.to_owned()),
        ("x-amz-security-token".into(), credentials.token.clone()),
    ];
    for (name, value) in extra_headers {
        headers.push((name.to_ascii_lowercase(), (*value).to_owned()));
    }
    headers.sort_by(|a, b| a.0.cmp(&b.0));

    let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let signed_headers: String = headers
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(";");

    let (uri, raw_query) = path.split_once('?').unwrap_or((path, ""));
    let mut query_parts: Vec<&str> = if raw_query.is_empty() {
        Vec::new()
    } else {
        raw_query.split('&').collect()
    };
    query_parts.sort();
    let canonical_query = query_parts.join("&");

    let canonical = format!(
        "{method}\n{uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload}"
    );
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{time}\n{scope}\n{}",
        hex(&Sha256::digest(canonical.as_bytes()))
    );
    let key = hmac_sha256(
        format!("AWS4{}", credentials.secret).as_bytes(),
        date.as_bytes(),
    );
    let key = hmac_sha256(&key, b"us-east-1");
    let key = hmac_sha256(&key, b"s3");
    let key = hmac_sha256(&key, b"aws4_request");
    let authorization = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={}",
        credentials.access,
        hex(&hmac_sha256(&key, to_sign.as_bytes()))
    );

    let mut request = client
        .request(
            method.parse::<reqwest::Method>().unwrap(),
            format!("http://{address}{path}"),
        )
        .header("authorization", authorization)
        .header("x-amz-date", time)
        .header("x-amz-content-sha256", payload)
        .header("x-amz-security-token", &credentials.token)
        .body(body.to_vec());
    for (name, value) in extra_headers {
        request = request.header(*name, *value);
    }
    request.send().await.unwrap()
}

type NfsClient = Nfs4Client<DirectTransport<TokioIo<tokio::net::TcpStream>>>;

async fn nfs_connect(address: SocketAddr) -> NfsClient {
    let socket = tokio::net::TcpStream::connect(address).await.unwrap();
    Nfs4Client::new(DirectTransport::with_auth(
        TokioIo::new(socket),
        AuthSys::new(1000, 1000, "shared-test").to_opaque_auth(42),
        onc_rpc_client::rpc::opaque_auth::default(),
    ))
}

fn stateid_bytes(stateid: nfs_v4::Stateid4) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&stateid.seqid.to_be_bytes());
    out[4..].copy_from_slice(&stateid.other);
    out
}

async fn nfs_open_create(
    client: &NfsClient,
    clientid: u64,
    owner: &[u8],
    seqid: &mut u32,
    root: &[u8],
    name: &str,
) -> (Vec<u8>, [u8; 16]) {
    let mut attrs = nfs::wire::Encoder::default();
    attrs.bitmap(0);
    attrs.opaque(&[]);
    let deadline = Instant::now() + Duration::from_secs(5);
    let open = loop {
        let reply = client
            .compound(vec![
                ArgOp::Putfh(root.to_vec()),
                ArgOp::Open {
                    seqid: *seqid,
                    share_access: 3,
                    share_deny: 0,
                    owner: OpenOwner4 {
                        clientid,
                        owner: owner.to_vec(),
                    },
                    openhow: OpenFlag4::Create {
                        mode: CreateMode4::Unchecked,
                        attrs: attrs.bytes.clone(),
                    },
                    claim: OpenClaim4::Null(name.to_owned()),
                },
                ArgOp::Getfh,
            ])
            .await
            .unwrap();
        if reply.status == nfs::wire::GRACE && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        break reply;
    };
    assert_eq!(open.status, 0, "OPEN {name} failed: {open:?}");
    *seqid += 1;
    let ResOpData::Open {
        stateid, rflags, ..
    } = &open.results[1].data
    else {
        panic!("expected Open result");
    };
    let ResOpData::Fh(fh) = &open.results[2].data else {
        panic!("expected Getfh result");
    };
    let mut confirmed = stateid_bytes(*stateid);
    if rflags & 2 != 0 {
        let reply = client
            .compound(vec![
                ArgOp::Putfh(fh.clone()),
                ArgOp::OpenConfirm {
                    stateid: confirmed,
                    seqid: *seqid,
                },
            ])
            .await
            .unwrap();
        assert_eq!(reply.status, 0, "OPEN_CONFIRM {name} failed: {reply:?}");
        *seqid += 1;
        let ResOpData::Stateid(state) = reply.results[1].data else {
            panic!("expected Stateid");
        };
        confirmed = stateid_bytes(state);
    }
    (fh.clone(), confirmed)
}

async fn nfs_write(client: &NfsClient, fh: &[u8], stateid: [u8; 16], offset: u64, data: &[u8]) {
    let reply = client
        .compound(vec![
            ArgOp::Putfh(fh.to_vec()),
            ArgOp::Write {
                stateid,
                offset,
                stable: 2,
                data: data.to_vec(),
            },
        ])
        .await
        .unwrap();
    assert_eq!(reply.status, 0, "WRITE failed: {reply:?}");
    match reply.results[1].data {
        ResOpData::WriteRes {
            count, committed, ..
        } => {
            assert_eq!(count as usize, data.len());
            assert_eq!(committed, 2);
        }
        ref other => panic!("unexpected WRITE reply: {other:?}"),
    }
}

async fn nfs_read(client: &NfsClient, fh: &[u8], offset: u64, count: u32) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let reply = client
            .compound(vec![
                ArgOp::Putfh(fh.to_vec()),
                ArgOp::Read {
                    stateid: [0; 16],
                    offset,
                    count,
                },
            ])
            .await
            .unwrap();
        if reply.status == nfs::wire::GRACE && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        }
        assert_eq!(reply.status, 0, "READ failed: {reply:?}");
        let ResOpData::Read { data, .. } = &reply.results[1].data else {
            panic!("expected Read result");
        };
        return data.clone();
    }
}

fn write_mapping(dir: &Path, issuer: &str) {
    fs::write(
        dir.join("mapping.json"),
        json!({
            "role_arn": "arn:aws:iam::123456789012:role/native",
            "issuer": issuer,
            "groups_any": ["operators"],
            "enabled": true,
            "policy_json": json!({
                "Statement": [{
                    "Effect": "Allow",
                    "Action": "s3:*",
                    "Resource": [
                        "arn:aws:s3:::objects",
                        "arn:aws:s3:::objects/*",
                        "arn:aws:s3:::shared",
                        "arn:aws:s3:::shared/*",
                    ]
                }]
            })
            .to_string(),
        })
        .to_string(),
    )
    .unwrap();
}

fn generate_mtls_certs(dir: &Path) {
    let openssl = |args: &[&str]| {
        let output = Command::new("openssl")
            .current_dir(dir)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    openssl(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-keyout",
        "ca.key",
        "-out",
        "ca.crt",
        "-days",
        "1",
        "-subj",
        "/CN=Gamja Shared Approval Test CA",
    ]);
    for (name, extensions) in [
        (
            "server",
            "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1\n",
        ),
        ("admin", "extendedKeyUsage=clientAuth\n"),
        ("writer", "extendedKeyUsage=clientAuth\n"),
    ] {
        let key = format!("{name}.key");
        let csr = format!("{name}.csr");
        let crt = format!("{name}.crt");
        fs::write(dir.join("ext.cnf"), extensions).unwrap();
        openssl(&[
            "req",
            "-new",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
            "-nodes",
            "-keyout",
            &key,
            "-out",
            &csr,
            "-subj",
            &format!("/CN={name}"),
        ]);
        openssl(&[
            "x509",
            "-req",
            "-in",
            &csr,
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            &crt,
            "-days",
            "1",
            "-extfile",
            "ext.cnf",
        ]);
    }
}

fn peer_writer_hex(cert: &Path) -> String {
    let out = gamja_ok(&["native", "block", "peer-writer", path_str(cert)]);
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn decode_hex16(text: &str) -> [u8; 16] {
    let mut out = [0u8; 16];
    for (index, slot) in out.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).unwrap();
    }
    out
}

#[test]
fn sigkill_recovery_across_block_nfs_s3_and_file_objects_on_one_store() {
    let idp = Idp::new();
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let image = dir.join("pool.img");
    drop(pool::Pool::create_image(&image, 256 << 20, volume::Limits::default()).unwrap());
    write_mapping(dir, &idp.issuer);
    fs::write(dir.join("block.token"), BLOCK_TOKEN).unwrap();

    // Provision a Block volume offline before starting the unified daemon.
    let block_cfg = dir.join("block-offline.toml");
    fs::write(
        &block_cfg,
        format!("devices = [{:?}]\nshard = 3\n", path_str(&image)),
    )
    .unwrap();
    let volume_bytes = (128 * SECTOR_BYTES) as u64;
    gamja_ok(&[
        "native",
        "block",
        "create-volume",
        path_str(&block_cfg),
        VOLUME_HEX,
        "1",
        &volume_bytes.to_string(),
    ]);
    gamja_ok(&[
        "native",
        "block",
        "attach",
        path_str(&block_cfg),
        VOLUME_HEX,
        "1",
        "1",
        WRITER_HEX,
    ]);

    let block_addr = free_loopback_addr();
    let config = dir.join("native.toml");
    let socket = dir.join("run/native.sock");
    fs::write(
        &config,
        format!(
            r#"devices = ["pool.img"]
control_socket = "run/native.sock"
drain_timeout_seconds = 15
max_blocking_workers = 4
[auth]
bind = "127.0.0.1:0"
public_origin = "http://127.0.0.1:33333"
allow_insecure_loopback = true
mapping_files = ["mapping.json"]
[auth.oidc]
issuer = {:?}
client_id = "native-console"
allowed_algorithms = ["EdDSA"]
[console]
enabled = false
[s3]
bind = "127.0.0.1:0"
work_directory = "s3-spool"
request_timeout_seconds = 5
[s3.buckets]
shared = 7
objects = 8
[nfs]
bind = "127.0.0.1:0"
dataset = 7
create = true
lease_seconds = 1
root_uid = 1000
root_gid = 1000
root_mode = 493
[block]
bind = {:?}
token_file = "block.token"
shard = 3
[block.security]
mode = "loopback"
writer = {:?}
"#,
            idp.issuer,
            block_addr.to_string(),
            WRITER_HEX,
        ),
    )
    .unwrap();

    let access = Access {
        volume: VOLUME_ID,
        shard: ShardId(3),
        owner_epoch: OwnerEpoch(1),
        attachment: Attachment {
            generation: 1,
            writer: WRITER_ID,
        },
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // --- Phase 1: Uncheckpointed writes across Block + NFSv4 + S3 + FileObjects + immediate SIGKILL ---
    let mut daemon = spawn_daemon(&config);
    let ready = wait_ready(&mut daemon, &socket);
    let metrics = control_json(&socket, "commit-metrics").unwrap();
    assert!(
        metrics["commit_metrics"]["coordination"]["approval_pending"].is_object(),
        "expected shared approval metrics on bound serving Pool: {metrics}"
    );

    let block_client =
        BlockClient::with_config(ClientConfig::new(block_addr, BLOCK_TOKEN)).unwrap();
    let sector0 = vec![0x11; SECTOR_BYTES];
    let sector1 = vec![0x22; SECTOR_BYTES];
    let sector2 = vec![0x33; SECTOR_BYTES];
    block_client.write(access, 0, &sector0).unwrap();
    block_client
        .write(access, SECTOR_BYTES as u64, &sector1)
        .unwrap();
    block_client
        .write_and_flush(access, (2 * SECTOR_BYTES) as u64, &sector2)
        .unwrap();

    let s3_addr = parse_addr(&ready, "s3");
    let auth_addr = parse_addr(&ready, "auth");
    let nfs_addr = parse_addr(&ready, "nfs");
    runtime.block_on(async {
        let http = reqwest::Client::new();
        let creds = sts(&http, auth_addr, &idp.token()).await;

        for (key, body) in [
            ("alpha", b"alpha-body".as_slice()),
            ("beta", b"beta-body".as_slice()),
            ("gamma", b"gamma-body".as_slice()),
        ] {
            let reply = s3_signed(
                &http,
                s3_addr,
                &creds,
                "PUT",
                &format!("/objects/{key}"),
                body,
                &[],
            )
            .await;
            assert_eq!(reply.status(), 200);
        }

        // FileObjects write via S3 -> immediately visible via NFSv4.
        let reply = s3_signed(
            &http,
            s3_addr,
            &creds,
            "PUT",
            "/shared/from-s3.txt",
            b"file-objects-via-s3",
            &[],
        )
        .await;
        assert_eq!(reply.status(), 200);

        let nfs = nfs_connect(nfs_addr).await;
        let root_fh = nfs.get_root_fh().await.unwrap();
        let session = nfs
            .establish("sigkill-phase1", "127.0.0.1.0.0")
            .await
            .unwrap();
        let from_s3_fh = nfs.lookup_fh(&["from-s3.txt"]).await.unwrap();
        assert_eq!(
            nfs_read(&nfs, &from_s3_fh, 0, 1024).await,
            b"file-objects-via-s3"
        );

        let mut seqid = 0u32;
        let (nfs_fh, stateid) = nfs_open_create(
            &nfs,
            session.clientid(),
            b"phase1-owner",
            &mut seqid,
            &root_fh,
            "nfs-file.txt",
        )
        .await;
        nfs_write(&nfs, &nfs_fh, stateid, 0, b"written-over-nfsv4").await;

        // Immediately visible via S3 FileObjects.
        let reply = s3_signed(
            &http,
            s3_addr,
            &creds,
            "GET",
            "/shared/nfs-file.txt",
            b"",
            &[],
        )
        .await;
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.bytes().await.unwrap().as_ref(), b"written-over-nfsv4");
    });

    // Hard SIGKILL without draining.
    daemon.kill_and_wait();
    drop(daemon);

    // Raw Pool::open MUST fail closed on a bound image.
    assert!(pool::Pool::open(std::slice::from_ref(&image), volume::Limits::default()).is_err());

    // --- Phase 2: Reopen after SIGKILL, verify Phase 1, run >128-op wraparound burst, SIGKILL again ---
    let mut daemon = spawn_daemon(&config);
    let ready = wait_ready(&mut daemon, &socket);
    let s3_addr = parse_addr(&ready, "s3");
    let auth_addr = parse_addr(&ready, "auth");
    let nfs_addr = parse_addr(&ready, "nfs");

    let block_client =
        BlockClient::with_config(ClientConfig::new(block_addr, BLOCK_TOKEN)).unwrap();
    let mut buf = vec![0u8; 3 * SECTOR_BYTES];
    block_client.read(access, 0, &mut buf).unwrap();
    assert_eq!(&buf[..SECTOR_BYTES], sector0.as_slice());
    assert_eq!(&buf[SECTOR_BYTES..2 * SECTOR_BYTES], sector1.as_slice());
    assert_eq!(&buf[2 * SECTOR_BYTES..], sector2.as_slice());

    // Burst >128 mixed ops (64 Block writes + 64 S3 small PUTs + 40 NFSv4 writes = 168 ops > 2*64 slots).
    for idx in 0..64u64 {
        let sector = vec![0x40 + idx as u8; SECTOR_BYTES];
        block_client
            .write(access, (4 + idx) * SECTOR_BYTES as u64, &sector)
            .unwrap();
    }
    block_client.flush(access).unwrap();

    runtime.block_on(async {
        let http = reqwest::Client::new();
        let creds = sts(&http, auth_addr, &idp.token()).await;

        // Verify Phase 1 S3 & FileObjects survived SIGKILL.
        for (path, expected) in [
            ("/objects/alpha", b"alpha-body".as_slice()),
            ("/objects/beta", b"beta-body".as_slice()),
            ("/objects/gamma", b"gamma-body".as_slice()),
            ("/shared/from-s3.txt", b"file-objects-via-s3".as_slice()),
            ("/shared/nfs-file.txt", b"written-over-nfsv4".as_slice()),
        ] {
            let reply = s3_signed(&http, s3_addr, &creds, "GET", path, b"", &[]).await;
            assert_eq!(reply.status(), 200, "missing {path} after SIGKILL");
            assert_eq!(reply.bytes().await.unwrap().as_ref(), expected);
        }

        // 64 S3 burst PUTs.
        for i in 0..64u32 {
            let body = format!("burst-object-{i:03}");
            let reply = s3_signed(
                &http,
                s3_addr,
                &creds,
                "PUT",
                &format!("/objects/burst/{i:03}"),
                body.as_bytes(),
                &[],
            )
            .await;
            assert_eq!(reply.status(), 200);
        }

        // Verify Phase 1 NFS file + 40 NFSv4 burst writes.
        let nfs = nfs_connect(nfs_addr).await;
        let root_fh = nfs.get_root_fh().await.unwrap();
        let nfs_file_fh = nfs.lookup_fh(&["nfs-file.txt"]).await.unwrap();
        assert_eq!(
            nfs_read(&nfs, &nfs_file_fh, 0, 1024).await,
            b"written-over-nfsv4"
        );
        let session = nfs
            .establish("sigkill-phase2", "127.0.0.1.0.0")
            .await
            .unwrap();
        let mut seqid = 0u32;
        let (burst_fh, stateid) = nfs_open_create(
            &nfs,
            session.clientid(),
            b"phase2-owner",
            &mut seqid,
            &root_fh,
            "burst-nfs.bin",
        )
        .await;
        for i in 0..40u64 {
            let chunk = [0x80u8.wrapping_add(i as u8); 128];
            nfs_write(&nfs, &burst_fh, stateid, i * 128, &chunk).await;
        }
    });

    // Second SIGKILL right after wraparound burst.
    daemon.kill_and_wait();
    drop(daemon);

    // --- Phase 3: Reopen and verify EVERY ACKed write survived both crashes ---
    let mut daemon = spawn_daemon(&config);
    let ready = wait_ready(&mut daemon, &socket);
    let s3_addr = parse_addr(&ready, "s3");
    let auth_addr = parse_addr(&ready, "auth");
    let nfs_addr = parse_addr(&ready, "nfs");

    let block_client =
        BlockClient::with_config(ClientConfig::new(block_addr, BLOCK_TOKEN)).unwrap();
    for idx in 0..64u64 {
        let mut sector = vec![0u8; SECTOR_BYTES];
        block_client
            .read(access, (4 + idx) * SECTOR_BYTES as u64, &mut sector)
            .unwrap();
        assert_eq!(sector, vec![0x40 + idx as u8; SECTOR_BYTES]);
    }

    runtime.block_on(async {
        let http = reqwest::Client::new();
        let creds = sts(&http, auth_addr, &idp.token()).await;

        for i in 0..64u32 {
            let expected = format!("burst-object-{i:03}");
            let reply = s3_signed(
                &http,
                s3_addr,
                &creds,
                "GET",
                &format!("/objects/burst/{i:03}"),
                b"",
                &[],
            )
            .await;
            assert_eq!(reply.status(), 200);
            assert_eq!(reply.bytes().await.unwrap().as_ref(), expected.as_bytes());
        }

        let nfs = nfs_connect(nfs_addr).await;
        let burst_fh = nfs.lookup_fh(&["burst-nfs.bin"]).await.unwrap();
        let data = nfs_read(&nfs, &burst_fh, 0, 40 * 128).await;
        assert_eq!(data.len(), 40 * 128);
        for i in 0..40usize {
            assert_eq!(
                &data[i * 128..(i + 1) * 128],
                &[0x80u8.wrapping_add(i as u8); 128]
            );
        }
    });

    drain_daemon(&mut daemon, &socket);
}

#[test]
fn linearizability_s3_nfs_truncate_open_unlinked_and_webdav_over_shared_runtime() {
    let idp = Idp::new();
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let image = dir.join("pool.img");
    drop(pool::Pool::create_image(&image, 256 << 20, volume::Limits::default()).unwrap());
    write_mapping(dir, &idp.issuer);

    let config = dir.join("native.toml");
    let socket = dir.join("run/native.sock");
    fs::write(
        &config,
        format!(
            r#"devices = ["pool.img"]
control_socket = "run/native.sock"
drain_timeout_seconds = 15
max_blocking_workers = 2
[auth]
bind = "127.0.0.1:0"
public_origin = "http://127.0.0.1:33333"
allow_insecure_loopback = true
mapping_files = ["mapping.json"]
[auth.oidc]
issuer = {:?}
client_id = "native-console"
allowed_algorithms = ["EdDSA"]
[auth.rbac]
policy_csv = '''g, groups:operators, role:dav
p, role:dav, shares, get, dataset-7, allow
p, role:dav, files, *, dataset-7/*, allow
p, role:dav, buckets, *, *, allow
p, role:dav, objects, *, *, allow
'''
[console]
enabled = false
[s3]
bind = "127.0.0.1:0"
work_directory = "s3-spool"
max_object_bytes = 4194304
max_spool_bytes = 8388608
request_timeout_seconds = 5
[s3.buckets]
shared = 7
objects = 8
[nfs]
bind = "127.0.0.1:0"
dataset = 7
create = true
lease_seconds = 1
root_uid = 1000
root_gid = 1000
root_mode = 493
"#,
            idp.issuer,
        ),
    )
    .unwrap();

    let mut daemon = spawn_daemon(&config);
    let ready = wait_ready(&mut daemon, &socket);
    let s3_addr = parse_addr(&ready, "s3");
    let auth_addr = parse_addr(&ready, "auth");
    let nfs_addr = parse_addr(&ready, "nfs");

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let http = reqwest::Client::new();
        let token = idp.token();
        let creds = sts(&http, auth_addr, &token).await;

        // --- 1. S3 linearizability: small PUTs -> ListObjects, conditional PUT/GET, CopyObject, DeleteObject ---
        let put_k1 = s3_signed(
            &http,
            s3_addr,
            &creds,
            "PUT",
            "/objects/k1",
            b"value-one",
            &[("if-none-match", "*")],
        )
        .await;
        let status_k1 = put_k1.status();
        let etag_k1 = put_k1
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let body_k1 = put_k1.text().await.unwrap();
        assert_eq!(status_k1, 200, "PUT k1 failed: {body_k1}");
        let etag_k1 = etag_k1.expect("ETag header on PUT k1");

        assert_eq!(
            s3_signed(
                &http,
                s3_addr,
                &creds,
                "PUT",
                "/objects/k2",
                b"value-two",
                &[],
            )
            .await
            .status(),
            200
        );
        assert_eq!(
            s3_signed(
                &http,
                s3_addr,
                &creds,
                "PUT",
                "/objects/k3",
                b"value-three",
                &[],
            )
            .await
            .status(),
            200
        );

        // Conditional PutObject (If-None-Match: *) MUST reject pending k1 with 412.
        assert_eq!(
            s3_signed(
                &http,
                s3_addr,
                &creds,
                "PUT",
                "/objects/k1",
                b"must-not-overwrite",
                &[("if-none-match", "*")],
            )
            .await
            .status(),
            412
        );

        // Conditional GetObject (If-Match & If-None-Match) on pending k1.
        let matched = s3_signed(
            &http,
            s3_addr,
            &creds,
            "GET",
            "/objects/k1",
            b"",
            &[("if-match", &etag_k1)],
        )
        .await;
        assert_eq!(matched.status(), 200);
        assert_eq!(matched.bytes().await.unwrap().as_ref(), b"value-one");

        assert_eq!(
            s3_signed(
                &http,
                s3_addr,
                &creds,
                "GET",
                "/objects/k1",
                b"",
                &[("if-match", "\"00000000000000000000000000000000\"")],
            )
            .await
            .status(),
            412
        );
        assert_eq!(
            s3_signed(
                &http,
                s3_addr,
                &creds,
                "GET",
                "/objects/k1",
                b"",
                &[("if-none-match", &etag_k1)],
            )
            .await
            .status(),
            304
        );

        // ListObjectsV2 immediately sees all 3 pending keys in sorted order + pagination.
        let page1 = s3_signed(
            &http,
            s3_addr,
            &creds,
            "GET",
            "/objects?list-type=2&max-keys=2",
            b"",
            &[],
        )
        .await;
        assert_eq!(page1.status(), 200);
        let xml1 = page1.text().await.unwrap();
        assert!(xml1.contains("<Key>k1</Key>"), "{xml1}");
        assert!(xml1.contains("<Key>k2</Key>"), "{xml1}");
        assert!(!xml1.contains("<Key>k3</Key>"), "{xml1}");
        assert!(xml1.contains("<IsTruncated>true</IsTruncated>"), "{xml1}");

        // CopyObject from pending k1 -> k1-copy.
        let copied = s3_signed(
            &http,
            s3_addr,
            &creds,
            "PUT",
            "/objects/k1-copy",
            b"",
            &[("x-amz-copy-source", "/objects/k1")],
        )
        .await;
        assert_eq!(copied.status(), 200, "{}", copied.text().await.unwrap());
        let copy_get = s3_signed(&http, s3_addr, &creds, "GET", "/objects/k1-copy", b"", &[]).await;
        assert_eq!(copy_get.status(), 200);
        assert_eq!(copy_get.bytes().await.unwrap().as_ref(), b"value-one");

        // DeleteObject removes pending k2 immediately.
        let deleted = s3_signed(&http, s3_addr, &creds, "DELETE", "/objects/k2", b"", &[]).await;
        assert!(deleted.status().is_success());
        assert_eq!(
            s3_signed(&http, s3_addr, &creds, "GET", "/objects/k2", b"", &[])
                .await
                .status(),
            404
        );
        let listed = s3_signed(
            &http,
            s3_addr,
            &creds,
            "GET",
            "/objects?list-type=2",
            b"",
            &[],
        )
        .await;
        assert_eq!(listed.status(), 200);
        let xml = listed.text().await.unwrap();
        assert!(xml.contains("<Key>k1</Key>"));
        assert!(xml.contains("<Key>k1-copy</Key>"));
        assert!(!xml.contains("<Key>k2</Key>"));
        assert!(xml.contains("<Key>k3</Key>"));

        // >1 MiB streaming PUT (overwrites pending small key k1 AND writes fresh large key).
        let large_body: Vec<u8> = (0..1_200_000usize)
            .map(|i| ((i.wrapping_mul(31)) & 0xff) as u8)
            .collect();
        let big_put = s3_signed(
            &http,
            s3_addr,
            &creds,
            "PUT",
            "/objects/k1",
            &large_body,
            &[],
        )
        .await;
        assert_eq!(big_put.status(), 200);
        let big_get = s3_signed(&http, s3_addr, &creds, "GET", "/objects/k1", b"", &[]).await;
        assert_eq!(big_get.status(), 200);
        assert_eq!(
            big_get.bytes().await.unwrap().as_ref(),
            large_body.as_slice()
        );

        // --- 2. NFSv4 SETATTR truncate & open-unlinked write ---
        let nfs = nfs_connect(nfs_addr).await;
        let root_fh = nfs.get_root_fh().await.unwrap();
        let session = nfs
            .establish("linearizability-nfs", "127.0.0.1.0.0")
            .await
            .unwrap();
        let mut seqid = 0u32;

        // Write 16 KiB -> SETATTR truncate to 128 bytes -> read -> write at offset 64 -> read.
        let (trunc_fh, trunc_state) = nfs_open_create(
            &nfs,
            session.clientid(),
            b"trunc-owner",
            &mut seqid,
            &root_fh,
            "trunc.bin",
        )
        .await;
        let initial = vec![0x5a; 16 * 1024];
        nfs_write(&nfs, &trunc_fh, trunc_state, 0, &initial).await;

        let mut size_val = nfs::wire::Encoder::default();
        size_val.u64(128);
        let setattr = nfs
            .compound(vec![
                ArgOp::Putfh(trunc_fh.clone()),
                ArgOp::Setattr {
                    stateid: trunc_state.into(),
                    obj_attributes: Fattr4 {
                        bitmap: AttrRequest {
                            words: vec![1 << 4],
                        },
                        attrvals: size_val.bytes,
                    },
                },
            ])
            .await
            .unwrap();
        assert_eq!(setattr.status, 0, "SETATTR truncate failed: {setattr:?}");
        let after_trunc = nfs_read(&nfs, &trunc_fh, 0, 1024).await;
        assert_eq!(after_trunc, vec![0x5a; 128]);

        let patch = vec![0xa5; 64];
        nfs_write(&nfs, &trunc_fh, trunc_state, 64, &patch).await;
        let after_patch = nfs_read(&nfs, &trunc_fh, 0, 1024).await;
        assert_eq!(after_patch.len(), 128);
        assert_eq!(&after_patch[..64], &[0x5a; 64]);
        assert_eq!(&after_patch[64..], &[0xa5; 64]);

        // Open-unlinked write: OPEN -> WRITE -> REMOVE while open -> WRITE -> READ -> CLOSE.
        let (ghost_fh, ghost_state) = nfs_open_create(
            &nfs,
            session.clientid(),
            b"ghost-owner",
            &mut seqid,
            &root_fh,
            "ghost.bin",
        )
        .await;
        nfs_write(&nfs, &ghost_fh, ghost_state, 0, b"before-unlink:").await;
        let removed = nfs
            .compound(vec![
                ArgOp::Putfh(root_fh.clone()),
                ArgOp::Remove {
                    target: "ghost.bin".into(),
                },
            ])
            .await
            .unwrap();
        assert_eq!(removed.status, 0, "REMOVE ghost.bin failed: {removed:?}");
        // Now nlink == 0 while still open -> exercises FallbackCow under inode barrier.
        nfs_write(&nfs, &ghost_fh, ghost_state, 14, b"after-unlink").await;
        assert_eq!(
            nfs_read(&nfs, &ghost_fh, 0, 128).await,
            b"before-unlink:after-unlink"
        );
        let closed = nfs
            .compound(vec![
                ArgOp::Putfh(ghost_fh),
                ArgOp::Close {
                    seqid,
                    stateid: ghost_state,
                },
            ])
            .await
            .unwrap();
        assert_eq!(closed.status, 0);
        assert!(nfs.lookup_fh(&["ghost.bin"]).await.is_err());

        // --- 3. WebDAV <-> NFSv4 <-> S3 FileObjects read-after-write ---
        let dav_base = format!("http://{auth_addr}/dav/dataset-7");
        let put_dav = http
            .put(format!("{dav_base}/dav-live.txt"))
            .bearer_auth(&token)
            .body("dav-v1")
            .send()
            .await
            .unwrap();
        assert_eq!(put_dav.status(), 201);

        // Immediately visible via S3 FileObjects AND NFSv4.
        let s3_read = s3_signed(
            &http,
            s3_addr,
            &creds,
            "GET",
            "/shared/dav-live.txt",
            b"",
            &[],
        )
        .await;
        assert_eq!(s3_read.status(), 200);
        assert_eq!(s3_read.bytes().await.unwrap().as_ref(), b"dav-v1");

        let dav_fh = nfs.lookup_fh(&["dav-live.txt"]).await.unwrap();
        assert_eq!(nfs_read(&nfs, &dav_fh, 0, 128).await, b"dav-v1");

        // Overwrite via NFSv4 -> immediately visible via WebDAV AND S3 FileObjects.
        let (dav_open_fh, dav_state) = nfs_open_create(
            &nfs,
            session.clientid(),
            b"dav-owner",
            &mut seqid,
            &root_fh,
            "dav-live.txt",
        )
        .await;
        nfs_write(&nfs, &dav_open_fh, dav_state, 0, b"nfs-v2").await;

        let dav_get = http
            .get(format!("{dav_base}/dav-live.txt"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(dav_get.status(), 200);
        assert_eq!(dav_get.text().await.unwrap(), "nfs-v2");

        let s3_read2 = s3_signed(
            &http,
            s3_addr,
            &creds,
            "GET",
            "/shared/dav-live.txt",
            b"",
            &[],
        )
        .await;
        assert_eq!(s3_read2.status(), 200);
        assert_eq!(s3_read2.bytes().await.unwrap().as_ref(), b"nfs-v2");

        // PUT via S3 FileObjects -> immediately visible via WebDAV.
        assert_eq!(
            s3_signed(
                &http,
                s3_addr,
                &creds,
                "PUT",
                "/shared/s3-to-dav.txt",
                b"from-s3-to-dav",
                &[],
            )
            .await
            .status(),
            200
        );
        let dav_get2 = http
            .get(format!("{dav_base}/s3-to-dav.txt"))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap();
        assert_eq!(dav_get2.status(), 200);
        assert_eq!(dav_get2.text().await.unwrap(), "from-s3-to-dav");
    });

    drain_daemon(&mut daemon, &socket);
}

#[test]
fn block_cold_bar1_and_live_cow_relocation_over_shared_runtime() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    generate_mtls_certs(dir);

    let ca_pem = fs::read(dir.join("ca.crt")).unwrap();
    let admin_cert_pem = fs::read(dir.join("admin.crt")).unwrap();
    let admin_key_pem = fs::read(dir.join("admin.key")).unwrap();
    let writer_cert_pem = fs::read(dir.join("writer.crt")).unwrap();
    let writer_key_pem = fs::read(dir.join("writer.key")).unwrap();
    let admin_hex = peer_writer_hex(&dir.join("admin.crt"));
    let writer_hex = peer_writer_hex(&dir.join("writer.crt"));
    let writer_id = decode_hex16(&writer_hex);

    fs::write(dir.join("block.token"), BLOCK_TOKEN).unwrap();

    let src_image = dir.join("src.img");
    let dst_image = dir.join("dst.img");
    let src_pool_id = pool::Pool::create_image(&src_image, 256 << 20, volume::Limits::default())
        .unwrap()
        .id();
    let dst_pool_id = pool::Pool::create_image(&dst_image, 256 << 20, volume::Limits::default())
        .unwrap()
        .id();
    let dst_pool_hex = hex(&dst_pool_id);

    // 1. Start standalone `gamja native block serve` destination on `Owner::Shared` with Cold storage & mTLS admin.
    let dst_cfg = dir.join("dst-block.toml");
    let dst_addr = free_loopback_addr();
    fs::write(
        &dst_cfg,
        format!(
            r#"devices = [{:?}]
shard = 5
[cold]
frame_bytes = 16384
min_idle_seconds = 0
[rpc]
bind = {:?}
token_file = {:?}
max_workers = 4
admin_identity = {:?}
[rpc.security]
mode = "mtls"
certificate_file = {:?}
key_file = {:?}
client_ca_file = {:?}
"#,
            path_str(&dst_image),
            dst_addr.to_string(),
            path_str(&dir.join("block.token")),
            admin_hex,
            path_str(&dir.join("server.crt")),
            path_str(&dir.join("server.key")),
            path_str(&dir.join("ca.crt")),
        ),
    )
    .unwrap();
    let mut dst_proc = ProcessGuard(
        Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", "block", "serve"])
            .arg(&dst_cfg)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut dst_stdout = BufReader::new(dst_proc.0.stdout.take().unwrap());
    let mut line = String::new();
    dst_stdout.read_line(&mut line).unwrap();
    assert!(
        line.contains("listening on"),
        "destination block serve failed to start: {line:?} stderr={}",
        dst_proc.drain_stderr()
    );

    // 2. Start embedded `gamja native serve` source with `[block]` + `[block.cold]` + `[block.relocation_target]`.
    let src_addr = free_loopback_addr();
    let src_cfg = dir.join("src-native.toml");
    let src_socket = dir.join("run/src.sock");
    fs::write(
        &src_cfg,
        format!(
            r#"devices = ["src.img"]
control_socket = "run/src.sock"
drain_timeout_seconds = 15
max_blocking_workers = 4
[auth]
bind = "127.0.0.1:0"
public_origin = "http://127.0.0.1:33333"
allow_insecure_loopback = true
[console]
enabled = false
[block]
bind = {:?}
token_file = "block.token"
shard = 5
admin_identity = {:?}
[block.security]
mode = "mtls"
certificate_file = "server.crt"
key_file = "server.key"
client_ca_file = "ca.crt"
[block.cold]
frame_bytes = 16384
min_idle_seconds = 0
[block.relocation_target]
address = {:?}
pool = {:?}
token_file = "block.token"
ca_file = "ca.crt"
certificate_file = "admin.crt"
key_file = "admin.key"
"#,
            src_addr.to_string(),
            admin_hex,
            dst_addr.to_string(),
            dst_pool_hex,
        ),
    )
    .unwrap();
    let mut src_proc = spawn_daemon(&src_cfg);
    wait_ready(&mut src_proc, &src_socket);

    let shard = ShardId(5);
    let epoch = OwnerEpoch(1);
    let attachment = Attachment {
        generation: 1,
        writer: writer_id,
    };
    let access = Access {
        volume: VOLUME_ID,
        shard,
        owner_epoch: epoch,
        attachment,
    };

    let src_admin = BlockAdminClient::with_tls(
        ClientConfig::new(src_addr, BLOCK_TOKEN),
        shard,
        src_pool_id,
        &ca_pem,
        &admin_cert_pem,
        &admin_key_pem,
    )
    .unwrap();
    let dst_admin = BlockAdminClient::with_tls(
        ClientConfig::new(dst_addr, BLOCK_TOKEN),
        shard,
        dst_pool_id,
        &ca_pem,
        &admin_cert_pem,
        &admin_key_pem,
    )
    .unwrap();
    let src_io = BlockClient::with_tls(
        ClientConfig::new(src_addr, BLOCK_TOKEN),
        &ca_pem,
        &writer_cert_pem,
        &writer_key_pem,
    )
    .unwrap();
    let dst_io = BlockClient::with_tls(
        ClientConfig::new(dst_addr, BLOCK_TOKEN),
        &ca_pem,
        &writer_cert_pem,
        &writer_key_pem,
    )
    .unwrap();

    // Create & grant volume over mTLS on shared Runtime.
    let volume_bytes = (8 * SECTOR_BYTES) as u64;
    src_admin.create(VOLUME_ID, epoch, volume_bytes).unwrap();
    src_admin.grant(VOLUME_ID, epoch, attachment).unwrap();

    // Write compressible 16 KiB frame + sector 4 -> wait for Cold sweep over BAR1 sectors!
    let frame_bytes = 4 * SECTOR_BYTES;
    let first_frame = vec![0x22; frame_bytes];
    src_io.write_and_flush(access, 0, &first_frame).unwrap();
    let sector4 = vec![0x33; SECTOR_BYTES];
    src_io
        .write_and_flush(access, (4 * SECTOR_BYTES) as u64, &sector4)
        .unwrap();

    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let metrics = control_json(&src_socket, "commit-metrics").unwrap();
        let published = metrics["commit_metrics"]["coordination"]["block_cold_frames_published"]
            .as_u64()
            .unwrap_or(0);
        if published >= 1 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Cold Block sweep did not publish BAR1 frame: {metrics}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    // Read back Cold-compressed frame and overwrite sector 1 inside it.
    let mut verify = vec![0u8; 5 * SECTOR_BYTES];
    src_io.read(access, 0, &mut verify).unwrap();
    assert_eq!(&verify[..frame_bytes], first_frame.as_slice());
    assert_eq!(&verify[frame_bytes..], sector4.as_slice());

    let patch_s1 = vec![0x99; SECTOR_BYTES];
    src_io
        .write(access, SECTOR_BYTES as u64, &patch_s1)
        .unwrap();

    // Live COW Relocation from shared source -> shared standalone destination!
    let req = RelocationRequest {
        id: [0xaa; 16],
        source: access,
        target_pool: dst_pool_id,
    };
    assert_eq!(
        src_admin.relocate(req, RelocationAction::Status).unwrap(),
        RelocationState::Idle
    );
    assert_eq!(
        src_admin.relocate(req, RelocationAction::Prepare).unwrap(),
        RelocationState::Prepared
    );

    // Mutate source while prepared (write sector 5 + discard sector 4), then CatchUp.
    let patch_s5 = vec![0xab; SECTOR_BYTES];
    src_io
        .write(access, (5 * SECTOR_BYTES) as u64, &patch_s5)
        .unwrap();
    src_io
        .discard(access, (4 * SECTOR_BYTES) as u64, SECTOR_BYTES)
        .unwrap();
    assert_eq!(
        src_admin.relocate(req, RelocationAction::CatchUp).unwrap(),
        RelocationState::Prepared
    );

    // Final write right before Finish (uncheckpointed in journal!).
    let patch_s6 = vec![0xcd; SECTOR_BYTES];
    src_io
        .write(access, (6 * SECTOR_BYTES) as u64, &patch_s6)
        .unwrap();
    let RelocationState::Published(next_epoch) =
        src_admin.relocate(req, RelocationAction::Finish).unwrap()
    else {
        panic!("expected Published state from Finish");
    };
    assert_eq!(next_epoch, OwnerEpoch(epoch.0 + 1));

    // Source is retired and must reject further writes.
    assert!(src_io.write(access, 0, &[1u8; SECTOR_BYTES]).is_err());

    // Verify & activate on shared destination `native block serve`.
    let proof = Relocation {
        source_pool: src_pool_id,
        bytes: volume_bytes,
        writer_generation: attachment.generation,
    };
    dst_admin
        .verify_relocation(VOLUME_ID, next_epoch, proof)
        .unwrap();
    dst_admin
        .activate_relocation(VOLUME_ID, next_epoch, proof, attachment)
        .unwrap();

    let dst_access = Access {
        owner_epoch: next_epoch,
        ..access
    };
    let mut dst_data = vec![0u8; 7 * SECTOR_BYTES];
    dst_io.read(dst_access, 0, &mut dst_data).unwrap();
    assert_eq!(&dst_data[..SECTOR_BYTES], &vec![0x22; SECTOR_BYTES]);
    assert_eq!(
        &dst_data[SECTOR_BYTES..2 * SECTOR_BYTES],
        patch_s1.as_slice()
    );
    assert_eq!(
        &dst_data[2 * SECTOR_BYTES..4 * SECTOR_BYTES],
        &vec![0x22; 2 * SECTOR_BYTES]
    );
    assert_eq!(
        &dst_data[4 * SECTOR_BYTES..5 * SECTOR_BYTES],
        &vec![0x00; SECTOR_BYTES]
    );
    assert_eq!(
        &dst_data[5 * SECTOR_BYTES..6 * SECTOR_BYTES],
        patch_s5.as_slice()
    );
    assert_eq!(
        &dst_data[6 * SECTOR_BYTES..7 * SECTOR_BYTES],
        patch_s6.as_slice()
    );

    // Destination accepts fresh writes on the new epoch!
    let post_move = vec![0xee; SECTOR_BYTES];
    dst_io
        .write_and_flush(dst_access, (7 * SECTOR_BYTES) as u64, &post_move)
        .unwrap();
    let mut tail = vec![0u8; SECTOR_BYTES];
    dst_io
        .read(dst_access, (7 * SECTOR_BYTES) as u64, &mut tail)
        .unwrap();
    assert_eq!(tail, post_move);

    // Cleanly drain Source and SIGTERM standalone Destination.
    drain_daemon(&mut src_proc, &src_socket);
    let term = Command::new("/bin/kill")
        .args(["-TERM", &dst_proc.0.id().to_string()])
        .status()
        .unwrap();
    assert!(term.success());
    let dst_status = dst_proc.0.wait().unwrap();
    assert!(
        dst_status.success(),
        "standalone block serve did not drain cleanly: {dst_status} stderr={}",
        dst_proc.drain_stderr()
    );

    // Both images are bound and must fail closed on raw Pool::open while opening cleanly via OfflinePool.
    for image in [&src_image, &dst_image] {
        assert!(pool::Pool::open(std::slice::from_ref(image), volume::Limits::default()).is_err());
        let offline =
            pool::OfflinePool::open(std::slice::from_ref(image), volume::Limits::default())
                .unwrap();
        assert!(offline.is_shared());
    }
}

#[test]
fn offline_cli_operations_and_move_files_pool_on_bound_shared_images() {
    let idp = Idp::new();
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let primary = dir.join("primary.img");
    let files_a = dir.join("files-a.img");
    let files_b = dir.join("files-b.img");
    drop(pool::Pool::create_image(&primary, 512 << 20, volume::Limits::default()).unwrap());
    for image in [&files_a, &files_b] {
        drop(pool::Pool::create_image(image, 128 << 20, volume::Limits::default()).unwrap());
    }
    write_mapping(dir, &idp.issuer);

    let config_for = |files_name: &str| {
        format!(
            r#"devices = ["primary.img"]
control_socket = "run/native.sock"
drain_timeout_seconds = 15
[auth]
bind = "127.0.0.1:0"
public_origin = "http://127.0.0.1:33333"
allow_insecure_loopback = true
mapping_files = ["mapping.json"]
[auth.oidc]
issuer = {:?}
client_id = "native-console"
allowed_algorithms = ["EdDSA"]
[console]
enabled = false
join_candidates = ["replacement.img"]
[storage]
coordinated_io = true
[s3]
bind = "127.0.0.1:0"
work_directory = "s3-spool"
request_timeout_seconds = 5
[s3.buckets]
objects = 8
[nfs]
bind = "127.0.0.1:0"
dataset = 7
create = true
lease_seconds = 1
root_uid = 1000
root_gid = 1000
root_mode = 493
[nfs.pool]
devices = [{:?}]
memory_bytes = 16777216
"#,
            idp.issuer, files_name
        )
    };
    let current = dir.join("current.toml");
    let candidate = dir.join("candidate.toml");
    let socket = dir.join("run/native.sock");
    fs::write(&current, config_for("files-a.img")).unwrap();
    fs::write(&candidate, config_for("files-b.img")).unwrap();

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Serve, write S3 + NFS data onto bound primary & files_a, verify replace-device 0 is rejected, then SIGKILL!
    let mut daemon = spawn_daemon(&current);
    let ready = wait_ready(&mut daemon, &socket);
    let s3_addr = parse_addr(&ready, "s3");
    let auth_addr = parse_addr(&ready, "auth");
    let nfs_addr = parse_addr(&ready, "nfs");

    runtime.block_on(async {
        let http = reqwest::Client::new();
        let creds = sts(&http, auth_addr, &idp.token()).await;
        let put = s3_signed(
            &http,
            s3_addr,
            &creds,
            "PUT",
            "/objects/cli-check",
            b"offline-cli-zero-copy-body",
            &[],
        )
        .await;
        assert_eq!(put.status(), 200);

        let nfs = nfs_connect(nfs_addr).await;
        let root_fh = nfs.get_root_fh().await.unwrap();
        let session = nfs
            .establish("offline-cli-nfs", "127.0.0.1.0.0")
            .await
            .unwrap();
        let mut seqid = 0u32;
        let (fh, stateid) = nfs_open_create(
            &nfs,
            session.clientid(),
            b"move-owner",
            &mut seqid,
            &root_fh,
            "moved.txt",
        )
        .await;
        nfs_write(
            &nfs,
            &fh,
            stateid,
            0,
            b"survives-sigkill-and-move-files-pool",
        )
        .await;
    });

    // Control member replacement (device 0) MUST fail closed on a bound primary Pool.
    let replace_rejected = gamja_cmd(&[
        "native",
        "replace-device",
        path_str(&current),
        "0",
        path_str(&dir.join("replacement.img")),
        &(128u64 << 20).to_string(),
    ]);
    assert!(
        !replace_rejected.status.success(),
        "expected replace-device 0 to fail closed on bound Pool"
    );

    // SIGKILL so offline CLI must settle uncheckpointed approvals via OfflinePool.
    daemon.kill_and_wait();
    drop(daemon);

    // Raw Pool::open MUST fail closed on both bound images.
    assert!(pool::Pool::open(std::slice::from_ref(&primary), volume::Limits::default()).is_err());
    assert!(pool::Pool::open(std::slice::from_ref(&files_a), volume::Limits::default()).is_err());

    // Offline CLI suite on bound primary.img.
    gamja_ok(&["native", "info", path_str(&current)]);
    let head_out = gamja_ok(&["native", "head", path_str(&current), "8", "cli-check"]);
    assert!(String::from_utf8_lossy(&head_out.stdout).contains("cli-check"));
    let get_out = gamja_ok(&["native", "get", path_str(&current), "8", "cli-check"]);
    assert_eq!(get_out.stdout, b"offline-cli-zero-copy-body");
    let list_out = gamja_ok(&["native", "list", path_str(&current), "8", "cli-"]);
    assert!(String::from_utf8_lossy(&list_out.stdout).contains("cli-check"));
    gamja_ok(&["native", "gc-physical", path_str(&current)]);
    gamja_ok(&["native", "gc", path_str(&current)]);
    let get_after_gc = gamja_ok(&["native", "get", path_str(&current), "8", "cli-check"]);
    assert_eq!(get_after_gc.stdout, b"offline-cli-zero-copy-body");

    // Cold move Files Pool from bound files-a.img -> files-b.img via OfflinePool::move_files_to.
    gamja_ok(&[
        "native",
        "move-files-pool",
        path_str(&current),
        path_str(&candidate),
    ]);

    // Boot candidate daemon on files-b.img and verify moved.txt survived SIGKILL + move-files-pool!
    let mut daemon = spawn_daemon(&candidate);
    let ready = wait_ready(&mut daemon, &socket);
    let nfs_addr = parse_addr(&ready, "nfs");
    runtime.block_on(async {
        let nfs = nfs_connect(nfs_addr).await;
        let fh = nfs.lookup_fh(&["moved.txt"]).await.unwrap();
        assert_eq!(
            nfs_read(&nfs, &fh, 0, 1024).await,
            b"survives-sigkill-and-move-files-pool"
        );
    });
    drain_daemon(&mut daemon, &socket);
}
