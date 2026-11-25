//! Full Multi-Process MSA End-to-End Test Suite (`#283` §3).
//!
//! Spawns real compiled sibling binaries (`gamja-controller`, `gamja-agent`, `gamja-gw-s3`,
//! `gamja-gw-nfs`, `gamja-gw-registry`, `gamja-gw-webdav`, `gamja-console`, and slim `gamja` CLI)
//! resolved relative to `std::env::current_exe()` (`CARGO_TARGET_DIR/debug`, never hardcoded
//! `"target/debug"`), and reaps every child cleanly via RAII Drop guards even on panic.

use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use contracts::{
    agent::{AgentAdmin, OnlineGcRequest},
    controller::{
        AdminOpKind, AdminOpRequest, AuditListRequest, JoinTokenSpec, PeerRole, verify_audit_chain,
    },
    replication::{ReplicaGroupId, ReplicaId},
};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use hmac::{Hmac, Mac};
use nfs_v4::{
    ArgOp, CompoundArgs, CompoundRes, CreateMode4, LockOwner4, LockType4, Locker4, OpenClaim4,
    OpenFlag4, OpenOwner4, ResOpData, Stateid4,
};
use onc_xdr::{Pack, Unpack};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use transport::{AgentClient, ClientConfig, ControllerClient, JoinToken};

const S3_ACCESS_KEY: &str = "AKIA_GAMJA_MSA_E2E";
const S3_SECRET_KEY: &str = "secret-gamja-msa-e2e-signing-key-32b";
const ADMIN_PASSWORD: &str = "Gamja-MSA-E2E-Admin-Pass-2026!";
const DIRECT_AGENT_TOKEN: &str = "gamja-msa-direct-agent-bearer-token-32b";

// ---------------------------------------------------------------------------
// Sibling Binary Locator, ProcessGuard, Port & HTTP Helpers
// ---------------------------------------------------------------------------

fn sibling_bin(name: &str) -> PathBuf {
    let exe = std::env::current_exe().expect("current_exe");
    let debug_dir = exe
        .parent()
        .and_then(Path::parent)
        .expect("CARGO_TARGET_DIR/debug");
    let candidate = debug_dir.join(name);
    assert!(
        candidate.is_file(),
        "sibling MSA binary missing at {}; run `mise run build:msa-bins` first",
        candidate.display()
    );
    candidate
}

struct ProcessGuard {
    name: String,
    child: Child,
    stderr_path: PathBuf,
}

impl ProcessGuard {
    fn spawn(name: &str, mut cmd: Command, log_dir: &Path) -> Self {
        let stderr_path = log_dir.join(format!(
            "{}-{}.stderr.log",
            name,
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let stderr_file = File::create(&stderr_path).expect("create stderr log file");
        let child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr_file))
            .spawn()
            .unwrap_or_else(|e| panic!("failed to spawn {name}: {e}"));
        Self {
            name: name.to_owned(),
            child,
            stderr_path,
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn is_alive(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    fn stderr_contents(&self) -> String {
        fs::read_to_string(&self.stderr_path).unwrap_or_default()
    }

    fn kill_and_wait(&mut self) {
        let _ = self.child.kill();
        let status = self.child.wait().expect("wait after SIGKILL");
        assert!(
            !status.success(),
            "{} unexpectedly exited 0 after SIGKILL",
            self.name
        );
    }

    fn terminate_and_wait(&mut self) {
        let pid = self.child.id().to_string();
        let _ = Command::new("kill").args(["-TERM", &pid]).output();
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "{} did not exit cleanly after SIGTERM ({status}):\n{}",
                    self.name,
                    self.stderr_contents()
                );
                return;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!(
                    "{} timed out draining after SIGTERM:\n{}",
                    self.name,
                    self.stderr_contents()
                );
            }
            thread::sleep(Duration::from_millis(25));
        }
    }
}

impl Drop for ProcessGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if thread::panicking() {
            let log = self.stderr_contents();
            if !log.is_empty() {
                eprintln!(
                    "=== {} (pid {}) stderr ===\n{log}",
                    self.name,
                    self.child.id()
                );
            }
        }
    }
}

fn reserve_loopback_addrs(count: usize) -> Vec<SocketAddr> {
    let listeners: Vec<TcpListener> = (0..count)
        .map(|_| TcpListener::bind("127.0.0.1:0").expect("bind loopback port"))
        .collect();
    listeners
        .iter()
        .map(|l| l.local_addr().expect("local_addr"))
        .collect()
}

fn run_bin_ok(bin: &str, args: &[&str], envs: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(sibling_bin(bin));
    cmd.args(args);
    for &(k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd
        .output()
        .unwrap_or_else(|e| panic!("run {bin} {args:?}: {e}"));
    assert!(
        out.status.success(),
        "{bin} {args:?} failed ({}):\nstdout={}\nstderr={}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn http_get_raw(addr: SocketAddr, path: &str) -> std::result::Result<(u16, String), String> {
    let mut stream =
        TcpStream::connect_timeout(&addr, Duration::from_secs(2)).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut raw = String::new();
    stream.read_to_string(&mut raw).map_err(|e| e.to_string())?;
    let status = raw
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP reply: {raw}"))?;
    let body = raw
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_owned())
        .unwrap_or_default();
    Ok((status, body))
}

fn wait_readyz(proc: &mut ProcessGuard, metrics_addr: SocketAddr, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = proc.child.try_wait().unwrap() {
            panic!(
                "{} exited early ({status}) before /readyz:\n{}",
                proc.name,
                proc.stderr_contents()
            );
        }
        if let Ok((200, _)) = http_get_raw(metrics_addr, "/readyz") {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{} did not reach /readyz 200 at {} within {:?}:\n{}",
            proc.name,
            metrics_addr,
            timeout,
            proc.stderr_contents()
        );
        thread::sleep(Duration::from_millis(40));
    }
}

// ---------------------------------------------------------------------------
// Real AWS SigV4 S3 Client Helper
// ---------------------------------------------------------------------------

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn s3_request(
    client: &reqwest::Client,
    addr: SocketAddr,
    method: &str,
    path: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    // Compute UTC YYYYMMDD and YYYYMMDDTHHMMSSZ without external chrono dependency.
    let (year, month, day, hour, min, sec) = unix_to_utc(now_secs);
    let date_stamp = format!("{year:04}{month:02}{day:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    let host = addr.to_string();
    let payload_hash = hex_lower(&Sha256::digest(body));

    let canonical_headers =
        format!("host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n");
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request =
        format!("{method}\n{path}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}");
    let scope = format!("{date_stamp}/us-east-1/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex_lower(&Sha256::digest(canonical_request.as_bytes()))
    );
    let k_date = hmac_sha256(
        format!("AWS4{S3_SECRET_KEY}").as_bytes(),
        date_stamp.as_bytes(),
    );
    let k_region = hmac_sha256(&k_date, b"us-east-1");
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={S3_ACCESS_KEY}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );

    let url = format!("http://{host}{path}");
    let resp = client
        .request(
            reqwest::Method::from_bytes(method.as_bytes()).unwrap(),
            &url,
        )
        .header("host", &host)
        .header("x-amz-date", &amz_date)
        .header("x-amz-content-sha256", &payload_hash)
        .header("authorization", auth)
        .body(body.to_vec())
        .send()
        .await
        .expect("S3 HTTP request");
    let status = resp.status().as_u16();
    let bytes = resp.bytes().await.expect("S3 response bytes").to_vec();
    (status, bytes)
}

fn unix_to_utc(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let sec = (secs % 60) as u32;
    let rem = secs / 60;
    let min = (rem % 60) as u32;
    let rem = rem / 60;
    let hour = (rem % 24) as u32;
    let days = (rem / 24) as i64;
    // Howard Hinnant's civil_from_days algorithm (UTC).
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d, hour, min, sec)
}

// ---------------------------------------------------------------------------
// Real NFSv4.0 Synchronous Client Helper (COMPOUND over TCP + ONC-XDR)
// ---------------------------------------------------------------------------

struct NfsSession {
    stream: TcpStream,
    xid: u32,
    clientid: u64,
}

impl NfsSession {
    fn connect(addr: SocketAddr, id_tag: &[u8]) -> Self {
        let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5))
            .expect("connect to gamja-gw-nfs");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut sess = Self {
            stream,
            xid: 1,
            clientid: 0,
        };
        let set_res = sess.compound(vec![ArgOp::Setclientid {
            client_verifier: [7u8; 8],
            client_id: id_tag.to_vec(),
            cb_program: 0,
            cb_netid: "tcp".into(),
            cb_addr: "127.0.0.1.0.0".into(),
            callback_ident: 0,
        }]);
        assert_eq!(set_res.status, 0, "SETCLIENTID failed: {set_res:?}");
        let ResOpData::Setclientid {
            clientid,
            confirm_verifier,
        } = set_res.results[0].data
        else {
            panic!("expected Setclientid reply");
        };
        let conf = sess.compound(vec![ArgOp::SetclientidConfirm {
            clientid,
            verifier: confirm_verifier,
        }]);
        assert_eq!(conf.status, 0, "SETCLIENTID_CONFIRM failed: {conf:?}");
        sess.clientid = clientid;
        sess
    }

    fn compound(&mut self, ops: Vec<ArgOp>) -> CompoundRes {
        let xid = self.xid;
        self.xid = self.xid.wrapping_add(1);
        let args = CompoundArgs {
            tag: String::new(),
            minorversion: 0,
            ops,
        };
        let mut body = Vec::new();
        args.pack(&mut body).unwrap();
        let mut call = Vec::new();
        for word in [
            xid,
            0,
            2,
            100003,
            4,
            1,
            1,
            24,
            0,
            4,
            u32::from_be_bytes(*b"msa4"),
            0,
            0,
            0,
            0,
            0,
        ] {
            call.extend_from_slice(&word.to_be_bytes());
        }
        call.extend_from_slice(&body);
        let mark = 0x8000_0000u32 | (call.len() as u32);
        self.stream.write_all(&mark.to_be_bytes()).unwrap();
        self.stream.write_all(&call).unwrap();

        let mut hdr = [0u8; 4];
        self.stream.read_exact(&mut hdr).unwrap();
        let len = (u32::from_be_bytes(hdr) & 0x7fff_ffff) as usize;
        let mut resp = vec![0u8; len];
        self.stream.read_exact(&mut resp).unwrap();
        let mut slice = &resp[24..];
        CompoundRes::unpack(&mut slice).unwrap().0
    }

    fn open_create(&mut self, owner: &[u8], filename: &str) -> (Vec<u8>, Stateid4, u32) {
        // Empty Fattr4: bitmap length = 0 (4 bytes) + opaque length = 0 (4 bytes).
        let empty_attrs = vec![0u8; 8];
        let open = self.compound(vec![
            ArgOp::Putrootfh,
            ArgOp::Open {
                seqid: 1,
                share_access: 3,
                share_deny: 0,
                owner: OpenOwner4 {
                    clientid: self.clientid,
                    owner: owner.to_vec(),
                },
                openhow: OpenFlag4::Create {
                    mode: CreateMode4::Unchecked,
                    attrs: empty_attrs,
                },
                claim: OpenClaim4::Null(filename.to_owned()),
            },
            ArgOp::Getfh,
        ]);
        assert_eq!(open.status, 0, "OPEN failed: {open:?}");
        let ResOpData::Open {
            stateid: open_id, ..
        } = open.results[1].data
        else {
            panic!("expected Open result");
        };
        let ResOpData::Fh(fh) = &open.results[2].data else {
            panic!("expected Getfh result");
        };
        let fh = fh.clone();
        let conf = self.compound(vec![
            ArgOp::Putfh(fh.clone()),
            ArgOp::OpenConfirm {
                stateid: stateid_bytes(open_id),
                seqid: 2,
            },
        ]);
        assert_eq!(conf.status, 0, "OPEN_CONFIRM failed: {conf:?}");
        let ResOpData::Stateid(confirmed) = conf.results[1].data else {
            panic!("expected OpenConfirm stateid");
        };
        (fh, confirmed, 3)
    }

    fn lock_write(
        &mut self,
        fh: &[u8],
        open_stateid: Stateid4,
        open_seqid: u32,
        lock_owner: &[u8],
        offset: u64,
        length: u64,
    ) -> Stateid4 {
        let res = self.compound(vec![
            ArgOp::Putfh(fh.to_vec()),
            ArgOp::Lock {
                locktype: LockType4::WriteLt,
                reclaim: false,
                offset,
                length,
                locker: Locker4::NewLockOwner {
                    open_seqid,
                    open_stateid,
                    lock_seqid: 0,
                    lock_owner: LockOwner4 {
                        clientid: self.clientid,
                        owner: lock_owner.to_vec(),
                    },
                },
            },
        ]);
        assert_eq!(res.status, 0, "LOCK failed: {res:?}");
        let ResOpData::Stateid(lock_id) = res.results[1].data else {
            panic!("expected Lock stateid");
        };
        lock_id
    }

    fn renew(&mut self) -> u32 {
        self.compound(vec![ArgOp::Renew {
            clientid: self.clientid,
        }])
        .status
    }

    fn write(&mut self, fh: &[u8], stateid: Stateid4, offset: u64, data: &[u8]) {
        let res = self.compound(vec![
            ArgOp::Putfh(fh.to_vec()),
            ArgOp::Write {
                stateid: stateid_bytes(stateid),
                offset,
                stable: 2,
                data: data.to_vec(),
            },
        ]);
        assert_eq!(res.status, 0, "WRITE failed: {res:?}");
    }

    fn read(&mut self, fh: &[u8], stateid: Stateid4, offset: u64, count: u32) -> Vec<u8> {
        let res = self.compound(vec![
            ArgOp::Putfh(fh.to_vec()),
            ArgOp::Read {
                stateid: stateid_bytes(stateid),
                offset,
                count,
            },
        ]);
        assert_eq!(res.status, 0, "READ failed: {res:?}");
        let ResOpData::Read { data, .. } = &res.results[1].data else {
            panic!("expected Read data");
        };
        data.clone()
    }
}

fn stateid_bytes(id: Stateid4) -> [u8; 16] {
    let mut out = Vec::new();
    id.pack(&mut out).unwrap();
    out.try_into().unwrap()
}

// ---------------------------------------------------------------------------
// Minimal Local Ed25519 OIDC JWKS Server (for `gamja-gw-registry` OCI push/pull)
// ---------------------------------------------------------------------------

struct MockIdp {
    issuer: String,
    key: SigningKey,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl MockIdp {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let key = SigningKey::from_bytes(&[0x42; 32]);
        let jwks = json!({
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "alg": "EdDSA",
                "use": "sig",
                "kid": "msa-e2e-kid",
                "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            }]
        });
        let stop = Arc::new(AtomicBool::new(false));
        let stop_ref = stop.clone();
        let issuer_ref = issuer.clone();
        let thread = thread::spawn(move || {
            while !stop_ref.load(Ordering::Acquire) {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body = if path == "/jwks" {
                    jwks.to_string()
                } else {
                    json!({
                        "issuer": issuer_ref,
                        "authorization_endpoint": format!("{issuer_ref}/authorize"),
                        "token_endpoint": format!("{issuer_ref}/token"),
                        "jwks_uri": format!("{issuer_ref}/jwks"),
                        "code_challenge_methods_supported": ["S256"],
                    })
                    .to_string()
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        Self {
            issuer,
            key,
            stop,
            thread: Some(thread),
        }
    }

    fn sign_token(&self, client_id: &str) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = json!({
            "iss": self.issuer,
            "sub": "msa-ci-publisher",
            "aud": client_id,
            "iat": now.saturating_sub(1),
            "exp": now + 600,
            "groups": ["operators"],
            "roles": ["registry-admin"],
        });
        let der = self.key.to_pkcs8_der().unwrap();
        let mut hdr = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        hdr.kid = Some("msa-e2e-kid".into());
        jsonwebtoken::encode(
            &hdr,
            &claims,
            &jsonwebtoken::EncodingKey::from_ed_der(der.as_bytes()),
        )
        .unwrap()
    }
}

impl Drop for MockIdp {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

// ---------------------------------------------------------------------------
// Console / WebDAV Session & 2-Step Guarded Admin Op Helpers
// ---------------------------------------------------------------------------

async fn resp_json<T: serde::de::DeserializeOwned>(resp: reqwest::Response) -> T {
    let bytes = resp.bytes().await.expect("HTTP response bytes");
    serde_json::from_slice(&bytes)
        .unwrap_or_else(|e| panic!("invalid JSON ({e}): {}", String::from_utf8_lossy(&bytes)))
}

async fn login_local_admin(client: &reqwest::Client, origin: &str) -> (String, String) {
    let payload = serde_json::to_vec(&json!({
        "username": "admin",
        "password": ADMIN_PASSWORD,
    }))
    .unwrap();
    let resp = client
        .post(format!("{origin}/auth/local/login"))
        .header("origin", origin)
        .header("content-type", "application/json")
        .body(payload)
        .send()
        .await
        .expect("login request");
    let status = resp.status();
    let cookie = resp
        .headers()
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .find_map(|s| s.split(';').next().map(str::to_owned))
        .unwrap_or_default();
    let body: Value = resp_json(resp).await;
    assert_eq!(status, 200, "login failed: {body}");
    assert!(!cookie.is_empty(), "missing Set-Cookie header");
    let csrf = body["csrf_token"].as_str().expect("csrf_token").to_owned();
    (cookie, csrf)
}

fn id_replica(n: u8) -> ReplicaId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaId(b)
}

fn id_group(n: u8) -> ReplicaGroupId {
    let mut b = [0u8; 16];
    b[15] = n;
    ReplicaGroupId(b)
}

// ===========================================================================
// Scenario 1: Auto Join-Token mTLS Bootstrap Across All 7 MSA Processes
// ===========================================================================

#[test]
fn msa_auto_join_token_mtls_bootstrap() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();

        let addrs = reserve_loopback_addrs(14);
        let (
            ctrl_addr,
            ctrl_metrics,
            agent_addr,
            agent_metrics,
            s3_addr,
            s3_metrics,
            nfs_addr,
            nfs_metrics,
            reg_addr,
            reg_metrics,
            dav_addr,
            dav_metrics,
            console_addr,
            console_metrics,
        ) = (
            addrs[0], addrs[1], addrs[2], addrs[3], addrs[4], addrs[5], addrs[6], addrs[7],
            addrs[8], addrs[9], addrs[10], addrs[11], addrs[12], addrs[13],
        );

        let ctrl_origin = format!("https://{ctrl_addr}");
        let ctrl_state = dir.path().join("ctrl-1");
        let ctrl_cfg_path = dir.path().join("ctrl-1.json");
        fs::write(
            &ctrl_cfg_path,
            serde_json::to_vec_pretty(&json!({
                "cluster_id": "msa-e2e-1",
                "group_id": id_group(1),
                "replica_id": id_replica(1),
                "node_id": "ctrl-1",
                "bind": ctrl_addr,
                "advertise_addr": ctrl_origin,
                "metrics_bind": ctrl_metrics,
                "state_dir": ctrl_state,
                "peers": [],
                "cert_dns_names": ["localhost"],
                "cert_ip_addrs": ["127.0.0.1"],
                "heartbeat_interval_ms": 150,
                "election_timeout_min_ms": 500,
                "election_timeout_max_ms": 900
            }))
            .unwrap(),
        )
        .unwrap();

        // 1. Initialize 1-node controller PKI & start `gamja-controller`.
        run_bin_ok(
            "gamja-controller",
            &["init", ctrl_cfg_path.to_str().unwrap()],
            &[],
        );
        let mut ctrl_cmd = Command::new(sibling_bin("gamja-controller"));
        ctrl_cmd.args(["serve", ctrl_cfg_path.to_str().unwrap()]);
        let mut ctrl_proc = ProcessGuard::spawn("gamja-controller", ctrl_cmd, &logs);
        wait_readyz(&mut ctrl_proc, ctrl_metrics, Duration::from_secs(20));

        // 2. Issue one-time GAMJA_JOIN_TOKENs via slim `gamja` operator CLI!
        let ctrl_pki = ctrl_state.join("pki");
        let issue_token = |role: &str, node_id: &str| -> String {
            let out = run_bin_ok(
                "gamja",
                &[
                    "join-token",
                    "issue",
                    role,
                    "--node-id",
                    node_id,
                    "--max-uses",
                    "1",
                    "--controller",
                    &ctrl_origin,
                    "--pki-dir",
                    ctrl_pki.to_str().unwrap(),
                ],
                &[],
            );
            let parsed: Value = serde_json::from_slice(&out.stdout).unwrap();
            parsed["token"].as_str().unwrap().to_owned()
        };

        let tok_agent = issue_token("agent", "agent-1");
        let tok_s3 = issue_token("gateway-s3", "gw-s3-1");
        let tok_nfs = issue_token("gateway-nfs", "gw-nfs-1");
        let tok_reg = issue_token("gateway-registry", "gw-reg-1");
        let tok_dav = issue_token("gateway-webdav", "gw-dav-1");
        let tok_console = issue_token("console", "console-1");

        // 3. Create storage image via slim `gamja storage create-image` & boot `gamja-agent`.
        let img = dir.path().join("agent1.img");
        run_bin_ok(
            "gamja",
            &["storage", "create-image", img.to_str().unwrap(), "67108864"],
            &[],
        );

        let mut agent_cmd = Command::new(sibling_bin("gamja-agent"));
        agent_cmd
            .arg("serve")
            .env("GAMJA_NODE_ID", "agent-1")
            .env("GAMJA_RACK", "rack-a")
            .env("GAMJA_DEVICES", img.to_str().unwrap())
            .env("GAMJA_AGENT_BIND", agent_addr.to_string())
            .env("GAMJA_METRICS_BIND", agent_metrics.to_string())
            .env("GAMJA_CONTROLLER", &ctrl_origin)
            .env("GAMJA_JOIN_TOKEN", &tok_agent)
            .env("GAMJA_PKI_DIR", dir.path().join("pki-agent-1"))
            .env("GAMJA_HEARTBEAT_INTERVAL_MS", "300")
            .env("GAMJA_AGENT_ALLOW_CONSOLE_ADMIN", "true")
            .env("GAMJA_BUCKETS", "photos=10")
            .env("GAMJA_NFS_DATASET", "20")
            .env("GAMJA_NFS_CREATE", "true")
            .env("GAMJA_NFS_ROOT_MODE", "777");
        let mut agent_proc = ProcessGuard::spawn("gamja-agent", agent_cmd, &logs);
        wait_readyz(&mut agent_proc, agent_metrics, Duration::from_secs(20));

        // Wait until slim `gamja status` shows enrolled active `agent-1`.
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let out = run_bin_ok(
                "gamja",
                &[
                    "status",
                    "--controller",
                    &ctrl_origin,
                    "--pki-dir",
                    ctrl_pki.to_str().unwrap(),
                ],
                &[],
            );
            let snap: Value = serde_json::from_slice(&out.stdout).unwrap();
            if snap["agents"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x["node_id"] == "agent-1"))
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "agent-1 heartbeat never registered"
            );
            thread::sleep(Duration::from_millis(100));
        }

        // Assert one-time join token replay FAILS CLOSED (401/409)!
        let parsed_tok = JoinToken::parse(&tok_agent).unwrap();
        let replay = ControllerClient::enroll_with_token(
            std::slice::from_ref(&ctrl_origin),
            &parsed_tok,
            "rogue-agent",
            vec![],
            vec!["127.0.0.1".into()],
        );
        assert!(
            matches!(
                replay,
                Err(model::Error::Unauthorized) | Err(model::Error::Conflict(_))
            ),
            "replayed one-time join token MUST fail closed, got: {replay:?}"
        );

        // 4. Boot all 4 stateless gateways + stateless `gamja-console` via one-time join tokens!
        let mut s3_cmd = Command::new(sibling_bin("gamja-gw-s3"));
        s3_cmd
            .arg("serve")
            .env("GAMJA_NODE_ID", "gw-s3-1")
            .env("GAMJA_S3_BIND", s3_addr.to_string())
            .env("GAMJA_METRICS_BIND", s3_metrics.to_string())
            .env("GAMJA_S3_WORK_DIR", dir.path().join("s3-spool"))
            .env("GAMJA_S3_USE_IDENTITY", "false")
            .env("GAMJA_S3_ACCESS_KEY", S3_ACCESS_KEY)
            .env("GAMJA_S3_SECRET_KEY", S3_SECRET_KEY)
            .env("GAMJA_S3_STATIC_BUCKETS", "photos")
            .env("GAMJA_CONTROLLER", &ctrl_origin)
            .env("GAMJA_JOIN_TOKEN", &tok_s3)
            .env("GAMJA_PKI_DIR", dir.path().join("pki-s3"));
        let mut s3_proc = ProcessGuard::spawn("gamja-gw-s3", s3_cmd, &logs);

        let mut nfs_cmd = Command::new(sibling_bin("gamja-gw-nfs"));
        nfs_cmd
            .arg("serve")
            .env("GAMJA_NODE_ID", "gw-nfs-1")
            .env("GAMJA_NFS_BIND", nfs_addr.to_string())
            .env("GAMJA_METRICS_BIND", nfs_metrics.to_string())
            .env("GAMJA_NFS_DATASET", "20")
            .env("GAMJA_NFS_ALLOWED_PEERS", "127.0.0.1/32,::1/128")
            .env("GAMJA_NFS_ROOT_SQUASH", "false")
            .env("GAMJA_CONTROLLER", &ctrl_origin)
            .env("GAMJA_JOIN_TOKEN", &tok_nfs)
            .env("GAMJA_PKI_DIR", dir.path().join("pki-nfs"));
        let mut nfs_proc = ProcessGuard::spawn("gamja-gw-nfs", nfs_cmd, &logs);

        let idp = MockIdp::start();
        let reg_origin = format!("http://{reg_addr}");
        let reg_cfg_path = dir.path().join("gw-registry.toml");
        fs::write(
            &reg_cfg_path,
            format!(
                r#"bind = "{reg_addr}"
metrics_bind = "{reg_metrics}"
public_origin = "{reg_origin}"
allow_insecure_loopback = true
work_directory = {:?}

[auth.oidc]
issuer = {:?}
client_id = "gamja-registry"
allowed_algorithms = ["EdDSA"]

[[roles]]
name = "publisher"
enabled = true
allow_any_authenticated = true
catalog = true

[[roles.repositories]]
repository = "team/*"
pull = true
push = true
delete = true
"#,
                dir.path().join("reg-spool").to_str().unwrap(),
                idp.issuer,
            ),
        )
        .unwrap();
        let mut reg_cmd = Command::new(sibling_bin("gamja-gw-registry"));
        reg_cmd
            .args(["serve", reg_cfg_path.to_str().unwrap()])
            .env("GAMJA_NODE_ID", "gw-reg-1")
            .env("GAMJA_CONTROLLER", &ctrl_origin)
            .env("GAMJA_JOIN_TOKEN", &tok_reg)
            .env("GAMJA_PKI_DIR", dir.path().join("pki-reg"));
        let mut reg_proc = ProcessGuard::spawn("gamja-gw-registry", reg_cmd, &logs);

        let dav_origin = format!("http://{dav_addr}");
        let dav_cfg_path = dir.path().join("gw-webdav.toml");
        fs::write(
            &dav_cfg_path,
            format!(
                r#"bind = "{dav_addr}"
metrics_bind = "{dav_metrics}"
public_origin = "{dav_origin}"
allow_insecure_loopback = true

[auth]
bootstrap_admin_password_env = "GAMJA_ADMIN_BOOTSTRAP_PASSWORD"
"#
            ),
        )
        .unwrap();
        let mut dav_cmd = Command::new(sibling_bin("gamja-gw-webdav"));
        dav_cmd
            .args(["serve", dav_cfg_path.to_str().unwrap()])
            .env("GAMJA_NODE_ID", "gw-dav-1")
            .env("GAMJA_ADMIN_BOOTSTRAP_PASSWORD", ADMIN_PASSWORD)
            .env("GAMJA_CONTROLLER", &ctrl_origin)
            .env("GAMJA_JOIN_TOKEN", &tok_dav)
            .env("GAMJA_PKI_DIR", dir.path().join("pki-dav"));
        let mut dav_proc = ProcessGuard::spawn("gamja-gw-webdav", dav_cmd, &logs);

        let console_origin = format!("http://{console_addr}");
        let mut console_cmd = Command::new(sibling_bin("gamja-console"));
        console_cmd
            .arg("serve")
            .env("GAMJA_NODE_ID", "console-1")
            .env("GAMJA_CONSOLE_BIND", console_addr.to_string())
            .env("GAMJA_METRICS_BIND", console_metrics.to_string())
            .env("GAMJA_PUBLIC_ORIGIN", &console_origin)
            .env("GAMJA_ALLOW_INSECURE_LOOPBACK", "true")
            .env("GAMJA_ADMIN_BOOTSTRAP_PASSWORD", ADMIN_PASSWORD)
            .env(
                "GAMJA_CONSOLE_UPLOAD_WORK_DIR",
                dir.path().join("console-spool"),
            )
            .env("GAMJA_CONTROLLER", &ctrl_origin)
            .env("GAMJA_JOIN_TOKEN", &tok_console)
            .env("GAMJA_PKI_DIR", dir.path().join("pki-console"));
        let mut console_proc = ProcessGuard::spawn("gamja-console", console_cmd, &logs);

        wait_readyz(&mut s3_proc, s3_metrics, Duration::from_secs(20));
        wait_readyz(&mut nfs_proc, nfs_metrics, Duration::from_secs(20));
        wait_readyz(&mut reg_proc, reg_metrics, Duration::from_secs(20));
        wait_readyz(&mut dav_proc, dav_metrics, Duration::from_secs(20));
        wait_readyz(&mut console_proc, console_metrics, Duration::from_secs(20));

        let http = reqwest::Client::new();

        // 5a. S3 PUT + GET over mTLS agent transport.
        let s3_payload = b"hello-from-s3-over-mtls-msa";
        let (code, body) = s3_request(&http, s3_addr, "PUT", "/photos/msa.txt", s3_payload).await;
        assert_eq!(
            code,
            200,
            "S3 PUT failed: {}",
            String::from_utf8_lossy(&body)
        );
        let (code, got) = s3_request(&http, s3_addr, "GET", "/photos/msa.txt", b"").await;
        assert_eq!(code, 200);
        assert_eq!(got, s3_payload);

        // 5b. NFSv4.0 OPEN(CREATE) + WRITE + READ over mTLS agent transport.
        let mut nfs = NfsSession::connect(nfs_addr, b"msa-e2e-nfs-client");
        let (fh, st, _) = nfs.open_create(b"msa-open-1", "nfs-msa.txt");
        nfs.write(&fh, st, 0, b"hello-from-nfs-msa");
        assert_eq!(nfs.read(&fh, st, 0, 18), b"hello-from-nfs-msa");

        // 5c. OCI Registry /v2/ + blob upload + manifest push + manifest pull!
        let jwt = idp.sign_token("gamja-registry");
        let reg_auth = format!("Basic {}", STANDARD.encode(format!("publisher:{jwt}")));
        let v2 = http
            .get(format!("{reg_origin}/v2/"))
            .header("authorization", &reg_auth)
            .send()
            .await
            .unwrap();
        assert_eq!(v2.status(), 200);

        let cfg_blob = br#"{"architecture":"arm64","os":"linux"}"#;
        let cfg_digest = format!("sha256:{}", hex_lower(&Sha256::digest(cfg_blob)));
        let up_cfg = http
            .post(format!(
                "{reg_origin}/v2/team/app/blobs/uploads/?digest={cfg_digest}"
            ))
            .header("authorization", &reg_auth)
            .header("content-type", "application/octet-stream")
            .body(cfg_blob.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(up_cfg.status(), 201, "config blob upload failed");

        let layer_blob = b"oci-layer-payload-msa-e2e";
        let layer_digest = format!("sha256:{}", hex_lower(&Sha256::digest(layer_blob)));
        let up_layer = http
            .post(format!(
                "{reg_origin}/v2/team/app/blobs/uploads/?digest={layer_digest}"
            ))
            .header("authorization", &reg_auth)
            .header("content-type", "application/octet-stream")
            .body(layer_blob.to_vec())
            .send()
            .await
            .unwrap();
        assert_eq!(up_layer.status(), 201, "layer blob upload failed");

        let manifest = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": cfg_digest,
                "size": cfg_blob.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": layer_digest,
                "size": layer_blob.len()
            }]
        }))
        .unwrap();
        let put_m = http
            .put(format!("{reg_origin}/v2/team/app/manifests/v1"))
            .header("authorization", &reg_auth)
            .header("content-type", "application/vnd.oci.image.manifest.v1+json")
            .body(manifest.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(put_m.status(), 201, "manifest push failed");
        let get_m = http
            .get(format!("{reg_origin}/v2/team/app/manifests/v1"))
            .header("authorization", &reg_auth)
            .send()
            .await
            .unwrap();
        assert_eq!(get_m.status(), 200);
        assert_eq!(get_m.bytes().await.unwrap().as_ref(), manifest.as_slice());

        // 5d. WebDAV PROPFIND + PUT + GET over mTLS agent transport!
        let (dav_cookie, dav_csrf) = login_local_admin(&http, &dav_origin).await;
        let cred_resp = http
            .post(format!("{dav_origin}/auth/dav/credentials"))
            .header("origin", &dav_origin)
            .header("cookie", &dav_cookie)
            .header("x-csrf-token", &dav_csrf)
            .send()
            .await
            .unwrap();
        assert_eq!(cred_resp.status(), 200, "WebDAV credential issue failed");
        let dav_cred: Value = resp_json(cred_resp).await;
        let dav_basic = format!(
            "Basic {}",
            STANDARD.encode(format!(
                "{}:{}",
                dav_cred["username"].as_str().unwrap(),
                dav_cred["password"].as_str().unwrap()
            ))
        );
        let propfind = http
            .request(
                reqwest::Method::from_bytes(b"PROPFIND").unwrap(),
                format!("{dav_origin}/dav/dataset-20/"),
            )
            .header("authorization", &dav_basic)
            .header("depth", "1")
            .send()
            .await
            .unwrap();
        assert_eq!(propfind.status(), 207, "WebDAV PROPFIND failed");
        let prop_xml = propfind.text().await.unwrap();
        assert!(
            prop_xml.contains("nfs-msa.txt"),
            "WebDAV PROPFIND should list NFS-created file: {prop_xml}"
        );

        let dav_put = http
            .put(format!("{dav_origin}/dav/dataset-20/dav-msa.txt"))
            .header("authorization", &dav_basic)
            .body("hello-from-webdav-msa")
            .send()
            .await
            .unwrap();
        assert!(
            matches!(dav_put.status().as_u16(), 200 | 201 | 204),
            "WebDAV PUT failed: {}",
            dav_put.status()
        );
        let dav_get = http
            .get(format!("{dav_origin}/dav/dataset-20/dav-msa.txt"))
            .header("authorization", &dav_basic)
            .send()
            .await
            .unwrap();
        assert_eq!(dav_get.status(), 200);
        assert_eq!(dav_get.text().await.unwrap(), "hello-from-webdav-msa");

        // 5e. Console Cluster UI snapshot + 2-Step Audited GC Trigger + BLAKE3 audit verification!
        let (con_cookie, con_csrf) = login_local_admin(&http, &console_origin).await;
        let cluster_snap: Value = resp_json(
            http.get(format!("{console_origin}/console/api/cluster/snapshot"))
                .header("cookie", &con_cookie)
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(cluster_snap["mode"], "cluster");
        assert_eq!(cluster_snap["controllers"].as_array().unwrap().len(), 1);
        assert_eq!(cluster_snap["agents"].as_array().unwrap().len(), 1);
        assert_eq!(cluster_snap["agents"][0]["node_id"], "agent-1");

        let gc_op = json!({
            "action": "gc_trigger",
            "target_node_id": "agent-1",
            "dry_run": true
        });
        let preview: Value = resp_json(
            http.post(format!("{console_origin}/console/api/admin/ops/preview"))
                .header("origin", &console_origin)
                .header("cookie", &con_cookie)
                .header("x-csrf-token", &con_csrf)
                .header("content-type", "application/json")
                .body(serde_json::to_vec(&json!({ "op": gc_op })).unwrap())
                .send()
                .await
                .unwrap(),
        )
        .await;
        let conf_tok = preview["confirmation_token"].as_str().unwrap();
        let conf_target = preview["expected_confirmation"].as_str().unwrap();

        let exec_resp = http
            .post(format!("{console_origin}/console/api/admin/ops"))
            .header("origin", &console_origin)
            .header("cookie", &con_cookie)
            .header("x-csrf-token", &con_csrf)
            .header("content-type", "application/json")
            .body(
                serde_json::to_vec(&json!({
                    "op": gc_op,
                    "confirmation_token": conf_tok,
                    "confirm_target": conf_target
                }))
                .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(exec_resp.status(), 200, "2-step guarded GC execute failed");
        let exec_body: Value = resp_json(exec_resp).await;
        assert_eq!(exec_body["ok"], true);
        assert!(exec_body["audit_seq"].as_u64().unwrap() >= 1);

        let audit_reply: contracts::controller::AuditListReply = resp_json(
            http.get(format!("{console_origin}/console/api/admin/audit"))
                .header("cookie", &con_cookie)
                .send()
                .await
                .unwrap(),
        )
        .await;
        verify_audit_chain(&audit_reply.entries, Some([0u8; 32])).unwrap();
        assert!(
            audit_reply
                .entries
                .iter()
                .any(|e| e.action == "gc_trigger" && e.target == "agent-1"),
            "immutable audit log must record console gc_trigger"
        );

        // Clean SIGTERM teardown in reverse dependency order.
        console_proc.terminate_and_wait();
        dav_proc.terminate_and_wait();
        reg_proc.terminate_and_wait();
        nfs_proc.terminate_and_wait();
        s3_proc.terminate_and_wait();
        agent_proc.terminate_and_wait();
        ctrl_proc.terminate_and_wait();
    });
}

// ===========================================================================
// Scenario 2: Gateway Rolling Restart Preserves Agent PID & Live NFS Leases
// ===========================================================================

#[test]
fn msa_gateway_rolling_restart_preserves_agent_and_nfs_leases() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();

        let addrs = reserve_loopback_addrs(8);
        let (
            agent_addr,
            agent_metrics,
            nfs_addr,
            nfs_metrics,
            s3_addr,
            s3_metrics,
            console_addr,
            console_metrics,
        ) = (
            addrs[0], addrs[1], addrs[2], addrs[3], addrs[4], addrs[5], addrs[6], addrs[7],
        );

        let img = dir.path().join("rolling.img");
        run_bin_ok(
            "gamja",
            &["storage", "create-image", img.to_str().unwrap(), "67108864"],
            &[],
        );

        let mut agent_cmd = Command::new(sibling_bin("gamja-agent"));
        agent_cmd
            .arg("serve")
            .env("GAMJA_NODE_ID", "agent-rolling")
            .env("GAMJA_DEVICES", img.to_str().unwrap())
            .env("GAMJA_AGENT_BIND", agent_addr.to_string())
            .env("GAMJA_METRICS_BIND", agent_metrics.to_string())
            .env("GAMJA_AGENT_TOKEN", DIRECT_AGENT_TOKEN)
            .env("GAMJA_BUCKETS", "photos=10")
            .env("GAMJA_NFS_DATASET", "20")
            .env("GAMJA_NFS_CREATE", "true")
            .env("GAMJA_NFS_ROOT_MODE", "777");
        let mut agent_proc = ProcessGuard::spawn("gamja-agent", agent_cmd, &logs);
        wait_readyz(&mut agent_proc, agent_metrics, Duration::from_secs(20));
        let initial_agent_pid = agent_proc.pid();
        let agent_client =
            AgentClient::with_config(ClientConfig::new(agent_addr, DIRECT_AGENT_TOKEN)).unwrap();
        let initial_pool_id = agent_client.status().unwrap().pool_id;

        let mut nfs_cmd = Command::new(sibling_bin("gamja-gw-nfs"));
        nfs_cmd
            .arg("serve")
            .env("GAMJA_NFS_BIND", nfs_addr.to_string())
            .env("GAMJA_METRICS_BIND", nfs_metrics.to_string())
            .env("GAMJA_NFS_DATASET", "20")
            .env("GAMJA_NFS_ALLOWED_PEERS", "127.0.0.1/32,::1/128")
            .env("GAMJA_NFS_ROOT_SQUASH", "false")
            .env("GAMJA_AGENT", agent_addr.to_string())
            .env("GAMJA_AGENT_TOKEN", DIRECT_AGENT_TOKEN);
        let mut nfs_proc = ProcessGuard::spawn("gamja-gw-nfs", nfs_cmd, &logs);
        wait_readyz(&mut nfs_proc, nfs_metrics, Duration::from_secs(20));

        let spawn_s3 = |tag: &str| {
            let mut cmd = Command::new(sibling_bin("gamja-gw-s3"));
            cmd.arg("serve")
                .env("GAMJA_S3_BIND", s3_addr.to_string())
                .env("GAMJA_METRICS_BIND", s3_metrics.to_string())
                .env(
                    "GAMJA_S3_WORK_DIR",
                    dir.path().join(format!("s3-spool-{tag}")),
                )
                .env("GAMJA_S3_USE_IDENTITY", "false")
                .env("GAMJA_S3_ACCESS_KEY", S3_ACCESS_KEY)
                .env("GAMJA_S3_SECRET_KEY", S3_SECRET_KEY)
                .env("GAMJA_S3_STATIC_BUCKETS", "photos")
                .env("GAMJA_AGENT", agent_addr.to_string())
                .env("GAMJA_AGENT_TOKEN", DIRECT_AGENT_TOKEN);
            ProcessGuard::spawn(&format!("gamja-gw-s3-{tag}"), cmd, &logs)
        };
        let console_origin = format!("http://{console_addr}");
        let spawn_console = |tag: &str| {
            let mut cmd = Command::new(sibling_bin("gamja-console"));
            cmd.arg("serve")
                .env("GAMJA_CONSOLE_BIND", console_addr.to_string())
                .env("GAMJA_METRICS_BIND", console_metrics.to_string())
                .env("GAMJA_PUBLIC_ORIGIN", &console_origin)
                .env("GAMJA_ALLOW_INSECURE_LOOPBACK", "true")
                .env("GAMJA_ADMIN_BOOTSTRAP_PASSWORD", ADMIN_PASSWORD)
                .env(
                    "GAMJA_CONSOLE_UPLOAD_WORK_DIR",
                    dir.path().join(format!("console-spool-{tag}")),
                )
                .env("GAMJA_AGENT", agent_addr.to_string())
                .env("GAMJA_AGENT_TOKEN", DIRECT_AGENT_TOKEN);
            ProcessGuard::spawn(&format!("gamja-console-{tag}"), cmd, &logs)
        };

        let mut s3_proc = spawn_s3("v1");
        let mut console_proc = spawn_console("v1");
        wait_readyz(&mut s3_proc, s3_metrics, Duration::from_secs(20));
        wait_readyz(&mut console_proc, console_metrics, Duration::from_secs(20));

        // Open NFSv4.0 file + acquire byte-range WRITE lock + write chunk 1.
        let mut nfs = NfsSession::connect(nfs_addr, b"rolling-lease-client");
        let (fh, open_id, next_seq) = nfs.open_create(b"rolling-open", "leased.dat");
        let lock_id = nfs.lock_write(&fh, open_id, next_seq, b"rolling-lock", 0, 4096);
        let chunk1 = b"before-restart-";
        nfs.write(&fh, lock_id, 0, chunk1);

        // Rolling restart #1: SIGTERM `gamja-gw-s3` -> respawn on same port while NFS stays live!
        s3_proc.terminate_and_wait();
        assert_eq!(nfs.renew(), 0, "NFS RENEW failed during S3 restart");
        let chunk2 = b"during-s3-restart-";
        nfs.write(&fh, lock_id, chunk1.len() as u64, chunk2);
        let mut s3_proc_v2 = spawn_s3("v2");
        wait_readyz(&mut s3_proc_v2, s3_metrics, Duration::from_secs(20));

        // Rolling restart #2: SIGTERM `gamja-console` -> respawn on same port while NFS stays live!
        console_proc.terminate_and_wait();
        assert_eq!(nfs.renew(), 0, "NFS RENEW failed during Console restart");
        let chunk3 = b"after-console-restart";
        nfs.write(&fh, lock_id, (chunk1.len() + chunk2.len()) as u64, chunk3);
        let mut console_proc_v2 = spawn_console("v2");
        wait_readyz(
            &mut console_proc_v2,
            console_metrics,
            Duration::from_secs(20),
        );

        // Verify continuous NFS read with 0 STALE_CLIENTID errors!
        assert_eq!(nfs.renew(), 0, "NFS RENEW failed after restarts");
        let mut expected = Vec::new();
        expected.extend_from_slice(chunk1);
        expected.extend_from_slice(chunk2);
        expected.extend_from_slice(chunk3);
        assert_eq!(nfs.read(&fh, lock_id, 0, expected.len() as u32), expected);

        // Verify `gamja-agent` PID & pool identity were completely untouched!
        assert!(agent_proc.is_alive(), "gamja-agent must remain alive");
        assert_eq!(agent_proc.pid(), initial_agent_pid);
        assert_eq!(agent_client.status().unwrap().pool_id, initial_pool_id);

        // Verify restarted `gamja-gw-s3` and `gamja-console` serve cleanly!
        let http = reqwest::Client::new();
        let (code, _) = s3_request(&http, s3_addr, "PUT", "/photos/post-roll.txt", b"ok-v2").await;
        assert_eq!(code, 200);
        let (code, body) = s3_request(&http, s3_addr, "GET", "/photos/post-roll.txt", b"").await;
        assert_eq!(code, 200);
        assert_eq!(body, b"ok-v2");

        let (cookie, _) = login_local_admin(&http, &console_origin).await;
        let snap: Value = resp_json(
            http.get(format!("{console_origin}/console/api/cluster/snapshot"))
                .header("cookie", &cookie)
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(snap["agents"][0]["node_id"], "agent-rolling");

        console_proc_v2.terminate_and_wait();
        s3_proc_v2.terminate_and_wait();
        nfs_proc.terminate_and_wait();
        agent_proc.terminate_and_wait();
    });
}

// ===========================================================================
// Scenario 3: Direct Single-Node `GAMJA_AGENT` Bypass (Zero Controller)
// ===========================================================================

#[test]
fn msa_direct_single_node_agent_bypass() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();

        let addrs = reserve_loopback_addrs(8);
        let (
            agent_addr,
            agent_metrics,
            s3_addr,
            s3_metrics,
            nfs_addr,
            nfs_metrics,
            console_addr,
            console_metrics,
        ) = (
            addrs[0], addrs[1], addrs[2], addrs[3], addrs[4], addrs[5], addrs[6], addrs[7],
        );

        let img = dir.path().join("direct.img");
        run_bin_ok(
            "gamja",
            &["storage", "create-image", img.to_str().unwrap(), "67108864"],
            &[],
        );

        let mut agent_cmd = Command::new(sibling_bin("gamja-agent"));
        agent_cmd
            .arg("serve")
            .env("GAMJA_NODE_ID", "direct-agent-1")
            .env("GAMJA_DEVICES", img.to_str().unwrap())
            .env("GAMJA_AGENT_BIND", agent_addr.to_string())
            .env("GAMJA_METRICS_BIND", agent_metrics.to_string())
            .env("GAMJA_AGENT_TOKEN", DIRECT_AGENT_TOKEN)
            .env("GAMJA_AGENT_ALLOW_CONSOLE_ADMIN", "true")
            .env("GAMJA_BUCKETS", "photos=10")
            .env("GAMJA_NFS_DATASET", "20")
            .env("GAMJA_NFS_CREATE", "true")
            .env("GAMJA_NFS_ROOT_MODE", "777");
        let mut agent_proc = ProcessGuard::spawn("gamja-agent", agent_cmd, &logs);
        wait_readyz(&mut agent_proc, agent_metrics, Duration::from_secs(20));

        let mut s3_cmd = Command::new(sibling_bin("gamja-gw-s3"));
        s3_cmd
            .arg("serve")
            .env("GAMJA_S3_BIND", s3_addr.to_string())
            .env("GAMJA_METRICS_BIND", s3_metrics.to_string())
            .env("GAMJA_S3_WORK_DIR", dir.path().join("s3-spool"))
            .env("GAMJA_S3_USE_IDENTITY", "false")
            .env("GAMJA_S3_ACCESS_KEY", S3_ACCESS_KEY)
            .env("GAMJA_S3_SECRET_KEY", S3_SECRET_KEY)
            .env("GAMJA_S3_STATIC_BUCKETS", "photos")
            .env("GAMJA_AGENT", agent_addr.to_string())
            .env("GAMJA_AGENT_TOKEN", DIRECT_AGENT_TOKEN);
        let mut s3_proc = ProcessGuard::spawn("gamja-gw-s3", s3_cmd, &logs);

        let mut nfs_cmd = Command::new(sibling_bin("gamja-gw-nfs"));
        nfs_cmd
            .arg("serve")
            .env("GAMJA_NFS_BIND", nfs_addr.to_string())
            .env("GAMJA_METRICS_BIND", nfs_metrics.to_string())
            .env("GAMJA_NFS_DATASET", "20")
            .env("GAMJA_NFS_ALLOWED_PEERS", "127.0.0.1/32,::1/128")
            .env("GAMJA_NFS_ROOT_SQUASH", "false")
            .env("GAMJA_AGENT", agent_addr.to_string())
            .env("GAMJA_AGENT_TOKEN", DIRECT_AGENT_TOKEN);
        let mut nfs_proc = ProcessGuard::spawn("gamja-gw-nfs", nfs_cmd, &logs);

        let console_origin = format!("http://{console_addr}");
        let mut console_cmd = Command::new(sibling_bin("gamja-console"));
        console_cmd
            .arg("serve")
            .env("GAMJA_CONSOLE_BIND", console_addr.to_string())
            .env("GAMJA_METRICS_BIND", console_metrics.to_string())
            .env("GAMJA_PUBLIC_ORIGIN", &console_origin)
            .env("GAMJA_ALLOW_INSECURE_LOOPBACK", "true")
            .env("GAMJA_ADMIN_BOOTSTRAP_PASSWORD", ADMIN_PASSWORD)
            .env("GAMJA_CONSOLE_ALLOW_DIRECT_ADMIN", "true")
            .env(
                "GAMJA_CONSOLE_UPLOAD_WORK_DIR",
                dir.path().join("console-spool"),
            )
            .env("GAMJA_AGENT", agent_addr.to_string())
            .env("GAMJA_AGENT_TOKEN", DIRECT_AGENT_TOKEN);
        let mut console_proc = ProcessGuard::spawn("gamja-console", console_cmd, &logs);

        wait_readyz(&mut s3_proc, s3_metrics, Duration::from_secs(20));
        wait_readyz(&mut nfs_proc, nfs_metrics, Duration::from_secs(20));
        wait_readyz(&mut console_proc, console_metrics, Duration::from_secs(20));

        // S3 PUT + GET
        let http = reqwest::Client::new();
        let (code, _) = s3_request(&http, s3_addr, "PUT", "/photos/direct.txt", b"direct-s3").await;
        assert_eq!(code, 200);
        let (code, got) = s3_request(&http, s3_addr, "GET", "/photos/direct.txt", b"").await;
        assert_eq!(code, 200);
        assert_eq!(got, b"direct-s3");

        // NFS write + read
        let mut nfs = NfsSession::connect(nfs_addr, b"direct-nfs-client");
        let (fh, st, _) = nfs.open_create(b"direct-open", "direct-nfs.txt");
        nfs.write(&fh, st, 0, b"direct-nfs-ok");
        assert_eq!(nfs.read(&fh, st, 0, 13), b"direct-nfs-ok");

        // Console UI snapshot + Cluster snapshot (direct mode) + slim CLI direct status!
        let (cookie, _) = login_local_admin(&http, &console_origin).await;
        let ui_snap = http
            .get(format!("{console_origin}/console/api/snapshot"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(ui_snap.status(), 200);
        let cluster_snap: Value = resp_json(
            http.get(format!("{console_origin}/console/api/cluster/snapshot"))
                .header("cookie", &cookie)
                .send()
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(cluster_snap["mode"], "direct");
        assert_eq!(cluster_snap["agents"][0]["node_id"], "direct-agent-1");

        // `:9090/metrics` scrape on ALL 4 processes!
        for (label, maddr, marker) in [
            ("gamja-agent", agent_metrics, "gamja_agent_info"),
            ("gamja-gw-s3", s3_metrics, "gamja_node_ready 1"),
            ("gamja-gw-nfs", nfs_metrics, "gamja_node_ready 1"),
            ("gamja-console", console_metrics, "gamja_node_ready 1"),
        ] {
            let (code, prom) = http_get_raw(maddr, "/metrics").unwrap();
            assert_eq!(code, 200, "{label} /metrics failed");
            assert!(
                prom.contains(marker),
                "{label} /metrics missing '{marker}':\n{prom}"
            );
        }

        // Verify slim `gamja probe` and `gamja status --agent` in direct mode!
        run_bin_ok(
            "gamja",
            &["probe", &format!("http://{agent_metrics}/readyz")],
            &[],
        );
        let direct_status = run_bin_ok(
            "gamja",
            &[
                "status",
                "--agent",
                &agent_addr.to_string(),
                "--token",
                DIRECT_AGENT_TOKEN,
            ],
            &[],
        );
        let direct_json: Value = serde_json::from_slice(&direct_status.stdout).unwrap();
        assert_eq!(direct_json["node_id"], "direct-agent-1");

        console_proc.terminate_and_wait();
        nfs_proc.terminate_and_wait();
        s3_proc.terminate_and_wait();
        agent_proc.terminate_and_wait();
    });
}

// ===========================================================================
// Scenario 4: 3-Node Controller Quorum Failover (<3s) & `control_outage`
// ===========================================================================

#[test]
fn msa_controller_3node_quorum_leader_kill_and_control_outage() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let dir = tempfile::tempdir().unwrap();
        let logs = dir.path().join("logs");
        fs::create_dir_all(&logs).unwrap();

        let addrs = reserve_loopback_addrs(10);
        let ctrl_addrs = [addrs[0], addrs[1], addrs[2]];
        let ctrl_metrics = [addrs[3], addrs[4], addrs[5]];
        let (agent_addr, agent_metrics, s3_addr, s3_metrics) =
            (addrs[6], addrs[7], addrs[8], addrs[9]);

        let ctrl_origins: Vec<String> = ctrl_addrs.iter().map(|a| format!("https://{a}")).collect();
        let seeds_csv = ctrl_origins.join(",");
        let mut all_cfgs = Vec::new();
        let mut cfg_paths = Vec::new();
        for idx in 0..3usize {
            let peers: Vec<Value> = (0..3usize)
                .filter(|&p| p != idx)
                .map(|p| {
                    json!({
                        "replica_id": id_replica((p + 1) as u8),
                        "node_id": format!("ctrl-{}", p + 1),
                        "addr": ctrl_origins[p],
                    })
                })
                .collect();
            let cfg = json!({
                "cluster_id": "msa-ha-3",
                "group_id": id_group(3),
                "replica_id": id_replica((idx + 1) as u8),
                "node_id": format!("ctrl-{}", idx + 1),
                "bind": ctrl_addrs[idx],
                "advertise_addr": ctrl_origins[idx],
                "metrics_bind": ctrl_metrics[idx],
                "state_dir": dir.path().join(format!("ctrl-{}", idx + 1)),
                "peers": peers,
                "cert_dns_names": ["localhost"],
                "cert_ip_addrs": ["127.0.0.1"],
                "heartbeat_interval_ms": 150,
                "election_timeout_min_ms": 500,
                "election_timeout_max_ms": 900
            });
            let path = dir.path().join(format!("ctrl-{}.json", idx + 1));
            fs::write(&path, serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
            cfg_paths.push(path);
            all_cfgs.push(cfg);
        }
        let cluster_init_path = dir.path().join("cluster-init.json");
        fs::write(
            &cluster_init_path,
            serde_json::to_vec_pretty(&all_cfgs).unwrap(),
        )
        .unwrap();

        // Initialize shared Root CA + 3 controller leaf certs!
        run_bin_ok(
            "gamja-controller",
            &["init", cluster_init_path.to_str().unwrap()],
            &[],
        );

        let mut ctrls: Vec<ProcessGuard> = (0..3)
            .map(|i| {
                let mut cmd = Command::new(sibling_bin("gamja-controller"));
                cmd.args(["serve", cfg_paths[i].to_str().unwrap()]);
                ProcessGuard::spawn(&format!("gamja-controller-{}", i + 1), cmd, &logs)
            })
            .collect();

        let admin_pki = dir.path().join("ctrl-1/pki");
        let ctrl_client =
            ControllerClient::connect_mtls_files(ctrl_origins.clone(), &admin_pki).unwrap();
        ctrl_client.with_timeout(Duration::from_secs(2)).unwrap();

        // Wait for initial 3-node quorum leader election.
        let initial_snap = {
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                if let Ok(snap) = ctrl_client.cluster_snapshot()
                    && !snap.leader_addr.is_empty()
                    && snap.quorum_size == 2
                {
                    break snap;
                }
                assert!(
                    Instant::now() < deadline,
                    "3-node controller failed to elect leader"
                );
                thread::sleep(Duration::from_millis(50));
            }
        };
        let initial_leader_addr = initial_snap.leader_addr.clone();

        // Issue join tokens & boot `gamja-agent` + `gamja-gw-s3` against all 3 controller seeds!
        let tok_agent = ctrl_client
            .issue_join_token(&JoinTokenSpec {
                role: PeerRole::Agent,
                node_hint: Some("agent-ha-1".into()),
                ttl_secs: 600,
                max_uses: 1,
            })
            .unwrap()
            .token;
        let tok_s3 = ctrl_client
            .issue_join_token(&JoinTokenSpec {
                role: PeerRole::GatewayS3,
                node_hint: Some("gw-s3-ha-1".into()),
                ttl_secs: 600,
                max_uses: 1,
            })
            .unwrap()
            .token;
        let unused_tok = ctrl_client
            .issue_join_token(&JoinTokenSpec {
                role: PeerRole::GatewayS3,
                node_hint: Some("gw-s3-outage".into()),
                ttl_secs: 600,
                max_uses: 1,
            })
            .unwrap()
            .token;

        let img = dir.path().join("ha.img");
        run_bin_ok(
            "gamja",
            &["storage", "create-image", img.to_str().unwrap(), "67108864"],
            &[],
        );

        let mut agent_cmd = Command::new(sibling_bin("gamja-agent"));
        agent_cmd
            .arg("serve")
            .env("GAMJA_NODE_ID", "agent-ha-1")
            .env("GAMJA_DEVICES", img.to_str().unwrap())
            .env("GAMJA_AGENT_BIND", agent_addr.to_string())
            .env("GAMJA_METRICS_BIND", agent_metrics.to_string())
            .env("GAMJA_CONTROLLER", &seeds_csv)
            .env("GAMJA_JOIN_TOKEN", &tok_agent)
            .env("GAMJA_PKI_DIR", dir.path().join("pki-agent"))
            .env("GAMJA_HEARTBEAT_INTERVAL_MS", "300")
            .env("GAMJA_BUCKETS", "photos=10");
        let mut agent_proc = ProcessGuard::spawn("gamja-agent", agent_cmd, &logs);
        wait_readyz(&mut agent_proc, agent_metrics, Duration::from_secs(20));

        let mut s3_cmd = Command::new(sibling_bin("gamja-gw-s3"));
        s3_cmd
            .arg("serve")
            .env("GAMJA_NODE_ID", "gw-s3-ha-1")
            .env("GAMJA_S3_BIND", s3_addr.to_string())
            .env("GAMJA_METRICS_BIND", s3_metrics.to_string())
            .env("GAMJA_S3_WORK_DIR", dir.path().join("s3-spool"))
            .env("GAMJA_S3_USE_IDENTITY", "false")
            .env("GAMJA_S3_ACCESS_KEY", S3_ACCESS_KEY)
            .env("GAMJA_S3_SECRET_KEY", S3_SECRET_KEY)
            .env("GAMJA_S3_STATIC_BUCKETS", "photos")
            .env("GAMJA_CONTROLLER", &seeds_csv)
            .env("GAMJA_JOIN_TOKEN", &tok_s3)
            .env("GAMJA_PKI_DIR", dir.path().join("pki-s3"));
        let mut s3_proc = ProcessGuard::spawn("gamja-gw-s3", s3_cmd, &logs);
        wait_readyz(&mut s3_proc, s3_metrics, Duration::from_secs(20));

        let http = reqwest::Client::new();
        let (code, _) = s3_request(
            &http,
            s3_addr,
            "PUT",
            "/photos/before-outage.txt",
            b"pre-kill-ok",
        )
        .await;
        assert_eq!(code, 200);

        let audit_before = ctrl_client
            .list_audit(&AuditListRequest::default())
            .unwrap();
        assert!(audit_before.head_seq >= 2);

        // (a) Real OS SIGKILL on current controller leader -> new leader elected < 3s!
        let leader_idx = ctrl_origins
            .iter()
            .position(|o| o == &initial_leader_addr)
            .expect("leader index");
        let failover_start = Instant::now();
        ctrls[leader_idx].kill_and_wait();

        let survivors: Vec<String> = ctrl_origins
            .iter()
            .enumerate()
            .filter(|&(i, _)| i != leader_idx)
            .map(|(_, o)| o.clone())
            .collect();
        let failover_client =
            ControllerClient::connect_mtls_files(survivors.clone(), &admin_pki).unwrap();
        failover_client
            .with_timeout(Duration::from_secs(1))
            .unwrap();

        let new_leader_addr = loop {
            if let Ok(snap) = failover_client.cluster_snapshot()
                && !snap.leader_addr.is_empty()
                && snap.leader_addr != initial_leader_addr
            {
                break snap.leader_addr;
            }
            assert!(
                failover_start.elapsed() < Duration::from_secs(3),
                "3-node controller failover exceeded 3s SLA (elapsed {:?})",
                failover_start.elapsed()
            );
            thread::sleep(Duration::from_millis(50));
        };
        assert_ne!(new_leader_addr, initial_leader_addr);

        // Verify new leader can issue tokens & preserves full BLAKE3 audit chain!
        let post_failover_tok = failover_client
            .issue_join_token(&JoinTokenSpec {
                role: PeerRole::Console,
                node_hint: Some("console-after-failover".into()),
                ttl_secs: 300,
                max_uses: 1,
            })
            .unwrap();
        assert!(!post_failover_tok.token.is_empty());

        let audit_after = failover_client
            .list_audit(&AuditListRequest::default())
            .unwrap();
        assert!(audit_after.head_seq > audit_before.head_seq);
        verify_audit_chain(&audit_after.entries, Some([0u8; 32])).unwrap();

        // (b) Real OS SIGKILL on 2nd controller (`control_outage`: 1 of 3 alive -> quorum lost!)
        let second_victim = (0..3).find(|&i| i != leader_idx).unwrap();
        let last_survivor = (0..3)
            .find(|&i| i != leader_idx && i != second_victim)
            .unwrap();
        ctrls[second_victim].kill_and_wait();

        // Data-plane S3 I/O MUST continue 100% uninterrupted during total control outage!
        let (code, _) = s3_request(
            &http,
            s3_addr,
            "PUT",
            "/photos/during-outage.txt",
            b"data-plane-lives",
        )
        .await;
        assert_eq!(code, 200, "S3 PUT must succeed during control_outage");
        let (code, got) = s3_request(&http, s3_addr, "GET", "/photos/during-outage.txt", b"").await;
        assert_eq!(code, 200);
        assert_eq!(got, b"data-plane-lives");
        let (code, prev) =
            s3_request(&http, s3_addr, "GET", "/photos/before-outage.txt", b"").await;
        assert_eq!(code, 200);
        assert_eq!(prev, b"pre-kill-ok");

        // Control-plane writes & enrollment MUST fail closed (`503` / ResourceExhausted) without quorum!
        let outage_client = ControllerClient::connect_mtls_files(
            vec![ctrl_origins[last_survivor].clone()],
            &admin_pki,
        )
        .unwrap();
        outage_client.with_timeout(Duration::from_secs(2)).unwrap();

        // Wait briefly for the lone survivor's quorum lease to lapse if it was the leader.
        let outage_deadline = Instant::now() + Duration::from_secs(4);
        loop {
            let res = outage_client.issue_join_token(&JoinTokenSpec {
                role: PeerRole::GatewayS3,
                node_hint: Some("must-fail".into()),
                ttl_secs: 60,
                max_uses: 1,
            });
            if res.is_err() {
                break;
            }
            assert!(
                Instant::now() < outage_deadline,
                "lone controller without quorum must fail closed on token issue"
            );
            thread::sleep(Duration::from_millis(100));
        }

        let admin_err = outage_client.admin_execute(&AdminOpRequest {
            actor: "test-outage".into(),
            confirmation_digest: "aa".repeat(32),
            op: AdminOpKind::TriggerOnlineGc {
                target_node_id: "agent-ha-1".into(),
                request: OnlineGcRequest::default(),
            },
        });
        assert!(
            admin_err.is_err(),
            "admin_execute must fail closed during control_outage"
        );

        let enroll_err = ControllerClient::enroll_with_token(
            &[ctrl_origins[last_survivor].clone()],
            &JoinToken::parse(&unused_tok).unwrap(),
            "gw-s3-outage",
            vec![],
            vec!["127.0.0.1".into()],
        );
        assert!(
            enroll_err.is_err(),
            "enrollment must fail closed during control_outage"
        );

        s3_proc.terminate_and_wait();
        agent_proc.terminate_and_wait();
        ctrls[last_survivor].terminate_and_wait();
    });
}
