use crate::native;
#[path = "native/control_plane.rs"]
mod control_plane;

use std::{fs, path::Path};

struct Owner(std::process::Child);
impl Drop for Owner {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if std::thread::panicking() {
            use std::io::Read;
            if let Some(mut stderr) = self.0.stderr.take() {
                let mut text = String::new();
                let _ = stderr.read_to_string(&mut text);
                eprintln!("owner stderr: {text}");
            }
        }
    }
}

fn spawn_owner(config: &Path, handoff: Option<&str>) -> Owner {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_gamja"));
    command
        .args(["native", "serve"])
        .arg(config)
        .env("GAMJA_NATIVE_ADMIN_PASSWORD", "a-test-only-strong-password")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped());
    if let Some(token) = handoff {
        command.arg(token);
    }
    Owner(command.spawn().unwrap())
}

fn wait_ready(owner: &mut Owner, socket: &Path) -> native::ControlReply {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        if let Ok(reply) = native::control(socket, &native::ControlRequest::Status) {
            return reply;
        }
        if let Some(status) = owner.0.try_wait().unwrap() {
            use std::io::Read;
            let mut error = String::new();
            if let Some(mut stderr) = owner.0.stderr.take() {
                stderr.read_to_string(&mut error).unwrap();
            }
            panic!("native owner exited {status}: {error}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "native daemon did not start"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

fn assert_owner_start_rejected(config: &Path, message: &str) {
    use std::io::Read;
    use std::time::{Duration, Instant};

    let mut owner = spawn_owner(config, None);
    let deadline = Instant::now() + Duration::from_secs(10);
    let exit = loop {
        if let Some(exit) = owner.0.try_wait().unwrap() {
            break exit;
        }
        assert!(
            Instant::now() < deadline,
            "rejected owner configuration still running"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(!exit.success());
    let mut stderr = String::new();
    owner
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(stderr.contains(message), "{stderr}");
}

fn http(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    headers: &str,
) -> (u16, String, String) {
    use std::io::{Read, Write};
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut bytes = String::new();
    if let Err(error) = stream.read_to_string(&mut bytes) {
        assert!(
            error.kind() == std::io::ErrorKind::ConnectionReset && bytes.starts_with("HTTP/1.1 "),
            "HTTP read failed: {error}"
        );
    }
    let (head, body) = bytes.split_once("\r\n\r\n").unwrap();
    let status = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    (status, head.into(), body.into())
}

fn read_nfs(address: std::net::SocketAddr) -> (Vec<u8>, Vec<u8>) {
    let mut ops = nfs::wire::Encoder::default();
    ops.u32(24);
    ops.u32(15);
    ops.string("persistent");
    ops.u32(10);
    let body = nfs_call(address, &ops.bytes, 3);
    let mut input = nfs::wire::Decoder::new(&body);
    assert_eq!(input.u32().unwrap(), 0);
    input.opaque(1024).unwrap();
    assert_eq!(input.u32().unwrap(), 3);
    assert_eq!((input.u32().unwrap(), input.u32().unwrap()), (24, 0));
    assert_eq!((input.u32().unwrap(), input.u32().unwrap()), (15, 0));
    assert_eq!((input.u32().unwrap(), input.u32().unwrap()), (10, 0));
    let handle = input.opaque(128).unwrap().to_vec();

    let mut ops = nfs::wire::Encoder::default();
    ops.u32(22);
    ops.opaque(&handle);
    ops.u32(25);
    ops.fixed(&[0; 16]);
    ops.u64(0);
    ops.u32(1024);
    let body = nfs_call(address, &ops.bytes, 2);
    let mut input = nfs::wire::Decoder::new(&body);
    assert_eq!(input.u32().unwrap(), 0);
    input.opaque(1024).unwrap();
    assert_eq!(input.u32().unwrap(), 2);
    assert_eq!((input.u32().unwrap(), input.u32().unwrap()), (22, 0));
    assert_eq!((input.u32().unwrap(), input.u32().unwrap()), (25, 0));
    assert_eq!(input.u32().unwrap(), 1);
    let bytes = input.opaque(1024).unwrap().to_vec();
    (handle, bytes)
}

fn nfs_call(address: std::net::SocketAddr, operations: &[u8], count: u32) -> Vec<u8> {
    static NEXT_XID: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(42);
    let xid = NEXT_XID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut auth = nfs::wire::Encoder::default();
    auth.u32(42);
    auth.string("native-test");
    auth.u32(1000);
    auth.u32(1000);
    auth.u32(0);
    let mut rpc = nfs::wire::Encoder::default();
    for value in [xid, 0, 2, 100003, 4, 1, 1] {
        rpc.u32(value);
    }
    rpc.opaque(&auth.bytes);
    rpc.u32(0);
    rpc.opaque(&[]);
    rpc.string("");
    rpc.u32(0);
    rpc.u32(count);
    rpc.fixed(operations);

    let mut stream = std::net::TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    nfs::rpc::write_record(&mut stream, &rpc.bytes).unwrap();
    let bytes = nfs::rpc::read_record(&mut stream, 128 * 1024)
        .unwrap()
        .unwrap();
    let mut input = nfs::wire::Decoder::new(&bytes);
    assert_eq!(input.u32().unwrap(), xid);
    assert_eq!(input.u32().unwrap(), 1);
    assert_eq!(input.u32().unwrap(), 0);
    input.u32().unwrap();
    input.opaque(1024).unwrap();
    assert_eq!(input.u32().unwrap(), 0);
    bytes[24..].to_vec()
}

#[test]
fn native_daemon_raw_image_listeners_control_handoff_and_exclusive_owner() {
    use contracts::ObjectService;
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let image = root.path().join("pool.img");
    let pool = pool::Pool::create_image(&image, 32 << 20, volume::Limits::default()).unwrap();
    let files = pool.filesystem(model::DatasetId(7), true).unwrap();
    let objects = objects::FileObjects::new(files.clone()).unwrap();
    objects
        .put_object(
            model::DatasetId(7),
            "persistent",
            &mut std::io::Cursor::new(b"raw shared bytes"),
            model::ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let inode = files.lookup(1, "persistent").unwrap();
    files
        .setattr(
            inode,
            &filesystem::model::SetAttributes {
                uid: Some(1000),
                gid: Some(1000),
                mode: Some(0o600),
                ..Default::default()
            },
        )
        .unwrap();
    drop(objects);
    drop(files);
    let group = pool.id();
    drop(pool);

    let config = root.path().join("native.toml");
    let socket = root.path().join("run/native.sock");
    fs::write(&config,"devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\ndrain_timeout_seconds=10\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1:33333\"\nallow_insecure_loopback=true\nbootstrap_admin_password_env=\"GAMJA_NATIVE_ADMIN_PASSWORD\"\n[s3]\nbind=\"127.0.0.1:0\"\nwork_directory=\"transient-s3\"\nmax_object_bytes=1048576\nmax_spool_bytes=4194304\nrequest_timeout_seconds=2\n[s3.buckets]\nshared=7\n[nfs]\nbind=\"127.0.0.1:0\"\ndataset=7\nlease_seconds=2\nroot_squash=true\n").unwrap();
    let mut owner = spawn_owner(&config, None);
    let status = wait_ready(&mut owner, &socket);
    assert_eq!(
        status.group,
        group.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    assert_eq!(
        fs::metadata(socket.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(pool::Pool::open(std::slice::from_ref(&image), volume::Limits::default()).is_err());

    let (status_code, _, body) = http(status.auth.unwrap(), "GET", "/auth/status", "", "");
    assert_eq!(status_code, 200);
    assert!(body.contains("local_admin_initialized\":true"));
    let (status_code, _, _) = http(
        status.auth.unwrap(),
        "POST",
        "/auth/local/login",
        "{\"username\":\"admin\",\"password\":\"a-test-only-strong-password\"}",
        "Origin: http://127.0.0.1:33333\r\nContent-Type: application/json\r\n",
    );
    assert_eq!(status_code, 200);
    let (code, _, _) = http(status.s3.unwrap(), "GET", "/shared/persistent", "", "");
    assert!(code == 403 || code == 401);
    let (handle, bytes) = read_nfs(status.nfs.unwrap());
    assert_eq!(bytes, b"raw shared bytes");

    let reply = native::control(&socket, &native::ControlRequest::Handoff).unwrap();
    assert!(reply.ok, "{:?}", reply.error);
    assert_eq!(reply.handoff_token.as_ref().unwrap().len(), 128);
    assert!(owner.0.wait().unwrap().success());
    let reopened = pool::OfflinePool::open(
        std::slice::from_ref(&image),
        None,
        volume::Limits::default(),
    )
    .unwrap();
    assert_eq!(reopened.id(), group);
    drop(reopened);

    let mut successor = spawn_owner(&config, reply.handoff_token.as_deref());
    let next = wait_ready(&mut successor, &socket);
    let (next_handle, next_bytes) = read_nfs(next.nfs.unwrap());
    assert_eq!(next_handle, handle);
    assert_eq!(next_bytes, bytes);
    let reply = native::control(&socket, &native::ControlRequest::Drain).unwrap();
    assert!(reply.ok, "{:?}", reply.error);
    assert!(reply.handoff_token.is_none());
    assert!(successor.0.wait().unwrap().success());
    assert!(!root.path().join("nfs-state").exists());
}

#[test]
fn automatic_control_replacement_reexecutes_and_recovers_after_source_unplug() {
    use contracts::ObjectService;

    let directory = tempfile::tempdir().unwrap();
    let base = directory.path().canonicalize().unwrap();
    let source = base.join("pool.img");
    let target = base.join("replacement.img");
    let approval = base.join("approval");
    let pool = pool::Pool::create_image_with_approval(
        &source,
        16 << 20,
        Some(&approval),
        volume::Limits::default(),
    )
    .unwrap();
    let info = pool
        .objects()
        .put_object(
            model::DatasetId(1),
            "kept",
            &mut std::io::Cursor::new(b"durable before replacement"),
            model::ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let group = pool.id();
    drop(pool);

    let config = base.join("native.toml");
    let socket = base.join("run/native.sock");
    fs::write(&config,"devices=[\"pool.img\"]\napproval_directory=\"approval\"\ncontrol_socket=\"run/native.sock\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1:33333\"\nallow_insecure_loopback=true\nbootstrap_admin_password_env=\"GAMJA_NATIVE_ADMIN_PASSWORD\"\n[console]\ninterval_seconds=1\njoin_candidates=[\"replacement.img\"]\n").unwrap();
    let mut owner = spawn_owner(&config, None);
    wait_ready(&mut owner, &socket);
    let pid = owner.0.id();
    let reply = native::control(
        &socket,
        &native::ControlRequest::ReplaceDevice {
            device: 0,
            target: target.clone(),
            image_capacity: Some(32 << 20),
        },
    )
    .unwrap();
    assert!(reply.ok, "{:?}", reply.error);
    assert_eq!(reply.phase, "restarting");
    wait_ready(&mut owner, &socket);
    assert_eq!(owner.0.id(), pid);
    let record: serde_json::Value =
        serde_json::from_str(&native::operation_status(&socket).unwrap()).unwrap();
    assert_eq!(record["phase"], "complete");
    assert!(volume::device::Group::open(std::slice::from_ref(&source)).is_err());
    fs::remove_file(&source).unwrap();
    assert!(
        native::control(&socket, &native::ControlRequest::Restart)
            .unwrap()
            .ok
    );
    wait_ready(&mut owner, &socket);
    assert!(
        native::control(&socket, &native::ControlRequest::Drain)
            .unwrap()
            .ok
    );
    assert!(owner.0.wait().unwrap().success());
    let pool =
        pool::OfflinePool::open(&[target], Some(&approval), volume::Limits::default()).unwrap();
    assert_eq!(pool.id(), group);
    let mut result = Vec::new();
    pool.objects()
        .get_range(&info, 0, info.size, &mut result)
        .unwrap();
    assert_eq!(result, b"durable before replacement");
}

mod external_identity {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
    use hmac::{Hmac, Mac};
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::{
        io::{Read, Write},
        net::{SocketAddr, TcpListener},
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    pub(super) struct Idp {
        pub(super) issuer: String,
        key: SigningKey,
        stop: Arc<AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
    }

    impl Idp {
        pub(super) fn new() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let issuer = format!("http://{}", listener.local_addr().unwrap());
            let key = SigningKey::from_bytes(&[99; 32]);
            let jwks = json!({"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","kid":"native-test","x":URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes())}]});
            let stop = Arc::new(AtomicBool::new(false));
            let (endpoint, stopping) = (issuer.clone(), stop.clone());
            let thread = std::thread::spawn(move || {
                while !stopping.load(Ordering::Acquire) {
                    let (mut stream, _) = match listener.accept() {
                        Ok(value) => value,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(Duration::from_millis(5));
                            continue;
                        }
                        Err(_) => break,
                    };
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut request = Vec::new();
                    let mut byte = [0; 1];
                    while request.len() < 8192 && !request.ends_with(b"\r\n\r\n") {
                        match stream.read(&mut byte) {
                            Ok(0) => break,
                            Ok(_) => request.push(byte[0]),
                            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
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
                        json!({"issuer":endpoint,"authorization_endpoint":format!("{endpoint}/authorize"),"token_endpoint":format!("{endpoint}/token"),"jwks_uri":format!("{endpoint}/jwks"),"code_challenge_methods_supported":["S256"]})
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

        pub(super) fn token(&self) -> String {
            self.token_exp(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs()
                    + 600,
            )
        }

        fn token_exp(&self, expiration: u64) -> String {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs();
            let claims = json!({"iss":self.issuer,"sub":"stable-native-person","aud":"native-console","iat":now-1,"exp":expiration,"groups":["operators"]});
            let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
            header.kid = Some("native-test".into());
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
            let _ = self.thread.take().unwrap().join();
        }
    }

    pub(super) struct Credentials {
        access: String,
        secret: String,
        token: String,
    }

    fn tag(xml: &str, name: &str) -> String {
        xml.split_once(&format!("<{name}>"))
            .unwrap()
            .1
            .split_once(&format!("</{name}>"))
            .unwrap()
            .0
            .into()
    }

    pub(super) async fn sts(
        client: &reqwest::Client,
        address: SocketAddr,
        token: &str,
    ) -> Credentials {
        let response = client
            .post(format!("http://{address}/sts"))
            .form(&[
                ("Action", "AssumeRoleWithWebIdentity"),
                ("Version", "2011-06-15"),
                ("RoleArn", "arn:aws:iam::123456789012:role/native"),
                ("RoleSessionName", "native-client"),
                ("WebIdentityToken", token),
                ("DurationSeconds", "900"),
            ])
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let xml = response.text().await.unwrap();
        Credentials {
            access: tag(&xml, "AccessKeyId"),
            secret: tag(&xml, "SecretAccessKey"),
            token: tag(&xml, "SessionToken"),
        }
    }

    fn mac(key: &[u8], message: &[u8]) -> Vec<u8> {
        let mut hmac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        hmac.update(message);
        hmac.finalize().into_bytes().to_vec()
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    pub(super) async fn signed(
        client: &reqwest::Client,
        address: SocketAddr,
        credentials: &Credentials,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> reqwest::Response {
        let output = std::process::Command::new("date")
            .args(["-u", "+%Y%m%dT%H%M%SZ"])
            .output()
            .unwrap();
        assert!(output.status.success());
        let time = String::from_utf8(output.stdout).unwrap();
        let time = time.trim();
        let date = &time[..8];
        let scope = format!("{date}/us-east-1/s3/aws4_request");
        let payload = hex(&Sha256::digest(body));
        let headers = format!(
            "host:{address}\nx-amz-content-sha256:{payload}\nx-amz-date:{time}\nx-amz-security-token:{}\n",
            credentials.token
        );
        let names = "host;x-amz-content-sha256;x-amz-date;x-amz-security-token";
        let (uri, query) = path.split_once('?').unwrap_or((path, ""));
        let canonical = format!("{method}\n{uri}\n{query}\n{headers}\n{names}\n{payload}");
        let to_sign = format!(
            "AWS4-HMAC-SHA256\n{time}\n{scope}\n{}",
            hex(&Sha256::digest(canonical.as_bytes()))
        );
        let key = mac(
            format!("AWS4{}", credentials.secret).as_bytes(),
            date.as_bytes(),
        );
        let key = mac(&key, b"us-east-1");
        let key = mac(&key, b"s3");
        let key = mac(&key, b"aws4_request");
        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={}",
            credentials.access,
            hex(&mac(&key, to_sign.as_bytes()))
        );
        client
            .request(
                method.parse::<reqwest::Method>().unwrap(),
                format!("http://{address}{path}"),
            )
            .header("authorization", authorization)
            .header("x-amz-date", time)
            .header("x-amz-content-sha256", payload)
            .header("x-amz-security-token", &credentials.token)
            .body(body.to_vec())
            .send()
            .await
            .unwrap()
    }

    include!("native/webdav.rs");
}
