// Compile the owner module independently while the main CLI is wired by the parent.
#[allow(dead_code)]
#[path = "../src/backend/nfs/mod.rs"]
pub(crate) mod nfs_backend;
mod backend {
    pub(crate) use crate::nfs_backend as nfs;
}
#[allow(dead_code, unused_imports)]
#[path = "../src/daemon/native/mod.rs"]
mod native;

use std::{fs, path::Path};
#[test]
fn native_config_resolves_paths_and_rejects_unbounded_or_reference_fields() {
    let root = tempfile::tempdir().unwrap();
    let device = root.path().join("pool.img");
    fs::File::create(&device).unwrap();
    let path = root.path().join("owner.toml");
    let base = "devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1\"\nallow_insecure_loopback=true\n";
    fs::write(&path, base).unwrap();
    let settings = native::Settings::read(&path).unwrap();
    assert_eq!(settings.devices(), [device.canonicalize().unwrap()]);
    assert_eq!(
        settings.limits().unwrap().memory_bytes,
        volume::Limits::default().memory_bytes
    );
    fs::write(&path, format!("{base}\nusers=[]\n")).unwrap();
    assert!(native::Settings::read(&path).is_err());
    fs::write(
        &path,
        base.replace(
            "devices=[\"pool.img\"]",
            "devices=[\"pool.img\",\"pool.img\"]",
        ),
    )
    .unwrap();
    assert!(native::Settings::read(&path).is_err());
    let malformed = root.path().join("never-created");
    fs::write(&path, base.replace("pool.img", malformed.to_str().unwrap())).unwrap();
    assert!(native::Settings::read(&path).is_err());
    assert!(!Path::new(&malformed).exists());
}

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
            owner
                .0
                .stderr
                .take()
                .unwrap()
                .read_to_string(&mut error)
                .unwrap();
            panic!("native owner exited {status}: {error}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "native daemon did not start"
        );
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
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
    write!(stream,"{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Length: {}\r\n{headers}\r\n{body}",body.len()).unwrap();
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
    let pool =
        pool::Pool::create_image(&image, 512 * 1024 * 1024, volume::Limits::default()).unwrap();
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
    if let Ok(sample) = std::process::Command::new("ps")
        .args(["-o", "rss=", "-p", &owner.0.id().to_string()])
        .output()
    {
        eprintln!(
            "native daemon point RSS (ps KiB), debug build, auth/local-admin+S3+NFS, current-thread/4blocking: {}",
            String::from_utf8_lossy(&sample.stdout).trim()
        );
    }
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
    let reopened =
        pool::Pool::open(std::slice::from_ref(&image), volume::Limits::default()).unwrap();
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
    assert!(!root.path().join("filesystem.redb").exists());
    assert!(!root.path().join("nfs-state").exists());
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
                    let body=if path=="/.well-known/openid-configuration"{json!({"issuer":endpoint,"authorization_endpoint":format!("{endpoint}/authorize"),"token_endpoint":format!("{endpoint}/token"),"jwks_uri":format!("{endpoint}/jwks"),"code_challenge_methods_supported":["S256"]})}else{jwks.clone()}.to_string();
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
    struct Credentials {
        access: String,
        secret: String,
        token: String,
        principal: String,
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
    async fn sts(client: &reqwest::Client, address: SocketAddr, token: &str) -> Credentials {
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
            principal: tag(&xml, "AssumedRoleId"),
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
    async fn signed(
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
        let canonical = format!("{method}\n{path}\n\n{headers}\n{names}\n{payload}");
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
    type Client = nfs_v4::Nfs4Client<
        onc_rpc_client::DirectTransport<
            onc_rpc_client::transport::tokio::TokioIo<tokio::net::TcpStream>,
        >,
    >;
    async fn connect(address: SocketAddr) -> Client {
        let socket = tokio::net::TcpStream::connect(address).await.unwrap();
        nfs_v4::Nfs4Client::new(onc_rpc_client::DirectTransport::with_auth(
            onc_rpc_client::transport::tokio::TokioIo::new(socket),
            onc_rpc_client::AuthSys::new(1000, 1000, "native-independent").to_opaque_auth(42),
            onc_rpc_client::rpc::opaque_auth::default(),
        ))
    }
    #[test]
    fn native_oidc_sts_sigv4_shared_nfs_and_planned_stateful_handoff() {
        use contracts::ObjectService;
        use nfs_v4::{ArgOp, LockOwner4, LockType4, Locker4, ResOpData};
        let idp = Idp::new();
        let root = tempfile::tempdir().unwrap();
        let image = root.path().join("pool.img");
        let pool =
            pool::Pool::create_image(&image, 512 * 1024 * 1024, volume::Limits::default()).unwrap();
        let files = pool.filesystem(model::DatasetId(7), true).unwrap();
        let objects = objects::FileObjects::new(files.clone()).unwrap();
        objects
            .put_object(
                model::DatasetId(7),
                "persistent",
                &mut std::io::Cursor::new(b"before native handoff"),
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
        drop(pool);
        fs::write(root.path().join("mapping.json"),json!({"role_arn":"arn:aws:iam::123456789012:role/native","issuer":idp.issuer,"groups_any":["operators"],"enabled":true,"console_admin":true,"policy_json":json!({"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":["arn:aws:s3:::shared","arn:aws:s3:::shared/*","arn:aws:s3:::objects/*"]},{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*"}]}).to_string()}).to_string()).unwrap();
        let config = root.path().join("native.toml");
        let socket = root.path().join("run/native.sock");
        fs::write(&config,format!("devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\ndrain_timeout_seconds=15\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1:33333\"\nallow_insecure_loopback=true\nmapping_files=[\"mapping.json\"]\n[auth.oidc]\nissuer={:?}\nclient_id=\"native-console\"\nallowed_algorithms=[\"EdDSA\"]\n[s3]\nbind=\"127.0.0.1:0\"\nwork_directory=\"transient-s3\"\nmax_object_bytes=1048576\nmax_spool_bytes=4194304\nrequest_timeout_seconds=2\n[s3.buckets]\nshared=7\nobjects=8\n[nfs]\nbind=\"127.0.0.1:0\"\ndataset=7\nlease_seconds=30\nroot_squash=true\n",idp.issuer)).unwrap();
        let mut owner = spawn_owner(&config, None);
        let status = wait_ready(&mut owner, &socket);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let http = reqwest::Client::new();
            let credentials = sts(&http, status.auth.unwrap(), &idp.token()).await;
            let renewed = sts(&http, status.auth.unwrap(), &idp.token()).await;
            assert_ne!(credentials.access, renewed.access);
            assert_eq!(credentials.principal, renewed.principal);
            let response = signed(
                &http,
                status.s3.unwrap(),
                &credentials,
                "PUT",
                "/shared/from-s3",
                b"S3 into same inode tree",
            )
            .await;
            let code = response.status();
            let body = response.text().await.unwrap();
            assert!(code.is_success(), "{code}: {body}");
            let response = signed(
                &http,
                status.s3.unwrap(),
                &credentials,
                "PUT",
                "/objects/plain",
                b"ordinary raw namespace",
            )
            .await;
            assert!(response.status().is_success());
            let response = signed(
                &http,
                status.s3.unwrap(),
                &credentials,
                "GET",
                "/objects/plain",
                b"",
            )
            .await;
            assert_eq!(
                response.bytes().await.unwrap().as_ref(),
                b"ordinary raw namespace"
            );
            let response = signed(
                &http,
                status.s3.unwrap(),
                &credentials,
                "DELETE",
                "/shared/from-s3",
                b"",
            )
            .await;
            assert_eq!(response.status(), 403);
            let client = connect(status.nfs.unwrap()).await;
            let root_fh = client.get_root_fh().await.unwrap();
            let session = client
                .establish("native-published-client", "127.0.0.1.0.0")
                .await
                .unwrap();
            let (open, _) = client
                .open_rw(&session, &root_fh, "persistent")
                .await
                .unwrap();
            let (before, eof) = client.read_via_open(&open, 0, 1024).await.unwrap();
            assert!(eof);
            assert_eq!(before, b"before native handoff");
            let (_, stable, verifier) = client
                .write_via_open(&open, 0, 2, b"NFS data survives")
                .await
                .unwrap();
            assert_eq!(stable, 2);
            let from_s3 = client.lookup_fh(&["from-s3"]).await.unwrap();
            let result = client
                .compound(vec![
                    ArgOp::Putfh(from_s3),
                    ArgOp::Read {
                        stateid: [0; 16],
                        offset: 0,
                        count: 1024,
                    },
                ])
                .await
                .unwrap();
            assert_eq!(result.status, 0);
            let lock_request = ArgOp::Lock {
                locktype: LockType4::WriteLt,
                reclaim: false,
                offset: 0,
                length: 10,
                locker: Locker4::NewLockOwner {
                    open_seqid: session.next_seqid(),
                    open_stateid: open.stateid,
                    lock_seqid: 0,
                    lock_owner: LockOwner4 {
                        clientid: session.clientid(),
                        owner: b"native-lock-owner".to_vec(),
                    },
                },
            };
            let locked = client
                .compound(vec![ArgOp::Putfh(open.fh.clone()), lock_request.clone()])
                .await
                .unwrap();
            assert_eq!(locked.status, 0, "{locked:?}");
            let ResOpData::Stateid(lock) = locked.results[1].data else {
                panic!("missing lock state")
            };
            let handoff = native::control(&socket, &native::ControlRequest::Restart).unwrap();
            assert!(handoff.ok, "{:?}", handoff.error);
            assert_eq!(handoff.phase, "restarting");
            drop(client);
            let next = wait_ready(&mut owner, &socket);
            let resumed = connect(next.nfs.unwrap()).await;
            assert_eq!(resumed.lookup_fh(&["persistent"]).await.unwrap(), open.fh);
            let replay = resumed
                .compound(vec![ArgOp::Putfh(open.fh.clone()), lock_request])
                .await
                .unwrap();
            assert_eq!(replay.status, 0);
            assert!(matches!(replay.results[1].data,ResOpData::Stateid(id)if id==lock));
            let competitor = resumed
                .establish("native-competitor", "127.0.0.1.0.0")
                .await
                .unwrap();
            // nfs-v4 1.3.1's strict transport leaves LOCKT/DENIED payload unparsed.
            // Keep its independent request codec and validate the complete RFC denial here.
            use onc_xdr::Pack;
            let mut operations = Vec::new();
            ArgOp::Putfh(open.fh.clone()).pack(&mut operations).unwrap();
            ArgOp::Lockt {
                locktype: LockType4::WriteLt,
                offset: 0,
                length: 10,
                owner: LockOwner4 {
                    clientid: competitor.clientid(),
                    owner: b"other-lock".to_vec(),
                },
            }
            .pack(&mut operations)
            .unwrap();
            let denied = nfs_call(next.nfs.unwrap(), &operations, 2);
            let mut denied = nfs::wire::Decoder::new(&denied);
            assert_eq!(denied.u32().unwrap(), nfs::wire::DENIED);
            denied.opaque(1024).unwrap();
            assert_eq!(denied.u32().unwrap(), 2);
            assert_eq!((denied.u32().unwrap(), denied.u32().unwrap()), (22, 0));
            assert_eq!(
                (denied.u32().unwrap(), denied.u32().unwrap()),
                (13, nfs::wire::DENIED)
            );
            assert_eq!((denied.u64().unwrap(), denied.u64().unwrap()), (0, 10));
            assert_eq!(denied.u32().unwrap(), 2);
            assert_eq!(denied.u64().unwrap(), session.clientid());
            assert_eq!(denied.opaque(1024).unwrap(), b"native-lock-owner");
            denied.finish().unwrap();
            let unlocked = resumed
                .compound(vec![
                    ArgOp::Putfh(open.fh.clone()),
                    ArgOp::Locku {
                        locktype: LockType4::WriteLt,
                        seqid: 1,
                        lock_stateid: lock,
                        offset: 0,
                        length: 10,
                    },
                ])
                .await
                .unwrap();
            assert_eq!(unlocked.status, 0);
            let (after, _) = resumed.read_via_open(&open, 0, 1024).await.unwrap();
            assert!(after.starts_with(b"NFS data survives"));
            let (_, stable, after_verifier) = resumed
                .write_via_open(&open, 0, 2, b"after raw handoff")
                .await
                .unwrap();
            assert_eq!(stable, 2);
            assert_eq!(after_verifier, verifier);
            resumed.close_file(&session, &open).await.unwrap();
            let response = signed(
                &http,
                next.s3.unwrap(),
                &credentials,
                "GET",
                "/shared/persistent",
                b"",
            )
            .await;
            assert!(response.status().is_success());
            assert!(
                response
                    .bytes()
                    .await
                    .unwrap()
                    .starts_with(b"after raw handoff")
            );
            let response = signed(
                &http,
                next.s3.unwrap(),
                &credentials,
                "GET",
                "/shared/from-s3",
                b"",
            )
            .await;
            assert_eq!(
                response.bytes().await.unwrap().as_ref(),
                b"S3 into same inode tree"
            );
            let response = signed(
                &http,
                next.s3.unwrap(),
                &credentials,
                "GET",
                "/objects/plain",
                b"",
            )
            .await;
            assert_eq!(
                response.bytes().await.unwrap().as_ref(),
                b"ordinary raw namespace"
            );
            drop(resumed);
            let drain = native::control(&socket, &native::ControlRequest::Drain).unwrap();
            assert!(drain.ok, "{:?}", drain.error);
            assert!(owner.0.wait().unwrap().success());
        });
    }

    #[test]
    fn native_registry_external_oidc_basic_grants_and_drain() {
        let idp = Idp::new();
        let root = tempfile::tempdir().unwrap();
        pool::Pool::create_image(
            root.path().join("pool.img"),
            512 * 1024 * 1024,
            volume::Limits::default(),
        )
        .unwrap();
        let config = root.path().join("registry.toml");
        let socket = root.path().join("run/owner.sock");
        fs::write(
            &config,
            format!(
                r#"devices=["pool.img"]
control_socket="run/owner.sock"
drain_timeout_seconds=15
[auth]
bind="127.0.0.1:0"
public_origin="http://127.0.0.1:33333"
allow_insecure_loopback=true
[auth.oidc]
issuer={:?}
client_id="native-console"
allowed_algorithms=["EdDSA"]
[registry]
bind="127.0.0.1:0"
public_origin="http://127.0.0.1:33334"
allow_insecure_loopback=true
work_directory="registry-spool"
request_timeout_seconds=2
[[registry.roles]]
name="writer"
enabled=true
groups_any=["operators"]
[[registry.roles.repositories]]
repository="engineering/*"
pull=true
push=true
"#,
                idp.issuer
            ),
        )
        .unwrap();
        let mut owner = spawn_owner(&config, None);
        let status = wait_ready(&mut owner, &socket);
        let address = status.registry.unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let client = reqwest::Client::new();
            let endpoint = format!("http://{address}");
            let base = || {
                client
                    .get(format!("{endpoint}/v2/"))
                    .header("Host", "127.0.0.1:33334")
            };
            let response = base().send().await.unwrap();
            assert_eq!(response.status(), 401);
            assert!(
                response.headers()["www-authenticate"]
                    .to_str()
                    .unwrap()
                    .starts_with("Basic ")
            );
            let auth = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD.encode(format!("writer:{}", idp.token()))
            );
            assert_eq!(
                base()
                    .header("Authorization", &auth)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                200
            );
            let expired = format!(
                "Basic {}",
                base64::engine::general_purpose::STANDARD
                    .encode(format!("writer:{}", idp.token_exp(1)))
            );
            assert_eq!(
                base()
                    .header("Authorization", expired)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                401
            );
            assert_eq!(
                base()
                    .header("Authorization", "Basic d3JpdGVyOmludmFsaWQ=")
                    .send()
                    .await
                    .unwrap()
                    .status(),
                401
            );
            assert_eq!(
                client
                    .get(format!("{endpoint}/v2/_catalog"))
                    .header("Host", "127.0.0.1:33334")
                    .header("Authorization", &auth)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                401
            );
            assert_eq!(
                client
                    .post(format!("{endpoint}/v2/finance/image/blobs/uploads/"))
                    .header("Host", "127.0.0.1:33334")
                    .header("Authorization", &auth)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                401
            );
            assert_eq!(
                client
                    .post(format!("{endpoint}/v2/engineering/image/blobs/uploads/"))
                    .header("Host", "127.0.0.1:33334")
                    .header("Authorization", &auth)
                    .send()
                    .await
                    .unwrap()
                    .status(),
                202
            );
            let insecure = base()
                .header("X-Forwarded-Proto", "https")
                .send()
                .await
                .unwrap();
            assert_eq!(insecure.status(), 403);
            assert!(!insecure.headers().contains_key("www-authenticate"));
            let wrong = client
                .get(format!("{endpoint}/v2/"))
                .header("Host", "other.test")
                .send()
                .await
                .unwrap();
            assert_eq!(wrong.status(), 403);
            assert!(!wrong.headers().contains_key("www-authenticate"));
        });
        assert!(
            native::control(&socket, &native::ControlRequest::Drain)
                .unwrap()
                .ok
        );
        assert!(owner.0.wait().unwrap().success());
        let pool =
            pool::Pool::open(&[root.path().join("pool.img")], volume::Limits::default()).unwrap();
        assert!(
            !pool
                .protocol_records("registry")
                .unwrap()
                .list("", None, 128)
                .unwrap()
                .keys
                .is_empty()
        );
    }
    include!("native/webdav.rs");
}

#[test]
fn console_operations_expand_analyze_and_recover_approved_members() {
    let root = tempfile::tempdir().unwrap();
    let image = root.path().join("pool.img");
    let pool = pool::Pool::create_image(&image, 256 << 20, volume::Limits::default()).unwrap();
    let group = pool
        .id()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    drop(pool);
    let config = root.path().join("native.toml");
    let socket = root.path().join("run/native.sock");
    fs::write(&config,"devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\ndrain_timeout_seconds=10\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1:33333\"\nallow_insecure_loopback=true\nbootstrap_admin_password_env=\"GAMJA_NATIVE_ADMIN_PASSWORD\"\n[console]\ninterval_seconds=1\njoin_candidates=[\"candidate.img\"]\n").unwrap();
    let mut owner = spawn_owner(&config, None);
    let status = wait_ready(&mut owner, &socket);
    let address = status.auth.unwrap();
    let (code, headers, body) = http(
        address,
        "POST",
        "/auth/local/login",
        "{\"username\":\"admin\",\"password\":\"a-test-only-strong-password\"}",
        "Origin: http://127.0.0.1:33333\r\nContent-Type: application/json\r\n",
    );
    assert_eq!(code, 200);
    let cookie = headers
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                .map(|(_, v)| v.trim().split(';').next().unwrap().to_owned())
        })
        .unwrap();
    let session: serde_json::Value = serde_json::from_str(&body).unwrap();
    let authenticated = format!(
        "Origin: http://127.0.0.1:33333\r\nContent-Type: application/json\r\nCookie: {cookie}\r\nX-CSRF-Token: {}\r\n",
        session["csrf_token"].as_str().unwrap()
    );
    let request = |operation: serde_json::Value| {
        serde_json::json!({"confirmation":group,"command":operation}).to_string()
    };
    let join = request(serde_json::json!({"operation":"join","candidate":0,"capacity":134217728}));
    assert_eq!(
        http(address, "POST", "/console/api/operations", &join, "").0,
        401
    );
    assert_eq!(
        http(
            address,
            "POST",
            "/console/api/operations",
            &join,
            &format!("Origin: http://127.0.0.1:33333\r\nCookie: {cookie}\r\n")
        )
        .0,
        401
    );
    assert_eq!(
        http(
            address,
            "POST",
            "/console/api/operations",
            &join,
            &authenticated
        )
        .0,
        202
    );
    let snapshot = |predicate: &dyn Fn(&serde_json::Value) -> bool| {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let (code, _, body) = http(
                address,
                "GET",
                "/console/api/snapshot",
                "",
                &format!("Cookie: {cookie}\r\n"),
            );
            if code == 200 {
                let value: serde_json::Value = serde_json::from_str(&body).unwrap();
                if predicate(&value) {
                    return value;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "console state did not converge: {body}"
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    };
    let joined = snapshot(&|s| {
        s["devices"].as_array().unwrap().len() == 2 && s["jobs"][0]["state"] == "complete"
    });
    assert_eq!(joined["volume"]["capacity_bytes"], 384u64 << 20);
    let grow = request(serde_json::json!({"operation":"grow","device":0,"capacity":536870912}));
    assert_eq!(
        http(
            address,
            "POST",
            "/console/api/operations",
            &grow,
            &authenticated
        )
        .0,
        202
    );
    snapshot(&|s| {
        s["volume"]["capacity_bytes"] == 640u64 << 20 && s["jobs"][0]["state"] == "complete"
    });
    let analyze = request(serde_json::json!({"operation":"analyze"}));
    assert_eq!(
        http(
            address,
            "POST",
            "/console/api/operations",
            &analyze,
            &authenticated
        )
        .0,
        202
    );
    let measured = snapshot(&|s| s["analysis"].is_object() && s["jobs"][0]["state"] == "complete");
    let a = &measured["analysis"];
    assert_eq!(
        a["allocated_extent_bytes"].as_u64().unwrap()
            + a["reusable_extent_bytes"].as_u64().unwrap()
            + a["unallocated_extent_bytes"].as_u64().unwrap()
            + a["reserved_bytes"].as_u64().unwrap(),
        640u64 << 20
    );
    assert!(measured["performance"]["read_iops"].as_f64().is_some());
    assert_eq!(measured["services"][0]["state"], "listening");
    assert!(
        native::control(&socket, &native::ControlRequest::Drain)
            .unwrap()
            .ok
    );
    assert!(owner.0.wait().unwrap().success());
    // Base devices were not rewritten. Only committed allowlisted candidates are discovered.
    let mut next = spawn_owner(&config, None);
    wait_ready(&mut next, &socket);
    assert!(
        native::control(&socket, &native::ControlRequest::Drain)
            .unwrap()
            .ok
    );
    assert!(next.0.wait().unwrap().success());
    let pool = pool::Pool::open(
        &[image, root.path().join("candidate.img")],
        volume::Limits::default(),
    )
    .unwrap();
    assert_eq!(pool.stats().unwrap().devices.len(), 2);
}

#[test]
fn console_handoff_saves_private_token_after_owner_release() {
    use std::os::unix::fs::PermissionsExt;
    let root = tempfile::tempdir().unwrap();
    let image = root.path().join("pool.img");
    let pool = pool::Pool::create_image(&image, 256 << 20, volume::Limits::default()).unwrap();
    let group = pool
        .id()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    drop(pool);
    let config = root.path().join("native.toml");
    let socket = root.path().join("run/native.sock");
    fs::write(&config,"devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\ndrain_timeout_seconds=10\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1:33333\"\nallow_insecure_loopback=true\nbootstrap_admin_password_env=\"GAMJA_NATIVE_ADMIN_PASSWORD\"\n[nfs]\nbind=\"127.0.0.1:0\"\ndataset=7\ncreate=true\nlease_seconds=2\n").unwrap();
    let mut owner = spawn_owner(&config, None);
    let status = wait_ready(&mut owner, &socket);
    let address = status.auth.unwrap();
    let (_, headers, body) = http(
        address,
        "POST",
        "/auth/local/login",
        "{\"username\":\"admin\",\"password\":\"a-test-only-strong-password\"}",
        "Origin: http://127.0.0.1:33333\r\nContent-Type: application/json\r\n",
    );
    let cookie = headers
        .lines()
        .find_map(|line| {
            line.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                .map(|(_, v)| v.trim().split(';').next().unwrap().to_owned())
        })
        .unwrap();
    let session: serde_json::Value = serde_json::from_str(&body).unwrap();
    let headers = format!(
        "Origin: http://127.0.0.1:33333\r\nContent-Type: application/json\r\nCookie: {cookie}\r\nX-CSRF-Token: {}\r\n",
        session["csrf_token"].as_str().unwrap()
    );
    let body =
        serde_json::json!({"confirmation":group,"command":{"operation":"handoff"}}).to_string();
    let (code, _, reply) = http(address, "POST", "/console/api/operations", &body, &headers);
    assert_eq!(code, 202);
    let reply: serde_json::Value = serde_json::from_str(&reply).unwrap();
    assert_eq!(reply["state"], "submitted");
    assert!(owner.0.wait().unwrap().success());
    let path = socket.with_extension("handoff.json");
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    let token = saved["handoff_token"].as_str().unwrap();
    assert_eq!(token.len(), 128);
    let mut successor = spawn_owner(&config, Some(token));
    wait_ready(&mut successor, &socket);
    assert!(
        native::control(&socket, &native::ControlRequest::Drain)
            .unwrap()
            .ok
    );
    assert!(successor.0.wait().unwrap().success());
}

#[test]
fn automatic_control_replacement_reexecutes_and_recovers_after_source_unplug() {
    use contracts::ObjectService;
    let directory = tempfile::tempdir().unwrap();
    let base = directory.path().canonicalize().unwrap();
    let source = base.join("pool.img");
    let target = base.join("replacement.img");
    let pool = pool::Pool::create_image(&source, 16 << 20, volume::Limits::default()).unwrap();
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
    fs::write(&config,"devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1:33333\"\nallow_insecure_loopback=true\nbootstrap_admin_password_env=\"GAMJA_NATIVE_ADMIN_PASSWORD\"\n[console]\ninterval_seconds=1\njoin_candidates=[\"replacement.img\"]\n").unwrap();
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
    let pool = pool::Pool::open(&[target], volume::Limits::default()).unwrap();
    assert_eq!(pool.id(), group);
    let mut result = Vec::new();
    pool.objects()
        .get_range(&info, 0, info.size, &mut result)
        .unwrap();
    assert_eq!(result, b"durable before replacement");
}

#[test]
fn automatic_member_removal_keeps_body_and_can_restart_without_removed_path() {
    use contracts::ObjectService;
    let directory = tempfile::tempdir().unwrap();
    let base = directory.path().canonicalize().unwrap();
    let a = base.join("a");
    let b = base.join("b");
    let c = base.join("c");
    let pool = pool::Pool::create_image(&a, 2 << 20, volume::Limits::default()).unwrap();
    pool.raw_store().join_online_image(&b, 512 << 20).unwrap();
    pool.raw_store().join_online_image(&c, 512 << 20).unwrap();
    let mut data = vec![0; 4 << 20];
    let mut random = 123456789u64;
    for b in &mut data {
        random ^= random << 13;
        random ^= random >> 7;
        random ^= random << 17;
        *b = random as u8;
    }
    let info = pool
        .objects()
        .put_object(
            model::DatasetId(1),
            "body",
            &mut std::io::Cursor::new(&data),
            model::ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    drop(pool);
    let config = base.join("native.toml");
    let socket = base.join("run/native.sock");
    fs::write(&config,"devices=[\"a\",\"b\",\"c\"]\ncontrol_socket=\"run/native.sock\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1:33333\"\nallow_insecure_loopback=true\nbootstrap_admin_password_env=\"GAMJA_NATIVE_ADMIN_PASSWORD\"\n").unwrap();
    let mut owner = spawn_owner(&config, None);
    wait_ready(&mut owner, &socket);
    let result =
        native::control(&socket, &native::ControlRequest::RemoveDevice { device: 1 }).unwrap();
    assert!(result.ok, "{:?}", result.error);
    wait_ready(&mut owner, &socket);
    fs::remove_file(&b).unwrap();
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
    let pool = pool::Pool::open(&[a, c], volume::Limits::default()).unwrap();
    let mut result = Vec::new();
    pool.objects()
        .get_range(&info, 0, info.size, &mut result)
        .unwrap();
    assert_eq!(result, data);
}

#[test]
fn interrupted_replacement_resumes_from_raw_intent_without_private_journal() {
    use contracts::ObjectService;
    for event in [4, 11] {
        let directory = tempfile::tempdir().unwrap();
        let base = directory.path().canonicalize().unwrap();
        let source = base.join("pool.img");
        let target = base.join("replacement.img");
        let pool = pool::Pool::create_image(&source, 16 << 20, volume::Limits::default()).unwrap();
        let info = pool
            .objects()
            .put_object(
                model::DatasetId(1),
                "kept",
                &mut std::io::Cursor::new(b"acknowledged before crash"),
                model::ObjectCondition::Missing,
                &[],
            )
            .unwrap();
        let group = pool
            .id()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let uuid = pool.stats().unwrap().devices[0]
            .uuid
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let intent = serde_json::json!({"id":1700000000000000000u64,"group":group,"device_uuid":uuid,"phase":"draining","copied":0,"total":0,"attempts":1,"request":{"operation":"replace_device","device":0,"target":target,"image_capacity":33554432},"error":null});
        pool.raw_store()
            .transaction(|tx| {
                tx.put(
                    b"\x80pool/admin/operation/v1",
                    intent.to_string().as_bytes(),
                )
            })
            .unwrap();
        pool.drain(std::time::Duration::from_secs(2)).unwrap();
        assert!(
            pool.raw_store()
                .maintenance(|m| {
                    m.group()
                        .inject_fault(Some(volume::device::FaultInjection {
                            event,
                            action: volume::device::FaultAction::FailBefore,
                        }))?;
                    let _memory = m.reserve_memory(3 << 20)?;
                    m.group()
                        .replace_device(0, &target, Some(32 << 20), |_, _| Ok(()))
                        .map(|_| ())
                })
                .is_err()
        );
        drop(pool);
        let config = base.join("native.toml");
        let socket = base.join("run/native.sock");
        fs::write(&config,"devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1:33333\"\nallow_insecure_loopback=true\nbootstrap_admin_password_env=\"GAMJA_NATIVE_ADMIN_PASSWORD\"\n[console]\ninterval_seconds=1\njoin_candidates=[\"replacement.img\"]\n").unwrap();
        assert!(!socket.with_extension("operation.json").exists());
        let mut owner = spawn_owner(&config, None);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            wait_ready(&mut owner, &socket);
            let record: serde_json::Value =
                serde_json::from_str(&native::operation_status(&socket).unwrap()).unwrap();
            if record["phase"] == "complete" {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "raw replacement intent did not finish: {record}"
            );
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        assert!(
            native::control(&socket, &native::ControlRequest::Drain)
                .unwrap()
                .ok
        );
        assert!(owner.0.wait().unwrap().success());
        let pool = pool::Pool::open(&[target], volume::Limits::default()).unwrap();
        let mut result = Vec::new();
        pool.objects()
            .get_range(&info, 0, info.size, &mut result)
            .unwrap();
        assert_eq!(result, b"acknowledged before crash");
    }
}

#[test]
fn web_container_lifecycle_and_resumable_upload_use_native_pool_without_config_rewrites() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use sha2::{Digest, Sha256};
    let root = tempfile::tempdir().unwrap();
    let image = root.path().join("pool.img");
    drop(pool::Pool::create_image(&image, 64 << 20, volume::Limits::default()).unwrap());
    let config = root.path().join("native.toml");
    let socket = root.path().join("run/native.sock");
    let source = "devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\ndrain_timeout_seconds=10\n[endpoints]\npublic_origin=\"http://127.0.0.1:33333\"\n[auth]\nbind=\"127.0.0.1:0\"\nallow_insecure_loopback=true\nbootstrap_admin_password_env=\"GAMJA_NATIVE_ADMIN_PASSWORD\"\n[s3]\nbind=\"127.0.0.1:0\"\nwork_directory=\"spool\"\nrequest_timeout_seconds=5\n[nfs]\nbind=\"127.0.0.1:0\"\ndataset=2\ncreate=true\n";
    fs::write(&config, source).unwrap();
    let mut owner = spawn_owner(&config, None);
    let address = wait_ready(&mut owner, &socket).auth.unwrap();
    let (code, headers, body) = http(
        address,
        "POST",
        "/auth/local/login",
        r#"{"username":"admin","password":"a-test-only-strong-password"}"#,
        "Origin: http://127.0.0.1:33333\r\nContent-Type: application/json\r\n",
    );
    assert_eq!(code, 200, "{body}");
    let cookie = headers
        .lines()
        .find_map(|l| {
            l.split_once(':')
                .filter(|(k, _)| k.eq_ignore_ascii_case("set-cookie"))
                .map(|(_, v)| v.trim().split(';').next().unwrap().to_owned())
        })
        .unwrap();
    let session: serde_json::Value = serde_json::from_str(&body).unwrap();
    let csrf = session["csrf_token"].as_str().unwrap();
    let auth = format!(
        "Origin: http://127.0.0.1:33333\r\nContent-Type: application/json\r\nCookie: {cookie}\r\nX-CSRF-Token: {csrf}\r\n"
    );
    let call = |path: &str, q: serde_json::Value| {
        let (code, _, body) = http(address, "POST", path, &q.to_string(), &auth);
        (
            code,
            serde_json::from_str::<serde_json::Value>(&body)
                .unwrap_or(serde_json::json!({"error":body})),
        )
    };
    let containers = "/console/api/user/containers";
    let uploads = "/console/api/user/uploads/command";
    let (status, bucket) = call(
        containers,
        serde_json::json!({"operation":"create","kind":"bucket","name":"web-data"}),
    );
    assert_eq!(status, 200, "{bucket}");
    let (status, share) = call(
        containers,
        serde_json::json!({"operation":"create","kind":"share","name":"team-files","uid":1000,"gid":1000,"mode":509}),
    );
    assert_eq!(status, 200, "{share}");
    let (status, _, body) = http(
        address,
        "GET",
        "/console/api/user/files/shares",
        "",
        &format!("Cookie: {cookie}\r\n"),
    );
    assert_eq!(status, 200);
    let v: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert!(
        v["shares"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s["name"] == "team-files" && s["export_path"] == "/team-files")
    );
    for (kind, name) in [("bucket", "web-data"), ("share", "team-files")] {
        let bytes = "resumable native body";
        let checksum = STANDARD.encode(Sha256::digest(bytes));
        let (code, response) = call(
            uploads,
            serde_json::json!({"operation":"begin","kind":kind,"share":name,"path":"file.bin","source":{"name":"file.bin","size":bytes.len(),"modified":1,"fingerprint":"ab".repeat(32),"content_type":"application/octet-stream"}}),
        );
        assert_eq!(code, 200, "{response}");
        let id = response["session"]["id"].as_str().unwrap();
        let resource = if kind == "bucket" { &bucket } else { &share };
        assert_eq!(call(containers,serde_json::json!({"operation":"delete","kind":kind,"name":name,"revision":resource["container"]["revision"]})).0,409);
        let url = format!(
            "/console/api/user/uploads/part?kind={kind}&share={name}&path=file.bin&id={id}&number=1"
        );
        let headers = format!("{auth}X-Content-SHA256: {checksum}\r\n");
        let (code, _, body) = http(address, "POST", &url, bytes, &headers);
        assert_eq!(code, 200, "{body}");
        let (code, status) = call(
            uploads,
            serde_json::json!({"operation":"status","kind":kind,"share":name,"path":"file.bin","id":id}),
        );
        assert_eq!(code, 200);
        assert_eq!(status["parts"][0]["sha256"], checksum);
        let (code, result) = call(
            uploads,
            serde_json::json!({"operation":"complete","kind":kind,"share":name,"path":"file.bin","id":id,"sha256":checksum}),
        );
        assert_eq!(code, 202, "{result}");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let (code, status) = call(
                uploads,
                serde_json::json!({"operation":"status","kind":kind,"share":name,"path":"file.bin","id":id}),
            );
            assert_eq!(code, 200, "{status}");
            if status["session"]["status"] == "done" {
                break;
            }
            assert!(std::time::Instant::now() < deadline, "{status}");
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let space = if kind == "bucket" { "objects" } else { "files" };
        let version = if kind == "bucket" {
            let (_, page) = call(
                "/console/api/user/catalog",
                serde_json::json!({"bucket":name}),
            );
            page["objects"][0]["version"].as_str().unwrap().to_owned()
        } else {
            let (_, page) = call(
                "/console/api/user/files/list",
                serde_json::json!({"share":name,"path":""}),
            );
            page["entries"][0]["version"].as_str().unwrap().to_owned()
        };
        let (code, response) = call(
            &format!("/console/api/user/{space}/command"),
            serde_json::json!({"operation":"delete","share":name,"path":"file.bin","version":version}),
        );
        assert_eq!(code, 200, "{response}");
        let (code, response) = call(
            containers,
            serde_json::json!({"operation":"delete","kind":kind,"name":name,"revision":resource["container"]["revision"]}),
        );
        assert_eq!(code, 200, "{response}");
    }
    assert_eq!(fs::read_to_string(config).unwrap(), source);
}
