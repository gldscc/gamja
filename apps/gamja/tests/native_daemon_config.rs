// Compile the owner module independently while the main CLI is wired by the parent.
#[allow(dead_code)]
#[path = "../src/backend/nfs/mod.rs"]
pub(crate) mod nfs_backend;
mod backend {
    pub(crate) use crate::nfs_backend as nfs;
}
#[path = "../src/block_rpc.rs"]
mod block_rpc;
#[path = "native/control_plane.rs"]
mod control_plane;
#[path = "native/files_eof.rs"]
mod files_eof;
#[allow(dead_code, unused_imports)]
#[path = "../src/daemon/native/mod.rs"]
mod native;
#[path = "native/nfs_read_bench.rs"]
mod nfs_read_bench;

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
    spawn_owner_with_stderr(config, handoff, std::process::Stdio::piped())
}

fn spawn_owner_with_stderr(
    config: &Path,
    handoff: Option<&str>,
    stderr: std::process::Stdio,
) -> Owner {
    let executable = std::env::var_os("GAMJA_TEST_OWNER_EXECUTABLE")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_gamja").into());
    let mut command = std::process::Command::new(executable);
    command
        .args(["native", "serve"])
        .arg(config)
        .env("GAMJA_NATIVE_ADMIN_PASSWORD", "a-test-only-strong-password")
        .stdout(std::process::Stdio::null())
        .stderr(stderr);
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
        std::thread::sleep(std::time::Duration::from_millis(20));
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

#[test]
fn native_object_owner_freeze_blocks_restart_and_offline_mutations() {
    use contracts::ObjectService;
    use ed25519_dalek::{
        SigningKey,
        pkcs8::{EncodePrivateKey, EncodePublicKey, spki::der::pem::LineEnding},
    };
    use std::ffi::OsStr;
    use std::net::TcpListener;
    use std::os::unix::fs::PermissionsExt;

    let root = tempfile::tempdir().unwrap();
    let image = root.path().join("pool.img");
    let source_pool = pool::Pool::create_image(&image, 256 << 20, volume::Limits::default())
        .unwrap()
        .id();
    let address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let new_address = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let token = "x".repeat(32);
    fs::write(root.path().join("peer.token"), &token).unwrap();
    let config = root.path().join("native.toml");
    let source = root.path().join("replacement");
    fs::write(&source, b"replacement bytes").unwrap();
    let settings = format!(
        r#"devices=["pool.img"]
control_socket="run/native.sock"
[storage]
journaled_puts=true
[auth]
bind="127.0.0.1:0"
public_origin="http://127.0.0.1"
allow_insecure_loopback=true
[object_routing]
epoch=7
[object_routing.owner]
bind="{address}"
token_file="peer.token"
dataset=7
start="m"
end="t"
"#
    );
    fs::write(&config, &settings).unwrap();
    let native_action = |action: &str, args: &[&OsStr]| {
        std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", action])
            .arg(&config)
            .args(args)
            .output()
            .unwrap()
    };
    let seal = |epoch| native_action("freeze-object-owner", &[OsStr::new(epoch)]);
    let destination = root.path().join("prepared");
    let prepare = |epoch| {
        native_action(
            "prepare-object-owner-copy",
            &[OsStr::new(epoch), destination.as_os_str()],
        )
    };
    assert!(!seal("7").status.success(), "an unbound owner was sealed");
    assert!(
        !prepare("7").status.success(),
        "an unbound owner was copied"
    );
    assert!(!destination.exists());
    let socket = root.path().join("run/native.sock");
    let mut owner = spawn_owner(&config, None);
    wait_ready(&mut owner, &socket);
    let remote =
        transport::ObjectClient::with_config(transport::ClientConfig::new(address, token), 7)
            .unwrap();
    assert_eq!(
        remote.activation_digest().unwrap(),
        Some(transport::control::owner_proof(source_pool, 7, 7, "m", Some("t")).unwrap()),
    );
    let body = b"acknowledged before stopping the owner";
    let accepted = remote
        .put_object_bytes(
            model::DatasetId(7),
            "omega",
            body,
            model::ObjectCondition::Any,
            b"live application metadata",
        )
        .unwrap();
    let publication = model::PublicationRequest {
        dataset_id: model::DatasetId(7),
        key: "prior".into(),
        request_id: model::ChunkId::from_bytes(b"idempotent receipt"),
        signature: model::ChunkId::from_bytes(b"deleted acknowledged bytes"),
        condition: model::ObjectCondition::Missing,
        application_metadata: b"receipt metadata".to_vec(),
    };
    let old = remote
        .publication()
        .unwrap()
        .put_object_once(
            &publication,
            &mut std::io::Cursor::new(b"deleted acknowledged bytes"),
        )
        .unwrap();
    remote
        .delete_object(
            publication.dataset_id,
            &publication.key,
            model::ObjectCondition::Version(old.version),
        )
        .unwrap();
    assert!(!seal("7").status.success(), "a running owner was sealed");
    assert_eq!(
        remote
            .head_object(model::DatasetId(7), "omega")
            .unwrap()
            .size,
        body.len() as u64
    );
    owner.0.kill().unwrap();
    assert!(!owner.0.wait().unwrap().success());
    drop(owner);

    assert!(
        !seal("8").status.success(),
        "an unrelated epoch sealed the owner"
    );
    let receipt = seal("7");
    assert!(
        receipt.status.success(),
        "{}",
        String::from_utf8_lossy(&receipt.stderr)
    );
    let decoded: serde_json::Value = serde_json::from_slice(&receipt.stdout).unwrap();
    assert_eq!(decoded["epoch"], 7);
    assert!(decoded["cut_generation"].as_u64().unwrap() > 0);
    let retry = seal("7");
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert_eq!(retry.stdout, receipt.stdout);

    assert_owner_start_rejected(&config, "object owner is durably frozen");
    let no_route = root.path().join("without-routing.toml");
    fs::write(
        &no_route,
        settings.split_once("[object_routing]").unwrap().0,
    )
    .unwrap();
    assert_owner_start_rejected(&no_route, "object owner is durably frozen");

    let dataset = OsStr::new("7");
    let key = OsStr::new("omega");
    for (action, args) in [
        ("put", vec![dataset, key, source.as_os_str()]),
        ("rename", vec![dataset, key, OsStr::new("other")]),
        ("delete", vec![dataset, key]),
    ] {
        let output = native_action(action, &args);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("offline object mutation"));
    }
    let readback = native_action("get", &[dataset, key]);
    assert!(
        readback.status.success(),
        "{}",
        String::from_utf8_lossy(&readback.stderr)
    );
    assert_eq!(readback.stdout, body);

    let source_generation = || {
        pool::Pool::open_for_object_owner_copy(
            std::slice::from_ref(&image),
            volume::Limits::default(),
        )
        .unwrap()
        .raw_store()
        .generation()
        .unwrap()
    };
    let before = source_generation();
    let result = prepare("7");
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(source_generation(), before);
    let prepared_receipt = root.path().join("prepared.json");
    fs::write(&prepared_receipt, result.stdout).unwrap();
    assert!(
        !prepare("7").status.success(),
        "an existing copy was replaced"
    );
    let copy = root.path().join("prepared.toml");
    fs::write(&copy, settings.replace("pool.img", "prepared/pool.img")).unwrap();
    let sidecar = root.path().join("pool.img.s3-journal");
    let hidden_sidecar = root.path().join("source-sidecar-away");
    fs::rename(&sidecar, &hidden_sidecar).unwrap();
    let incomplete = root.path().join("incomplete");
    let missing = native_action(
        "prepare-object-owner-copy",
        &[config.as_os_str(), OsStr::new("7"), incomplete.as_os_str()],
    );
    assert!(!missing.status.success());
    assert!(!incomplete.join("pool.img").exists());
    {
        let pool =
            pool::Pool::open(&[destination.join("pool.img")], volume::Limits::default()).unwrap();
        let objects = pool.user_objects();
        assert_eq!(
            objects.head_object(model::DatasetId(7), "omega").unwrap(),
            accepted
        );
        let mut output = Vec::new();
        objects
            .get_range(&accepted, 0, accepted.size, &mut output)
            .unwrap();
        assert_eq!(output, body);
        assert!(matches!(
            objects.head_object(publication.dataset_id, &publication.key),
            Err(model::Error::NotFound)
        ));
        assert_eq!(
            objects
                .publication()
                .unwrap()
                .lookup_publication(&publication)
                .unwrap(),
            Some(old)
        );
    }
    assert_owner_start_rejected(&copy, "object owner is durably frozen");
    fs::rename(&hidden_sidecar, &sidecar).unwrap();
    assert_owner_start_rejected(&config, "object owner is durably frozen");

    let alternate = root.path().join("alternate");
    let result = native_action(
        "prepare-object-owner-copy",
        &[OsStr::new("7"), alternate.as_os_str()],
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let alternate_receipt = root.path().join("alternate.json");
    fs::write(&alternate_receipt, result.stdout).unwrap();
    let move_owner =
        |target: &std::path::Path| native_action("transfer-object-owner", &[target.as_os_str()]);
    assert!(!move_owner(&copy).status.success());
    assert_eq!(source_generation(), before);
    let for_epoch_eight = |image: &str| {
        let config = settings
            .replace("pool.img", image)
            .replace("epoch=7", "epoch=8")
            .replace(&address.to_string(), &new_address.to_string());
        format!("{config}transfer_public_key_file=\"transfer-public.pem\"\n")
    };
    fs::write(&copy, for_epoch_eight("prepared/pool.img")).unwrap();
    let other = root.path().join("alternate.toml");
    fs::write(&other, for_epoch_eight("alternate/pool.img")).unwrap();
    let private = root.path().join("transfer-private.pem");
    let public = root.path().join("transfer-public.pem");
    let key = SigningKey::from_bytes(&[42; 32]);
    fs::write(
        &private,
        key.to_pkcs8_pem(LineEnding::LF).unwrap().as_bytes(),
    )
    .unwrap();
    fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
    let public_pem = key
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    let authorize = |prepared: &std::path::Path| {
        native_action(
            "authorize-object-owner-transfer",
            &[prepared.as_os_str(), OsStr::new("8"), private.as_os_str()],
        )
    };
    let hidden_destination = root.path().join("destination-away");
    fs::rename(&destination, &hidden_destination).unwrap();
    let result = authorize(&prepared_receipt);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(source_generation(), before + 1);
    let retry = authorize(&prepared_receipt);
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert_eq!(retry.stdout, result.stdout);
    assert_eq!(source_generation(), before + 1);
    let rejected = authorize(&alternate_receipt);
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("already claimed"));
    assert_owner_start_rejected(&config, "object owner is durably frozen");
    fs::rename(&hidden_destination, root.path().join("moved-owner")).unwrap();
    fs::write(&copy, for_epoch_eight("moved-owner/pool.img")).unwrap();
    let authorization = root.path().join("authorization.json");
    fs::write(&authorization, result.stdout).unwrap();
    let hidden_image = root.path().join("source-image-away");
    fs::rename(&image, &hidden_image).unwrap();
    fs::rename(&sidecar, &hidden_sidecar).unwrap();
    let activate = |config: &std::path::Path| {
        std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", "activate-object-owner-transfer"])
            .arg(config)
            .arg(&authorization)
            .output()
            .unwrap()
    };
    let wrong_public = SigningKey::from_bytes(&[43; 32])
        .verifying_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();
    fs::write(&public, wrong_public).unwrap();
    assert!(
        !activate(&copy).status.success(),
        "the old sidecar path must be unavailable"
    );
    for _ in 0..2 {
        let rebased = std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", "rebase-object-owner-copy"])
            .arg(&copy)
            .output()
            .unwrap();
        assert!(
            rebased.status.success(),
            "{}",
            String::from_utf8_lossy(&rebased.stderr)
        );
    }
    let rejected = activate(&copy);
    assert!(!rejected.status.success());
    let error = String::from_utf8_lossy(&rejected.stderr);
    assert!(error.contains("signature does not match"), "{error}");
    assert_owner_start_rejected(&copy, "object owner is durably frozen");
    fs::write(&public, public_pem).unwrap();
    let rejected = activate(&other);
    assert!(!rejected.status.success());
    let error = String::from_utf8_lossy(&rejected.stderr);
    assert!(error.contains("another copy or epoch"), "{error}");
    assert_owner_start_rejected(&other, "object owner is durably frozen");
    let result = activate(&copy);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let retry = activate(&copy);
    assert!(
        retry.status.success(),
        "{}",
        String::from_utf8_lossy(&retry.stderr)
    );
    assert_eq!(retry.stdout, result.stdout);
    let mut owner = spawn_owner(&copy, None);
    wait_ready(&mut owner, &socket);
    assert!(remote.head_object(model::DatasetId(7), "omega").is_err());
    let current = transport::ObjectClient::with_config(
        transport::ClientConfig::new(new_address, "x".repeat(32)),
        8,
    )
    .unwrap();
    assert!(current.activation_digest().unwrap().is_some());
    assert!(remote.activation_digest().is_err());
    let stale_on_target = transport::ObjectClient::with_config(
        transport::ClientConfig::new(new_address, "x".repeat(32)),
        7,
    )
    .unwrap();
    assert!(matches!(
        stale_on_target.activation_digest(),
        Err(model::Error::Conflict(_))
    ));
    let candidate = root.path().join("candidate-gateway.toml");
    let sibling_pool = pool::Pool::create_image(
        root.path().join("sibling.img"),
        32 << 20,
        volume::Limits::default(),
    )
    .unwrap();
    let sibling_objects = sibling_pool.user_objects();
    sibling_objects
        .put_object_bytes(
            model::DatasetId(7),
            "tau",
            b"other remote range",
            model::ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let sibling_route =
        node::RangeObjects::scoped_owner(7, model::DatasetId(7), "t".into(), None, sibling_objects)
            .unwrap();
    let sibling_token = root.path().join("sibling.token");
    let sibling_secret = "y".repeat(32);
    fs::write(&sibling_token, &sibling_secret).unwrap();
    let sibling = transport::start_objects(
        transport::ServerConfig::loopback(0, sibling_secret.clone()),
        std::sync::Arc::new(sibling_route),
        7,
    )
    .unwrap();
    let sibling_address = sibling.address();
    let idp = external_identity::Idp::new();
    fs::write(root.path().join("gateway-mapping.json"), serde_json::json!({
        "role_arn": "arn:aws:iam::123456789012:role/native",
        "issuer": idp.issuer,
        "groups_any": ["operators"],
        "enabled": true,
        "policy_json": serde_json::json!({"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::objects/*"}]}).to_string(),
    }).to_string()).unwrap();
    drop(
        pool::Pool::create_image(
            root.path().join("gateway.img"),
            64 << 20,
            volume::Limits::default(),
        )
        .unwrap(),
    );
    let gateway = format!(
        r#"devices=["gateway.img"]
control_socket="run/gateway.sock"
[auth]
bind="127.0.0.1:0"
public_origin="http://127.0.0.1"
allow_insecure_loopback=true
mapping_files=["gateway-mapping.json"]
[auth.oidc]
issuer={:?}
client_id="native-console"
allowed_algorithms=["EdDSA"]
[s3]
bind="127.0.0.1:0"
work_directory="transient-s3"
request_timeout_seconds=20
remote_whole_reads=true
[s3.buckets]
objects=7
[object_routing]
epoch=8
[[object_routing.datasets]]
dataset=7
[[object_routing.datasets.ranges]]
start=""
shard=0
owner_epoch=7
[[object_routing.datasets.ranges]]
start="m"
shard=1
address="{new_address}"
token_file="peer.token"
[[object_routing.datasets.ranges]]
start="t"
shard=2
owner_epoch=7
address="{sibling_address}"
token_file="sibling.token"
"#,
        idp.issuer,
    );
    fs::write(&candidate, &gateway).unwrap();
    let verify = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", "verify-object-owner-transfer"])
            .arg(&candidate)
            .args(["7", "1"])
            .arg(&authorization)
            .arg(&public)
            .output()
            .unwrap()
    };
    let verified = verify();
    assert!(
        verified.status.success(),
        "{}",
        String::from_utf8_lossy(&verified.stderr)
    );
    assert_eq!(verified.stdout, result.stdout);
    fs::write(&candidate, gateway.replace("start=\"m\"", "start=\"n\"")).unwrap();
    let rejected = verify();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("differs from candidate route"));
    let original = root.path().join("gateway.toml");
    fs::write(
        &original,
        gateway
            .replace("epoch=8", "epoch=7")
            .replace(&new_address.to_string(), &address.to_string()),
    )
    .unwrap();
    let gateway_socket = root.path().join("run/gateway.sock");
    {
        use std::{
            io::{BufRead, BufReader, Write},
            os::unix::net::UnixStream,
            time::{Duration, Instant},
        };

        let mut frontend = spawn_owner(&original, None);
        wait_ready(&mut frontend, &gateway_socket);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        fs::write(
            &candidate,
            gateway.replace(
                &new_address.to_string(),
                &listener.local_addr().unwrap().to_string(),
            ),
        )
        .unwrap();
        let send = |request: native::ControlRequest| {
            let mut stream = UnixStream::connect(&gateway_socket).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            serde_json::to_writer(&mut stream, &request).unwrap();
            stream.write_all(b"\n").unwrap();
            BufReader::new(stream)
        };
        let receive = |stream: &mut BufReader<UnixStream>| {
            let mut reply = String::new();
            stream
                .read_line(&mut reply)
                .expect("control reply did not wait for the remote timeout");
            serde_json::from_str::<native::ControlReply>(&reply).ok()
        };
        let request = native::ControlRequest::PublishObjectOwner(native::ObjectRouteChange {
            dataset: 7,
            shard: 1,
            candidate: candidate.clone(),
            authorization: authorization.clone(),
            source_public_key: public.clone(),
            expected: None,
        });
        let mut publication = send(request.clone());
        let deadline = Instant::now() + Duration::from_secs(3);
        let stalled = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        Instant::now() < deadline,
                        "gateway did not start activation probe"
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(error) => panic!("activation listener failed: {error}"),
            }
        };
        assert!(
            receive(&mut send(native::ControlRequest::Status))
                .unwrap()
                .ok
        );
        let rejected = receive(&mut send(request)).unwrap();
        assert!(!rejected.ok && rejected.error.unwrap().contains("already pending"));
        assert!(
            receive(&mut send(native::ControlRequest::Drain))
                .unwrap()
                .ok
        );
        assert!(!receive(&mut publication).is_some_and(|reply| reply.ok));
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(status) = frontend.0.try_wait().unwrap() {
                assert!(status.success());
                break;
            }
            assert!(
                Instant::now() < deadline,
                "remote probe held daemon shutdown"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        drop(stalled);
        let pool = pool::Pool::open(
            &[root.path().join("gateway.img")],
            volume::Limits::default(),
        )
        .unwrap();
        let overrides = pool.protocol_records("object-gateway-routes").unwrap();
        assert!(overrides.list("range/", None, 1).unwrap().keys.is_empty());
    }
    fs::write(&candidate, gateway.replace("start=\"m\"", "start=\"n\"")).unwrap();
    let mut frontend = spawn_owner(&original, None);
    let status = wait_ready(&mut frontend, &gateway_socket);
    let pid = frontend.0.id();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let credentials = runtime.block_on(external_identity::sts(
        &http,
        status.auth.unwrap(),
        &idp.token(),
    ));
    let request = |status: &native::ControlReply,
                   credentials: &external_identity::Credentials,
                   method,
                   path,
                   bytes| {
        runtime.block_on(external_identity::signed(
            &http,
            status.s3.unwrap(),
            credentials,
            method,
            path,
            bytes,
        ))
    };
    assert!(
        request(
            &status,
            &credentials,
            "PUT",
            "/objects/apple",
            b"local range"
        )
        .status()
        .is_success()
    );
    assert!(
        !request(&status, &credentials, "GET", "/objects/omega", b"")
            .status()
            .is_success()
    );
    let publish = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", "publish-object-owner-transfer"])
            .arg(&gateway_socket)
            .arg(&candidate)
            .args(["7", "1"])
            .arg(&authorization)
            .arg(&public)
            .output()
            .unwrap()
    };
    assert!(!publish().status.success());
    fs::write(&candidate, &gateway).unwrap();
    fs::remove_file(&sibling_token).unwrap();
    let inventory = root.path().join("drain-inventory.json");
    let approval = root.path().join("drain-approval.json");
    let unit = serde_json::json!({"protocol":"s3","resource":"7","shard":1});
    let write_inventory = |source_pool: [u8; 16]| {
        let source_pool = native::control::hex(&source_pool);
        let (request, destination) = (1u128..=4096).find_map(|id| {
            let destination = format!("{:032x}", id + (1u128 << 120));
            if destination == source_pool {
                return None;
            }
            let request = serde_json::to_vec(&serde_json::json!({
                "revision": 3,
                "pools":[
                    {"pool":source_pool,"node":"origin","capacity_bytes":1024,"unavailable_bytes":0,"protocols":["s3"]},
                    {"pool":destination,"node":"successor","capacity_bytes":1024,"unavailable_bytes":0,"protocols":["s3"]}
                ],
                "units":[{"id":unit,"bytes":128,"current":{"pool":source_pool,"epoch":7}}],
                "growth":{"joining_nodes":["successor"],"max_move_bytes":128}
            })).unwrap();
            let plan = placement::plan_bytes(&request).unwrap();
            (!plan.changes.is_empty()).then_some((request, destination))
        }).expect("select a capacity Pool won by the joining node");
        fs::write(&inventory, request).unwrap();
        fs::write(
            &approval,
            serde_json::json!({
                "revision": 3,
                "retire_s3_endpoints":[{"gateway_socket":gateway_socket, "address":address}],
                "moves":[{
                    "id":unit,
                    "source":{"pool":source_pool,"epoch":7},
                    "destination":{"pool":destination,"epoch":8},
                    "target_config":candidate,
                    "s3":{
                        "gateway_socket":gateway_socket,
                        "authorization":authorization,
                        "source_public_key":public,
                        "target_address":new_address
                    }
                }]
            })
            .to_string(),
        )
        .unwrap();
    };
    let execute = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", "execute-cold-moves"])
            .arg(&inventory)
            .arg(&approval)
            .output()
            .unwrap()
    };
    write_inventory([0xa2; 16]);
    let rejected = execute();
    assert!(!rejected.status.success());
    assert!(String::from_utf8_lossy(&rejected.stderr).contains("planned Pool or epoch"));
    write_inventory(source_pool);
    assert!(
        !native::control(
            &gateway_socket,
            &native::ControlRequest::RetireObjectEndpoint { address }
        )
        .unwrap()
        .ok
    );
    for _ in 0..2 {
        let response = execute();
        assert!(
            response.status.success(),
            "{}",
            String::from_utf8_lossy(&response.stderr)
        );
        assert!(String::from_utf8_lossy(&response.stdout).contains("retired_s3_endpoint"));
    }
    assert_eq!(frontend.0.id(), pid);
    let get = |status: &native::ControlReply,
               credentials: &external_identity::Credentials,
               key,
               expected: &[u8]| {
        let response = request(status, credentials, "GET", key, b"");
        assert!(
            response.status().is_success(),
            "{key}: {}",
            response.status()
        );
        assert_eq!(
            runtime.block_on(response.bytes()).unwrap().as_ref(),
            expected
        );
    };
    get(&status, &credentials, "/objects/apple", b"local range");
    get(&status, &credentials, "/objects/omega", body);
    get(&status, &credentials, "/objects/tau", b"other remote range");
    assert!(
        request(
            &status,
            &credentials,
            "PUT",
            "/objects/pear",
            b"new epoch write"
        )
        .status()
        .is_success()
    );
    frontend.0.kill().unwrap();
    assert!(!frontend.0.wait().unwrap().success());
    fs::write(sibling_token, sibling_secret).unwrap();
    let mut frontend = spawn_owner(&original, None);
    let status = wait_ready(&mut frontend, &gateway_socket);
    let credentials = runtime.block_on(external_identity::sts(
        &http,
        status.auth.unwrap(),
        &idp.token(),
    ));
    get(&status, &credentials, "/objects/apple", b"local range");
    get(&status, &credentials, "/objects/omega", body);
    get(&status, &credentials, "/objects/pear", b"new epoch write");
    get(&status, &credentials, "/objects/tau", b"other remote range");
    assert!(
        native::control(&gateway_socket, &native::ControlRequest::Drain)
            .unwrap()
            .ok
    );
    assert!(frontend.0.wait().unwrap().success());
    let blocked_config = root.path().join("retired-endpoint.toml");
    fs::write(
        &blocked_config,
        fs::read_to_string(&original)
            .unwrap()
            .replace(&sibling_address.to_string(), &address.to_string()),
    )
    .unwrap();
    assert_owner_start_rejected(&blocked_config, "object endpoint has been retired");
    sibling.shutdown().unwrap();
    assert_eq!(
        current.head_object(model::DatasetId(7), "omega").unwrap(),
        accepted
    );
    let mut output = Vec::new();
    current
        .get_range(&accepted, 0, accepted.size, &mut output)
        .unwrap();
    assert_eq!(output, body);
    assert!(
        native::control(&socket, &native::ControlRequest::Drain)
            .unwrap()
            .ok
    );
    assert!(owner.0.wait().unwrap().success());
    fs::rename(hidden_image, image).unwrap();
    fs::rename(hidden_sidecar, sidecar).unwrap();
    assert_owner_start_rejected(&config, "object owner is durably frozen");
}

#[test]
fn placement_enrolls_a_new_s3_bucket_live_and_recovers_the_route() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let selected =
        pool::Pool::create_image(dir.join("remote.img"), 64 << 20, volume::Limits::default())
            .unwrap()
            .id();
    pool::Pool::create_image(dir.join("gateway.img"), 64 << 20, volume::Limits::default()).unwrap();
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    fs::write(dir.join("peer.token"), "n".repeat(32)).unwrap();
    let remote = dir.join("remote.toml");
    let auth = "[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1\"\nallow_insecure_loopback=true\n";
    fs::write(&remote, format!(
        "devices=[\"remote.img\"]\ncontrol_socket=\"run/remote.sock\"\n{auth}\n[object_routing]\nepoch=1\n[object_routing.owner]\nbind=\"{address}\"\ntoken_file=\"peer.token\"\ndataset=23\nstart=\"\"\n"
    )).unwrap();
    let mut peer = spawn_owner(&remote, None);
    let remote_socket = dir.join("run/remote.sock");
    wait_ready(&mut peer, &remote_socket);

    let idp = external_identity::Idp::new();
    fs::write(dir.join("mapping.json"), serde_json::json!({
        "role_arn": "arn:aws:iam::123456789012:role/native",
        "issuer": idp.issuer,
        "groups_any": ["operators"],
        "enabled": true,
        "policy_json": serde_json::json!({"Statement": [{"Effect":"Allow","Action":"s3:*","Resource":["arn:aws:s3:::distributed","arn:aws:s3:::distributed/*"]}]}).to_string()
    }).to_string()).unwrap();
    let gateway = dir.join("gateway.toml");
    let gateway_socket = dir.join("run/gateway.sock");
    let settings = format!(
        "devices=[\"gateway.img\"]\ncontrol_socket=\"run/gateway.sock\"\n{auth}mapping_files=[\"mapping.json\"]\n[auth.oidc]\nissuer={:?}\nclient_id=\"native-console\"\nallowed_algorithms=[\"EdDSA\"]\n[s3]\nbind=\"127.0.0.1:0\"\nwork_directory=\"s3-work\"\n",
        idp.issuer
    );
    fs::write(&gateway, &settings).unwrap();
    let candidate = dir.join("candidate.toml");
    fs::write(&candidate, format!(
        "{settings}[s3.buckets]\ndistributed=23\n[object_routing]\nepoch=1\n[[object_routing.datasets]]\ndataset=23\n[[object_routing.datasets.ranges]]\nstart=\"\"\nshard=4\naddress=\"{address}\"\ntoken_file=\"peer.token\"\n"
    )).unwrap();
    let inventory = dir.join("inventory.json");
    let approval = dir.join("approval.json");
    let unit = serde_json::json!({"protocol":"s3","resource":"distributed","shard":4});
    let write_inventory = |pool: [u8; 16]| {
        fs::write(&inventory, serde_json::json!({
        "revision":1,
        "pools":[
            {"pool":native::control::hex(&pool),"node":"available","capacity_bytes":1024,"unavailable_bytes":0,"protocols":["s3"]},
            {"pool":"f1000000000000000000000000000000","node":"full","capacity_bytes":1024,"unavailable_bytes":1024,"protocols":["s3"]}
        ],
        "units":[{"id":unit,"bytes":128}]
    }).to_string()).unwrap()
    };
    fs::write(&approval, serde_json::json!({
        "revision":1,
        "moves":[{"id":unit,"target_config":"candidate.toml",
           "s3_new":{"gateway_socket":"run/gateway.sock","dataset":23,"target_address":address}}]
    }).to_string()).unwrap();
    let execute = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", "execute-placement"])
            .arg(&inventory)
            .arg(&approval)
            .output()
            .unwrap()
    };
    let mut owner = spawn_owner(&gateway, None);
    let initial = wait_ready(&mut owner, &gateway_socket);
    let pid = owner.0.id();
    write_inventory([0x5a; 16]);
    let wrong = execute();
    assert!(!wrong.status.success());
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("planned Pool"));
    write_inventory(selected);
    let result = execute();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(owner.0.id(), pid);

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let credentials = runtime.block_on(external_identity::sts(
        &http,
        initial.auth.unwrap(),
        &idp.token(),
    ));
    let payload = b"live provisioned S3 bucket";
    let put = runtime.block_on(external_identity::signed(
        &http,
        initial.s3.unwrap(),
        &credentials,
        "PUT",
        "/distributed/object",
        payload,
    ));
    assert!(put.status().is_success(), "{:?}", put);
    assert!(execute().status.success());
    assert!(
        !native::control(
            &gateway_socket,
            &native::ControlRequest::RetireObjectEndpoint { address }
        )
        .unwrap()
        .ok
    );
    owner.0.kill().unwrap();
    assert!(!owner.0.wait().unwrap().success());

    let mut owner = spawn_owner(&gateway, None);
    let next = wait_ready(&mut owner, &gateway_socket);
    let credentials = runtime.block_on(external_identity::sts(
        &http,
        next.auth.unwrap(),
        &idp.token(),
    ));
    let get = runtime.block_on(external_identity::signed(
        &http,
        next.s3.unwrap(),
        &credentials,
        "GET",
        "/distributed/object",
        b"",
    ));
    assert!(get.status().is_success(), "{:?}", get);
    assert_eq!(runtime.block_on(get.bytes()).unwrap().as_ref(), payload);
    for resource in ["/distributed/object", "/distributed"] {
        let deleted = runtime.block_on(external_identity::signed(
            &http,
            next.s3.unwrap(),
            &credentials,
            "DELETE",
            resource,
            b"",
        ));
        assert!(deleted.status().is_success(), "{:?}", deleted);
    }
    let retired = native::control(
        &gateway_socket,
        &native::ControlRequest::RetireObjectEndpoint { address },
    )
    .unwrap();
    assert!(retired.ok, "{:?}", retired.error);
    owner.0.kill().unwrap();
    assert!(!owner.0.wait().unwrap().success());
    let mut owner = spawn_owner(&gateway, None);
    let next = wait_ready(&mut owner, &gateway_socket);
    let credentials = runtime.block_on(external_identity::sts(
        &http,
        next.auth.unwrap(),
        &idp.token(),
    ));
    let deleted = runtime.block_on(external_identity::signed(
        &http,
        next.s3.unwrap(),
        &credentials,
        "GET",
        "/distributed/object",
        b"",
    ));
    assert_eq!(deleted.status(), reqwest::StatusCode::NOT_FOUND);
    for (owner, socket) in [(&mut owner, &gateway_socket), (&mut peer, &remote_socket)] {
        assert!(
            native::control(socket, &native::ControlRequest::Drain)
                .unwrap()
                .ok
        );
        assert!(owner.0.wait().unwrap().success());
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
    read_nfs_payload(address, 1024)
}

#[test]
fn cold_files_pool_cutover_preserves_the_nfs_filehandle_and_content() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap();
    let source = base.join("old.img");
    let [_, from, to] = ["primary.img", "old.img", "new.img"].map(|name| {
        let pool = pool::Pool::create_image(base.join(name), 128 << 20, volume::Limits::default())
            .unwrap();
        native::control::hex(&pool.id())
    });
    let current = base.join("current.toml");
    let candidate = base.join("candidate.toml");
    let socket = base.join("run/native.sock");
    let settings = "devices=[\"primary.img\"]\ncontrol_socket=\"run/native.sock\"\n[storage]\ncoordinated_io=true\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1\"\nallow_insecure_loopback=true\n[nfs]\nbind=\"127.0.0.1:0\"\ndataset=7\ncreate=true\n[nfs.pool]\ndevices=[\"old.img\"]\nmemory_bytes=16777216\n";
    fs::write(&current, settings).unwrap();
    fs::write(&candidate, settings.replace("old.img", "new.img")).unwrap();
    let initial_inventory = base.join("initial-inventory.json");
    let initial_approval = base.join("initial-approval.json");
    let initial_id = serde_json::json!({"protocol":"nfs","resource":"7","shard":0});
    fs::write(&initial_inventory, serde_json::json!({
        "revision":1,
        "pools":[{"pool":from,"node":"first","capacity_bytes":1024,"unavailable_bytes":0,"protocols":["nfs"]}],
        "units":[{"id":initial_id,"bytes":100}]
    }).to_string()).unwrap();
    fs::write(
        &initial_approval,
        serde_json::json!({
            "revision":1,
            "moves":[{"id":initial_id,"target_config":"current.toml"}]
        })
        .to_string(),
    )
    .unwrap();
    let provision = std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
        .args(["native", "execute-placement"])
        .arg(&initial_inventory)
        .arg(&initial_approval)
        .output()
        .unwrap();
    assert!(
        provision.status.success(),
        "{}",
        String::from_utf8_lossy(&provision.stderr)
    );
    let drain = |owner: &mut Owner| {
        assert!(
            native::control(&socket, &native::ControlRequest::Drain)
                .unwrap()
                .ok
        );
        assert!(owner.0.wait().unwrap().success());
    };
    let mut owner = spawn_owner(&current, None);
    wait_ready(&mut owner, &socket);
    drain(&mut owner);
    let dataset = model::DatasetId(7);
    let pool = pool::Pool::open(&[source.clone()], volume::Limits::default()).unwrap();
    let files = pool.filesystem(dataset, false).unwrap();
    let inode = files
        .create_node(
            1,
            "persistent",
            filesystem::model::Kind::File,
            &Default::default(),
            None,
        )
        .unwrap();
    let payload = b"acknowledged before cold Files move";
    files.write(inode, 0, payload).unwrap();
    drop((files, pool));

    let mut owner = spawn_owner(&current, None);
    let before = read_nfs(wait_ready(&mut owner, &socket).nfs.unwrap());
    assert_eq!(before.1, payload);
    drain(&mut owner);

    let apply = || {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", "move-files-pool"])
            .arg(&current)
            .arg(&candidate)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    };
    let inventory = base.join("inventory.json");
    let approval = base.join("approval.json");
    let id = serde_json::json!({"protocol":"nfs", "resource":"7", "shard":0});
    fs::write(&inventory, serde_json::json!({
        "revision": 3,
        "pools": [
            {"pool":from, "node":"source", "capacity_bytes":1024, "unavailable_bytes":0, "protocols":["nfs"]},
            {"pool":to, "node":"target", "capacity_bytes":1024, "unavailable_bytes":0, "protocols":["nfs"]}
        ],
        "units":[{"id": id, "bytes": 100, "current": {"pool":from, "epoch":1}}],
        "drain_nodes":["source"],
    }).to_string()).unwrap();
    let execute = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", "execute-cold-moves"])
            .arg(&inventory)
            .arg(&approval)
            .output()
            .unwrap()
    };
    let approve = |revision| {
        fs::write(&approval, serde_json::json!({
        "revision": revision,
        "moves": [{"id":id, "source":{"pool":from,"epoch":1}, "destination":{"pool":to,"epoch":2},
                       "source_config":"current.toml", "target_config":"candidate.toml"}]
    }).to_string()).unwrap()
    };
    approve(4);
    assert!(!execute().status.success());
    approve(3);
    let applied = execute();
    assert!(
        applied.status.success(),
        "{}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let outcome: serde_json::Value = serde_json::from_slice(&applied.stdout).unwrap();
    assert_eq!(outcome["destination_pool"], to);
    apply();
    assert_owner_start_rejected(
        &current,
        "Files Pool placement does not match its durable binding",
    );
    let mut owner = spawn_owner(&candidate, None);
    let after = read_nfs(wait_ready(&mut owner, &socket).nfs.unwrap());
    assert_eq!(after, before);
    drain(&mut owner);
    let retired = pool::Pool::open(&[source], volume::Limits::default()).unwrap();
    assert!(retired.filesystem(dataset, false).is_err());
}
fn read_nfs_payload(address: std::net::SocketAddr, maximum: u32) -> (Vec<u8>, Vec<u8>) {
    read_nfs_range(address, 0, maximum, true)
}

fn read_nfs_range(
    address: std::net::SocketAddr,
    offset: u64,
    maximum: u32,
    eof: bool,
) -> (Vec<u8>, Vec<u8>) {
    read_named_nfs_range(address, "persistent", offset, maximum, eof)
}

fn read_named_nfs_range(
    address: std::net::SocketAddr,
    name: &str,
    offset: u64,
    maximum: u32,
    eof: bool,
) -> (Vec<u8>, Vec<u8>) {
    let mut ops = nfs::wire::Encoder::default();
    ops.u32(24);
    ops.u32(15);
    ops.string(name);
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
    ops.u64(offset);
    ops.u32(maximum);
    let body = nfs_call(address, &ops.bytes, 2);
    let mut input = nfs::wire::Decoder::new(&body);
    assert_eq!(input.u32().unwrap(), 0);
    input.opaque(1024).unwrap();
    assert_eq!(input.u32().unwrap(), 2);
    assert_eq!((input.u32().unwrap(), input.u32().unwrap()), (22, 0));
    assert_eq!((input.u32().unwrap(), input.u32().unwrap()), (25, 0));
    assert_eq!(input.u32().unwrap(), u32::from(eof));
    let bytes = input.opaque(maximum as usize).unwrap().to_vec();
    (handle, bytes)
}
fn nfs_call(address: std::net::SocketAddr, operations: &[u8], count: u32) -> Vec<u8> {
    let (xid, rpc) = nfs_request(operations, count);
    let mut stream = std::net::TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .unwrap();
    nfs::rpc::write_record(&mut stream, &rpc).unwrap();
    nfs_reply(&mut stream, xid)
}

fn nfs_request(operations: &[u8], count: u32) -> (u32, Vec<u8>) {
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
    (xid, rpc.bytes)
}

fn nfs_reply(stream: &mut std::net::TcpStream, xid: u32) -> Vec<u8> {
    let bytes = nfs::rpc::read_record(stream, 128 * 1024).unwrap().unwrap();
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
    check_native_daemon_raw_image(false);
}

#[test]
fn native_daemon_opens_a_provisioned_files_journal_binding() {
    check_native_daemon_raw_image(true);
}

#[test]
fn native_files_overwrite_replays_and_online_ack_survives_kill() {
    check_native_files_writes(true, false, 1);
}

#[test]
fn native_grouped_files_ack_survives_kill() {
    check_native_files_writes(true, false, 2);
}

#[test]
#[ignore = "manual loopback NFS journal benchmark"]
fn native_files_write_abba() {
    for online in [false, true, true, false] {
        check_native_files_writes(online, true, 1);
    }
}

#[test]
#[ignore = "manual loopback NFS grouped journal benchmark"]
fn native_files_group_abba() {
    for online in [false, true, true, false] {
        check_native_files_writes(online, true, 2);
    }
}

#[test]
#[ignore = "manual loopback NFS partial-prefix pressure benchmark"]
fn native_files_pressure_bench() {
    check_native_files_writes(true, true, 3);
}

#[test]
#[ignore = "manual loopback NFS same-cut rewrite benchmark"]
fn native_files_same_cut_bench() {
    check_native_files_writes(true, true, 2);
}

#[test]
#[ignore = "manual loopback NFS and S3 journal contention benchmark"]
fn native_files_s3_mixed_bench() {
    let cross_inode = std::env::var_os("GAMJA_TEST_FILES_CROSS_INODE").map(|_| true);
    check_native_files_workload(
        true,
        true,
        2,
        cross_inode,
        Some(external_identity::MixedS3::new()),
    );
}

#[test]
fn native_cross_inode_files_ack_survives_kill() {
    check_native_files_workload(true, false, 2, Some(true), None);
}

#[test]
#[ignore = "manual loopback NFS cross-inode journal and COW comparison"]
fn native_cross_inode_files_abba() {
    for online in [false, true, true, false] {
        let mixed = std::env::var_os("GAMJA_TEST_FILES_MIXED_S3")
            .is_some()
            .then(external_identity::MixedS3::new);
        check_native_files_workload(online, true, 2, Some(true), mixed);
    }
}

#[test]
#[ignore = "manual loopback NFS separate and shared journal proof comparison"]
fn native_cross_inode_files_shared_approval_abba() {
    for group in [false, true, true, false] {
        check_native_files_workload(true, true, 2, Some(group), None);
    }
}

#[test]
#[ignore = "manual loopback NFS COW versus journal under partial-prefix pressure"]
fn native_files_pressure_vs_cow_abba() {
    for online in [false, true, true, false] {
        check_native_files_writes(online, true, 3);
    }
}

fn check_native_files_writes(online: bool, bench: bool, max_blocks: usize) {
    check_native_files_workload(online, bench, max_blocks, None, None);
}

fn check_native_files_workload(
    online: bool,
    bench: bool,
    max_blocks: usize,
    cross_inode_groups: Option<bool>,
    mixed: Option<external_identity::MixedS3>,
) {
    use filesystem::{
        BLOCK_BYTES,
        model::{Kind, SetAttributes},
    };
    use std::io::Write;
    let across_inodes = cross_inode_groups.is_some();
    let root = tempfile::tempdir().unwrap();
    let image = root.path().join("pool.img");
    let limits = volume::Limits::default();
    let dataset = model::DatasetId(7);
    let capacity = if mixed.is_some() { 1 << 30 } else { 128 << 20 };
    let pool = pool::Pool::create_image(&image, capacity, limits.clone()).unwrap();
    let files = pool.filesystem(dataset, true).unwrap();
    let inode = files
        .create_node(1, "persistent", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    let peer = across_inodes.then(|| {
        files
            .create_node(1, "peer", Kind::File, &SetAttributes::default(), None)
            .unwrap()
    });
    files.write(inode, 0, &[3; BLOCK_BYTES]).unwrap();
    let grouped = max_blocks > 1;
    for index in 1..max_blocks {
        files
            .write(
                peer.unwrap_or(inode),
                if across_inodes {
                    0
                } else {
                    (index * BLOCK_BYTES) as u64
                },
                &[4; BLOCK_BYTES],
            )
            .unwrap();
    }
    for inode in std::iter::once(inode).chain(peer) {
        files
            .setattr(
                inode,
                &SetAttributes {
                    uid: Some(1000),
                    gid: Some(1000),
                    mode: Some(0o600),
                    ..Default::default()
                },
            )
            .unwrap();
    }
    drop((files, pool));
    let config = root.path().join("owner.toml");
    fs::write(&config, "devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1\"\nallow_insecure_loopback=true\nbootstrap_admin_password_env=\"GAMJA_NATIVE_ADMIN_PASSWORD\"\n[nfs]\nbind=\"127.0.0.1:0\"\ndataset=7\nroot_squash=true\n").unwrap();
    if let Some(group) = cross_inode_groups {
        std::fs::OpenOptions::new()
            .append(true)
            .open(&config)
            .unwrap()
            .write_all(format!("cross_inode_write_groups={group}\n").as_bytes())
            .unwrap();
    }
    if let Some(mixed) = &mixed {
        mixed.configure(&config);
    }
    let invoke = |operation: &str, args: &[&std::ffi::OsStr]| {
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", operation])
            .arg(&config)
            .args(args)
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        result.stdout
    };
    invoke("provision-file-journal", &[std::ffi::OsStr::new("7")]);
    let input = root.path().join("block");
    let body = [19; BLOCK_BYTES];
    fs::write(&input, body).unwrap();
    let inode_id = inode.to_string();
    let receipt = invoke(
        "approve-file-overwrite",
        &[
            std::ffi::OsStr::new(&inode_id),
            std::ffi::OsStr::new("0"),
            input.as_os_str(),
        ],
    );
    assert_eq!(receipt, b"Files overwrite approved.\n");
    let existing = fs::read_to_string(&config).unwrap();
    fs::write(
        &config,
        format!(
            "{existing}\n[storage]\njournaled_file_writes={online}\njournaled_puts={}\n",
            mixed.is_some()
        ),
    )
    .unwrap();
    let socket = root.path().join("run/native.sock");
    let trace = (bench && model::io::trace::joint_cow_probe_enabled())
        .then(|| root.path().join("files-trace.log"));
    let mut owner = if let Some(log) = &trace {
        spawn_owner_with_stderr(&config, None, fs::File::create(log).unwrap().into())
    } else {
        spawn_owner(&config, None)
    };
    let status = wait_ready(&mut owner, &socket);
    let address = status.nfs.unwrap();
    let (handle, from_nfs) =
        read_nfs_range(address, 0, BLOCK_BYTES as u32, !grouped || across_inodes);
    assert_eq!(from_nfs, body);
    let peer_handle = across_inodes.then(|| {
        let (handle, data) = read_named_nfs_range(address, "peer", 0, BLOCK_BYTES as u32, true);
        assert_eq!(data, [4; BLOCK_BYTES]);
        handle
    });

    let operations = |value: u8, offset: u64, seeded| {
        let mut ops = nfs::wire::Encoder::default();
        ops.u32(22);
        ops.opaque(if offset != 0 {
            peer_handle.as_ref().unwrap_or(&handle)
        } else {
            &handle
        });
        ops.u32(38);
        ops.fixed(&[0; 16]);
        ops.u64(if across_inodes { 0 } else { offset });
        ops.u32(2);
        let mut payload = [value; BLOCK_BYTES];
        if seeded {
            let mut state = (offset << 8) | u64::from(value) | (1 << 32);
            for byte in &mut payload {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *byte = state as u8;
            }
        }
        ops.opaque(&payload);
        ops.bytes
    };
    let approved = |response: &[u8]| {
        let mut input = nfs::wire::Decoder::new(response);
        let status = input.u32().unwrap();
        if status == nfs::wire::DELAY {
            return false;
        }
        assert_eq!(status, 0);
        input.opaque(1024).unwrap();
        assert_eq!(input.u32().unwrap(), 2);
        assert_eq!((input.u32().unwrap(), input.u32().unwrap()), (22, 0));
        assert_eq!((input.u32().unwrap(), input.u32().unwrap()), (38, 0));
        assert_eq!(input.u32().unwrap(), BLOCK_BYTES as u32);
        assert_eq!(input.u32().unwrap(), 2);
        true
    };
    let write = |values: &[u8], seeded: bool| {
        let mut delays = 0;
        let mut phase_ns = [0; 4];
        let until = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut pending = [false; 3];
        pending[..values.len()].fill(true);
        let writes: Vec<_> = values
            .iter()
            .enumerate()
            .map(|(index, value)| operations(*value, (index * BLOCK_BYTES) as u64, seeded))
            .collect();
        while pending.iter().any(|&value| value) {
            let start = std::time::Instant::now();
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let mut stream_bytes = Vec::new();
            let mut xids = [None; 3];
            for (index, ops) in writes.iter().enumerate() {
                if pending[index] {
                    let (xid, rpc) = nfs_request(ops, 2);
                    nfs::rpc::write_record(&mut stream_bytes, &rpc).unwrap();
                    xids[index] = Some(xid);
                }
            }
            let submitted = std::time::Instant::now();
            phase_ns[0] += (submitted - start).as_nanos();
            stream.write_all(&stream_bytes).unwrap();
            for (index, xid) in xids.into_iter().enumerate() {
                if let Some(xid) = xid {
                    pending[index] = !approved(&nfs_reply(&mut stream, xid));
                    delays += usize::from(pending[index]);
                }
            }
            let replied = std::time::Instant::now();
            if pending.iter().any(|&value| value) {
                phase_ns[1] += (replied - submitted).as_nanos();
                assert!(
                    std::time::Instant::now() < until,
                    "Files checkpoint made no progress"
                );
                std::thread::sleep(std::time::Duration::from_millis(2));
                phase_ns[2] += replied.elapsed().as_nanos();
            } else {
                phase_ns[3] = (replied - submitted).as_nanos();
            }
        }
        (delays, phase_ns)
    };
    let batches = || {
        let batches = native::control(&socket, &native::ControlRequest::NfsBatching)
            .unwrap()
            .nfs_batching
            .unwrap();
        if across_inodes {
            batches.cross_inode_groups_committed
        } else {
            batches.groups_committed
        }
    };
    let mut s3_sentinel = None;
    if bench {
        let seeded = std::env::var_os("GAMJA_TEST_FILES_SEEDED").is_some();
        let stats = || {
            native::control(
                &socket,
                &native::ControlRequest::CommitMetrics {
                    phase: Default::default(),
                },
            )
            .unwrap()
            .commit_metrics
            .unwrap()
        };
        let before = stats();
        let trace_start = trace
            .as_ref()
            .map(|file| fs::metadata(file).unwrap().len() as usize);
        let rounds = if mixed.is_some() {
            std::env::var("GAMJA_TEST_FILES_ROUNDS")
                .map(|rounds| rounds.parse::<usize>().unwrap())
                .unwrap_or(64)
        } else if grouped {
            64
        } else {
            128
        };
        assert!((64..=256).contains(&rounds));
        let mut samples = vec![0; rounds];
        let mut delays = 0;
        let mut successes = 0;
        let mut phase_samples = [const { Vec::new() }; 4];
        let s3 = mixed.as_ref().map(|mixed| mixed.start(&status));
        let started = std::time::Instant::now();
        for (i, sample) in samples.iter_mut().enumerate() {
            let attempt = std::time::Instant::now();
            let values = [
                (i as u8).wrapping_add(100),
                (i as u8).wrapping_add(170),
                (i as u8).wrapping_add(200),
            ];
            let width = if max_blocks == 3 {
                2 + i % 2
            } else {
                max_blocks
            };
            let (rejected, phase_ns) = write(&values[..width], seeded);
            delays += rejected;
            for (samples, nanos) in phase_samples.iter_mut().zip(phase_ns) {
                samples.push(nanos);
            }
            successes += width;
            *sample = attempt.elapsed().as_nanos();
        }
        let elapsed = started.elapsed().as_secs_f64();
        if let Some(s3) = s3 {
            s3_sentinel = Some(s3.finish(elapsed));
        }
        let after = stats();
        samples.sort_unstable();
        println!(
            "online={online} cross_inode_groups={cross_inode_groups:?} seeded={seeded} max_blocks={max_blocks} successes={successes} success_per_s={:.2} operation_p50_ms={:.3} operation_p99_ms={:.3} delays={delays} groups={} volume_flush_calls={} volume_write_bytes={}",
            successes as f64 / elapsed,
            samples[samples.len() / 2 - 1] as f64 / 1e6,
            samples[(samples.len() * 99).div_ceil(100) - 1] as f64 / 1e6,
            batches(),
            after.flush_calls - before.flush_calls,
            after.write_completed_bytes - before.write_completed_bytes
        );
        for (name, samples) in ["round_setup", "retried_rtt", "retry_sleep", "final_ack_rtt"]
            .into_iter()
            .zip(&mut phase_samples)
        {
            samples.sort_unstable();
            println!(
                "phase={name} p50_ms={:.3} p99_ms={:.3}",
                samples[samples.len() / 2 - 1] as f64 / 1e6,
                samples[(samples.len() * 99).div_ceil(100) - 1] as f64 / 1e6
            );
        }
        if let (Some(file), Some(start)) = (trace, trace_start) {
            let log = fs::read_to_string(file).unwrap();
            let mut phases = std::collections::BTreeMap::<_, Vec<u128>>::new();
            let mut refusals = std::collections::BTreeMap::<_, (usize, usize)>::new();
            let mut capacity_wakes = [0usize; 2];
            let complete = log
                .get(start..)
                .and_then(|window| window.rsplit_once('\n'))
                .map_or("", |(complete, _)| complete);
            if mixed.is_some() {
                let cuts = complete
                    .lines()
                    .filter(|line| line.starts_with("files_checkpoint "))
                    .count();
                let mut batches = [Vec::<usize>::new(), Vec::new()];
                for line in complete.lines() {
                    let index = if line.starts_with("files_joint_checkpoint ") {
                        0
                    } else if line.starts_with("s3_checkpoint_probe ") && line.contains(" ok=1 ") {
                        1
                    } else {
                        continue;
                    };
                    if let Some(count) = line
                        .split_ascii_whitespace()
                        .find_map(|field| field.strip_prefix("objects="))
                    {
                        batches[index].push(count.parse().unwrap());
                    }
                }
                for (kind, samples) in ["joint", "s3_separate"].into_iter().zip(&batches) {
                    println!(
                        "cut={kind} cuts={} objects={} batch_sizes={samples:?}",
                        samples.len(),
                        samples.iter().sum::<usize>()
                    );
                }
                println!("files_cuts={cuts}");
            }
            for line in complete.lines() {
                let mut fields = line.split_ascii_whitespace();
                let kind = fields.next().unwrap_or("");
                if kind == "files_admission_refusal" {
                    let reason = fields.next().unwrap().strip_prefix("reason=").unwrap();
                    let edits = fields.next().unwrap().strip_prefix("edits=").unwrap();
                    let (groups, writes) = refusals.entry(reason).or_default();
                    *groups += 1;
                    *writes += edits.parse::<usize>().unwrap();
                    continue;
                }
                if !matches!(
                    kind,
                    "files_approval"
                        | "files_checkpoint"
                        | "files_s3_preempt"
                        | "files_capacity_wait"
                ) {
                    continue;
                }
                for (name, value) in fields.filter_map(|field| field.split_once('=')) {
                    if kind == "files_capacity_wait" && name == "ready" {
                        capacity_wakes[value.parse::<usize>().unwrap()] += 1;
                    }
                    if name.ends_with("_ns") {
                        phases
                            .entry((kind, name))
                            .or_default()
                            .push(value.parse().unwrap());
                    }
                }
            }
            for (reason, (groups, writes)) in refusals {
                println!(
                    "files_admission_refusal reason={reason} requests={groups} edits={writes}"
                );
            }
            if capacity_wakes != [0; 2] {
                println!(
                    "files_capacity_wait ready={} timed_out={}",
                    capacity_wakes[1], capacity_wakes[0]
                );
            }
            for ((kind, name), values) in &mut phases {
                values.sort_unstable();
                println!(
                    "server={kind} phase={name} rows={} p50_ms={:.3} p99_ms={:.3}",
                    values.len(),
                    values[(values.len() - 1) / 2] as f64 / 1e6,
                    values[(values.len() * 99).div_ceil(100) - 1] as f64 / 1e6
                );
            }
        }
    }
    write(&[21, 24, 27][..max_blocks], false);
    write(&[22, 25, 28][..max_blocks], false);
    if cross_inode_groups == Some(false) {
        assert_eq!(batches(), 0);
    } else if grouped {
        assert!(batches() > 0, "NFS TCP fixture did not form any group");
    }
    owner.0.kill().unwrap();
    assert!(!owner.0.wait().unwrap().success());
    drop(owner);
    let mut owner = spawn_owner(&config, None);
    let status = wait_ready(&mut owner, &socket);
    assert_eq!(
        read_nfs_range(
            status.nfs.unwrap(),
            0,
            BLOCK_BYTES as u32,
            !grouped || across_inodes
        )
        .1,
        [22; BLOCK_BYTES]
    );
    if across_inodes {
        assert_eq!(
            read_named_nfs_range(status.nfs.unwrap(), "peer", 0, BLOCK_BYTES as u32, true).1,
            [25; BLOCK_BYTES]
        );
    } else if grouped {
        assert_eq!(
            read_nfs_range(
                status.nfs.unwrap(),
                BLOCK_BYTES as u64,
                BLOCK_BYTES as u32,
                max_blocks == 2
            )
            .1,
            [25; BLOCK_BYTES]
        );
    }
    if max_blocks == 3 {
        assert_eq!(
            read_nfs_range(
                status.nfs.unwrap(),
                (2 * BLOCK_BYTES) as u64,
                BLOCK_BYTES as u32,
                true
            )
            .1,
            [28; BLOCK_BYTES]
        );
    }
    let reply = native::control(&socket, &native::ControlRequest::Drain).unwrap();
    assert!(reply.ok, "{:?}", reply.error);
    assert!(owner.0.wait().unwrap().success());
    let pool = pool::Pool::open(&[image], limits).unwrap();
    if let Some((key, hash)) = s3_sentinel {
        let objects = pool.user_objects();
        let object = objects.head_object(model::DatasetId(8), &key).unwrap();
        let mut body = Vec::new();
        objects.get_range(&object, 0, 1 << 20, &mut body).unwrap();
        assert_eq!(body.len(), 1 << 20);
        assert_eq!(model::ChunkId::from_bytes(&body), hash);
    }
    let files = pool.filesystem(dataset, false).unwrap();
    let mut readback = [0; BLOCK_BYTES];
    assert_eq!(files.read(inode, 0, &mut readback).unwrap(), BLOCK_BYTES);
    assert_eq!(readback, [22; BLOCK_BYTES]);
    let snapshot = pool.raw_store().snapshot().unwrap();
    let mut receipt = None;
    pool::roots::visit_live_receipts(&snapshot, &mut |entry| {
        if entry.receipt.dataset_id == dataset
            && entry.receipt.content_hash == model::ChunkId::from_bytes(&readback)
        {
            receipt = Some(entry.receipt);
        }
        Ok(())
    })
    .unwrap();
    drop(snapshot);
    let blob = pool.blob();
    let mut manifest = blob.manifest(&receipt.unwrap()).unwrap();
    let chunk = manifest.next_chunk().unwrap().unwrap();
    assert_eq!(
        manifest.locator(chunk.handle).unwrap().address.device == u32::MAX - 5,
        online
    );
}

fn check_native_daemon_raw_image(provision: bool) {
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
    if provision {
        let mut body = fs::read_to_string(&config).unwrap();
        body.push_str("\n[storage]\njournaled_puts=true\n");
        fs::write(&config, body).unwrap();
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
            .args(["native", "provision-file-journal"])
            .arg(&config)
            .arg("7")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(root.path().join("pool.img.files-journal").is_dir());
    }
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
        principal: String,
    }

    pub(super) struct MixedS3(Idp);

    impl MixedS3 {
        pub(super) fn new() -> Self {
            Self(Idp::new())
        }

        pub(super) fn configure(&self, config: &Path) {
            let mapping = json!({
                "role_arn": "arn:aws:iam::123456789012:role/native",
                "issuer": self.0.issuer,
                "groups_any": ["operators"],
                "enabled": true,
                "policy_json": json!({"Statement": [{
                    "Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::objects/*"
                }]}).to_string()
            });
            fs::write(config.with_file_name("mapping.json"), mapping.to_string()).unwrap();
            let base = fs::read_to_string(config).unwrap().replace(
                "[nfs]",
                &format!("mapping_files=[\"mapping.json\"]\n[auth.oidc]\nissuer={:?}\nclient_id=\"native-console\"\nallowed_algorithms=[\"EdDSA\"]\n[nfs]", self.0.issuer),
            );
            fs::write(config, format!("{base}\n[s3]\nbind=\"127.0.0.1:0\"\nwork_directory=\"transient-s3\"\n[s3.buckets]\nobjects=8\n")).unwrap();
        }

        pub(super) fn start(&self, status: &native::ControlReply) -> MixedWrites {
            let http = reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let credentials = runtime.block_on(sts(&http, status.auth.unwrap(), &self.0.token()));
            let address = status.s3.unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let worker_stop = stop.clone();
            let task = std::thread::spawn(move || {
                runtime.block_on(async {
                    let run = |worker: u64| {
                        let http = &http;
                        let credentials = &credentials;
                        let stop = &worker_stop;
                        async move {
                            let mut samples = Vec::new();
                            let mut failures = std::collections::BTreeMap::new();
                            let mut sentinel = None;
                            let mut state = worker + 1;
                            let mut body = vec![0; 1 << 20];
                            let mut sequence = 0;
                            while !stop.load(Ordering::Acquire) {
                                for word in body.chunks_exact_mut(8) {
                                    state ^= state << 13;
                                    state ^= state >> 7;
                                    state ^= state << 17;
                                    word.copy_from_slice(&state.to_le_bytes());
                                }
                                let key = format!("mixed-{worker}-{sequence}");
                                let path = format!("/objects/{key}");
                                let started = std::time::Instant::now();
                                let reply =
                                    signed(http, address, credentials, "PUT", &path, &body).await;
                                if reply.status().is_success() {
                                    samples.push(started.elapsed());
                                    if sentinel.is_none() {
                                        sentinel = Some((key, model::ChunkId::from_bytes(&body)));
                                    }
                                } else {
                                    *failures.entry(reply.status().as_u16()).or_insert(0) += 1;
                                }
                                sequence += 1;
                            }
                            (samples, failures, sentinel)
                        }
                    };
                    let (first, second) = tokio::join!(run(0), run(1));
                    let (mut samples, mut failures, sentinel) = first;
                    samples.extend(second.0);
                    for (status, count) in second.1 {
                        *failures.entry(status).or_insert(0) += count;
                    }
                    (samples, failures, sentinel.or(second.2))
                })
            });
            MixedWrites { stop, task }
        }
    }

    type MixedSamples = (
        Vec<Duration>,
        std::collections::BTreeMap<u16, usize>,
        Option<(String, model::ChunkId)>,
    );

    pub(super) struct MixedWrites {
        stop: Arc<AtomicBool>,
        task: std::thread::JoinHandle<MixedSamples>,
    }

    impl MixedWrites {
        pub(super) fn finish(self, elapsed: f64) -> (String, model::ChunkId) {
            self.stop.store(true, Ordering::Release);
            let (mut samples, failures, sentinel) = self.task.join().unwrap();
            samples.sort_unstable();
            assert!(
                !samples.is_empty(),
                "no successful S3 requests: {failures:?}"
            );
            let p99 = samples[(samples.len() * 99).div_ceil(100) - 1];
            println!(
                "s3_successes={} s3_success_per_s={:.2} s3_p99_ms={:.3} s3_failures={failures:?}",
                samples.len(),
                samples.len() as f64 / elapsed,
                p99.as_secs_f64() * 1000.0
            );
            sentinel.unwrap()
        }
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
    pub(super) async fn signed(
        client: &reqwest::Client,
        address: SocketAddr,
        credentials: &Credentials,
        method: &str,
        path: &str,
        body: &[u8],
    ) -> reqwest::Response {
        signed_request(client, address, credentials, method, path, body, false).await
    }

    async fn signed_request(
        client: &reqwest::Client,
        address: SocketAddr,
        credentials: &Credentials,
        method: &str,
        path: &str,
        body: &[u8],
        only_missing: bool,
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
        let (condition, condition_name) = if only_missing {
            ("if-none-match:*\n", "if-none-match;")
        } else {
            ("", "")
        };
        let headers = format!(
            "host:{address}\n{condition}x-amz-content-sha256:{payload}\nx-amz-date:{time}\nx-amz-security-token:{}\n",
            credentials.token
        );
        let names =
            format!("host;{condition_name}x-amz-content-sha256;x-amz-date;x-amz-security-token");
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
        let request = client
            .request(
                method.parse::<reqwest::Method>().unwrap(),
                format!("http://{address}{path}"),
            )
            .header("authorization", authorization)
            .header("x-amz-date", time)
            .header("x-amz-content-sha256", payload)
            .header("x-amz-security-token", &credentials.token)
            .body(body.to_vec());
        let request = if only_missing {
            request.header("if-none-match", "*")
        } else {
            request
        };
        request.send().await.unwrap()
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
    fn embedded_s3_ranges_keep_their_acknowledged_data_across_sigkill() {
        check_embedded_s3(EmbeddedS3::Journaled);
    }

    #[test]
    fn embedded_cow_s3_preserves_local_routes_and_recovers_acked_objects() {
        check_embedded_s3(EmbeddedS3::Cow);
    }

    #[test]
    fn embedded_s3_existing_journal_runs_with_its_enable_flag_off() {
        check_embedded_s3(EmbeddedS3::ExistingJournal);
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum EmbeddedS3 {
        Journaled,
        Cow,
        ExistingJournal,
    }

    fn check_embedded_s3(mode: EmbeddedS3) {
        let idp = Idp::new();
        let root = tempfile::tempdir().unwrap();
        let images = ["primary.img", "objects.img"].map(|name| root.path().join(name));
        for (index, image) in images.iter().enumerate() {
            let mut pool =
                pool::Pool::create_image(image, 256 << 20, volume::Limits::default()).unwrap();
            if mode == EmbeddedS3::ExistingJournal && index == 1 {
                pool.enable_object_journal().unwrap();
            }
        }
        fs::write(
            root.path().join("mapping.json"),
            json!({
                "role_arn": "arn:aws:iam::123456789012:role/native",
                "issuer": idp.issuer,
                "groups_any": ["operators"],
                "enabled": true,
                "policy_json": json!({"Statement": [{
                    "Effect": "Allow", "Action": "s3:*",
                    "Resource": ["arn:aws:s3:::objects", "arn:aws:s3:::objects/*"]
                }]}).to_string()
            })
            .to_string(),
        )
        .unwrap();
        let config = root.path().join("native.toml");
        fs::write(
            &config,
            format!(
                r#"devices=["primary.img"]
control_socket="run/native.sock"
max_blocking_workers=4
[storage]
journaled_puts={}
coordinated_io=true
journal_wait_ms=8
[auth]
bind="127.0.0.1:0"
public_origin="http://127.0.0.1"
allow_insecure_loopback=true
mapping_files=["mapping.json"]
[auth.oidc]
issuer={:?}
client_id="native-console"
allowed_algorithms=["EdDSA"]
[s3]
bind="127.0.0.1:0"
work_directory="transient-s3"
[s3.buckets]
objects=7
[object_routing]
epoch=1
[[object_routing.pools]]
shard=1
devices=["objects.img"]
memory_bytes=16777216
[[object_routing.datasets]]
dataset=7
[[object_routing.datasets.ranges]]
start=""
shard=0
[[object_routing.datasets.ranges]]
start="m"
shard=1
"#,
                mode == EmbeddedS3::Journaled,
                idp.issuer,
            ),
        )
        .unwrap();
        let socket = root.path().join("run/native.sock");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let body = [vec![29; 1 << 20], vec![167; 1 << 20]];
        let keys = ["alpha", "omega"];
        if mode == EmbeddedS3::ExistingJournal {
            let invalid = root.path().join("no-checkpoint-worker.toml");
            let without_slot = fs::read_to_string(&config)
                .unwrap()
                .replace("max_blocking_workers=4", "max_blocking_workers=2");
            fs::write(&invalid, without_slot).unwrap();
            assert_owner_start_rejected(
                &invalid,
                "Native journals need one blocking slot for checkpoint progress",
            );
        }
        let mut owner = spawn_owner(&config, None);
        let status = wait_ready(&mut owner, &socket);
        let metrics = || {
            native::control(
                &socket,
                &native::ControlRequest::CommitMetrics {
                    phase: Default::default(),
                },
            )
            .unwrap()
            .commit_metrics
            .unwrap()
        };
        let commits_before = metrics().object_stores[&1].commits;
        runtime.block_on(async {
            let http = reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let credentials = sts(&http, status.auth.unwrap(), &idp.token()).await;
            for (key, value) in keys.iter().zip(&body) {
                let path = format!("/objects/{key}");
                let reply = signed_request(
                    &http,
                    status.s3.unwrap(),
                    &credentials,
                    "PUT",
                    &path,
                    value,
                    true,
                )
                .await;
                let code = reply.status();
                assert_eq!(code, 200, "{}", reply.text().await.unwrap());
            }
        });
        if mode == EmbeddedS3::ExistingJournal {
            let deadline = std::time::Instant::now() + Duration::from_secs(3);
            while metrics().object_stores[&1].commits == commits_before {
                assert!(
                    std::time::Instant::now() < deadline,
                    "embedded journal stopped projecting"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
        let metrics = metrics();
        assert_eq!(
            metrics.coordination.unwrap()["memory"]["limit_bytes"],
            16 << 20
        );
        assert_eq!(metrics.object_stores[&1].memory_limit_bytes, 16 << 20);
        owner.0.kill().unwrap();
        assert!(!owner.0.wait().unwrap().success());
        drop(owner);

        let original = fs::read_to_string(&config).unwrap();
        let stale = root.path().join("stale.toml");
        let unassigned = original.split_once("[object_routing]").unwrap().0;
        for rejected in [
            original.replace("epoch=1", "epoch=2"),
            original.replace("start=\"m\"", "start=\"n\""),
            unassigned.to_owned(),
            unassigned.replace("primary.img", "objects.img"),
        ] {
            fs::write(&stale, rejected).unwrap();
            assert_owner_start_rejected(&stale, "object owner binding");
        }
        let mut owner = spawn_owner(&config, None);
        let status = wait_ready(&mut owner, &socket);
        runtime.block_on(async {
            let http = reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap();
            let credentials = sts(&http, status.auth.unwrap(), &idp.token()).await;
            for (key, value) in keys.iter().zip(&body) {
                let path = format!("/objects/{key}");
                let reply =
                    signed(&http, status.s3.unwrap(), &credentials, "GET", &path, b"").await;
                assert_eq!(reply.status(), 200);
                assert_eq!(&reply.bytes().await.unwrap()[..], value);
            }
            let list = signed(
                &http,
                status.s3.unwrap(),
                &credentials,
                "GET",
                "/objects?list-type=2",
                b"",
            )
            .await;
            assert_eq!(list.status(), 200);
            let xml = list.text().await.unwrap();
            assert_eq!(xml.matches("<Key>").count(), 2);
            assert!(xml.find("<Key>alpha</Key>").unwrap() < xml.find("<Key>omega</Key>").unwrap());
            let conflict = signed_request(
                &http,
                status.s3.unwrap(),
                &credentials,
                "PUT",
                "/objects/omega",
                b"",
                true,
            )
            .await;
            assert_eq!(conflict.status(), 412);
        });
        let reply = native::control(&socket, &native::ControlRequest::Drain).unwrap();
        assert!(reply.ok, "{:?}", reply.error);
        assert!(owner.0.wait().unwrap().success());
        for (index, image) in images.into_iter().enumerate() {
            let pool = pool::Pool::open(&[image], volume::Limits::default()).unwrap();
            assert_eq!(
                pool.has_object_journal(),
                mode == EmbeddedS3::Journaled
                    || (index == 1 && mode == EmbeddedS3::ExistingJournal)
            );
            let objects = pool.user_objects();
            let expected = objects
                .head_object(model::DatasetId(7), keys[index])
                .unwrap();
            let mut bytes = Vec::new();
            objects
                .get_range(&expected, 0, expected.size, &mut bytes)
                .unwrap();
            assert_eq!(bytes, body[index]);
            assert!(matches!(
                objects.head_object(model::DatasetId(7), keys[1 - index]),
                Err(model::Error::NotFound)
            ));
        }
    }

    #[test]
    fn native_oidc_sts_sigv4_shared_nfs_and_planned_stateful_handoff() {
        check_shared_nfs_handoff(false);
    }

    #[test]
    fn embedded_files_share_s3_and_nfs_and_keep_planned_handoff() {
        check_shared_nfs_handoff(true);
    }

    fn check_shared_nfs_handoff(embedded: bool) {
        use contracts::ObjectService;
        use nfs_v4::{ArgOp, LockOwner4, LockType4, Locker4, ResOpData};
        let idp = Idp::new();
        let root = tempfile::tempdir().unwrap();
        let image = root.path().join("pool.img");
        drop(pool::Pool::create_image(&image, 512 << 20, volume::Limits::default()).unwrap());
        fs::write(root.path().join("mapping.json"),json!({"role_arn":"arn:aws:iam::123456789012:role/native","issuer":idp.issuer,"groups_any":["operators"],"enabled":true,"console_admin":true,"policy_json":json!({"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":["arn:aws:s3:::shared","arn:aws:s3:::shared/*","arn:aws:s3:::objects/*"]},{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*"}]}).to_string()}).to_string()).unwrap();
        let config = root.path().join("native.toml");
        let socket = root.path().join("run/native.sock");
        fs::write(&config,format!("devices=[\"pool.img\"]\ncontrol_socket=\"run/native.sock\"\ndrain_timeout_seconds=15\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1:33333\"\nallow_insecure_loopback=true\nmapping_files=[\"mapping.json\"]\n[auth.oidc]\nissuer={:?}\nclient_id=\"native-console\"\nallowed_algorithms=[\"EdDSA\"]\n[s3]\nbind=\"127.0.0.1:0\"\nwork_directory=\"transient-s3\"\nmax_object_bytes=1048576\nmax_spool_bytes=4194304\nrequest_timeout_seconds=2\n[s3.buckets]\nshared=7\nobjects=8\n[nfs]\nbind=\"127.0.0.1:0\"\ndataset=7\nlease_seconds=30\nroot_squash=true\n",idp.issuer)).unwrap();
        let files_image = if embedded {
            let files_image = root.path().join("files.img");
            drop(
                pool::Pool::create_image(&files_image, 512 << 20, volume::Limits::default())
                    .unwrap(),
            );
            let mut settings = fs::read_to_string(&config).unwrap();
            settings.push_str("create=true\n[nfs.pool]\ndevices=[\"files.img\"]\nmemory_bytes=16777216\n[storage]\ncoordinated_io=true\n");
            fs::write(&config, settings).unwrap();
            let mut enrolling = spawn_owner(&config, None);
            wait_ready(&mut enrolling, &socket);
            let drain = native::control(&socket, &native::ControlRequest::Drain).unwrap();
            assert!(drain.ok, "{:?}", drain.error);
            assert!(enrolling.0.wait().unwrap().success());
            files_image
        } else {
            image.clone()
        };
        let pool = pool::Pool::open(&[files_image], volume::Limits::default()).unwrap();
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
        let mut owner = spawn_owner(&config, None);
        let status = wait_ready(&mut owner, &socket);
        if embedded {
            let metrics = native::control(
                &socket,
                &native::ControlRequest::CommitMetrics {
                    phase: Default::default(),
                },
            )
            .unwrap()
            .commit_metrics
            .unwrap();
            let primary = metrics.coordination.unwrap();
            let files = metrics.nfs_store.unwrap().coordination.unwrap();
            assert_ne!(primary["pool_id"], files["pool_id"]);
            assert_eq!(files["memory"]["limit_bytes"], 16 << 20);
            assert_eq!(primary["node"]["max_requests"], 4);
            assert!(files["node"].is_null());
        }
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
        if embedded {
            let primary = pool::Pool::open(&[image], volume::Limits::default()).unwrap();
            assert!(!primary.contains_filesystem(model::DatasetId(7)).unwrap());
            drop(primary);
            let result = std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
                .args(["native", "provision-file-journal"])
                .arg(&config)
                .arg("7")
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert!(root.path().join("files.img.files-journal").is_dir());
            assert!(!root.path().join("pool.img.files-journal").exists());
            let old = fs::read_to_string(&config).unwrap();
            let without_owner = root.path().join("without-owner.toml");
            fs::write(&without_owner, old.split("[nfs.pool]").next().unwrap()).unwrap();
            assert_owner_start_rejected(&without_owner, "the configured Files Pool is missing");
        }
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
fn reinstall_reconnects_only_the_pinned_pool_and_preserves_both_images() {
    let dir = tempfile::tempdir().unwrap();
    let base = dir.path().canonicalize().unwrap();
    let original = base.join("pool.img");
    let relocated = base.join("relocated.img");
    let config = base.join("native.toml");
    let socket = base.join("run/native.sock");
    let capacity = 16 << 20;
    let formatted = |path: &Path, value: &[u8]| {
        let pool = pool::Pool::create_image(path, capacity, volume::Limits::default()).unwrap();
        pool.raw_store()
            .transaction(|tx| tx.put(b"retained", value))
            .unwrap();
        pool.id()
    };
    let group = formatted(&original, b"original acknowledged data");
    let group = group.iter().map(|b| format!("{b:02x}")).collect::<String>();
    fs::write(
        &config,
        format!(
            "devices=[\"pool.img\"]\nexpected_pool_id=\"{group}\"\ncontrol_socket=\"run/native.sock\"\n[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1\"\nallow_insecure_loopback=true\n[console]\njoin_candidates=[\"relocated.img\"]\n"
        ),
    )
    .unwrap();
    let start_and_drain = || {
        let mut owner = spawn_owner(&config, None);
        assert_eq!(wait_ready(&mut owner, &socket).group, group);
        assert!(
            native::control(&socket, &native::ControlRequest::Drain)
                .unwrap()
                .ok
        );
        assert!(owner.0.wait().unwrap().success());
    };
    start_and_drain();
    fs::rename(&original, &relocated).unwrap();
    let foreign_id = formatted(&original, b"another Pool's acknowledged data");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_gamja"))
        .args(["native", "inspect-devices"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let inventory: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(inventory["pool_id"], group);
    assert_eq!(
        inventory["resolved_members"][0],
        relocated.to_str().unwrap()
    );
    assert_eq!(inventory["candidates"][0]["state"], "foreign_pool");
    assert_eq!(inventory["candidates"][1]["state"], "matching_member");
    start_and_drain();
    for (path, expected) in [
        (relocated, b"original acknowledged data".as_slice()),
        (original, b"another Pool's acknowledged data".as_slice()),
    ] {
        let pool = pool::Pool::open(&[path], volume::Limits::default()).unwrap();
        assert_eq!(
            pool.raw_store()
                .get(b"retained")
                .unwrap()
                .unwrap()
                .as_slice(),
            expected
        );
        if expected.starts_with(b"another") {
            assert_eq!(pool.id(), foreign_id);
        }
    }
}

#[test]
fn interrupted_replacement_resumes_from_raw_intent_without_private_journal() {
    use contracts::ObjectService;
    for event in [2, 4, 11] {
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
