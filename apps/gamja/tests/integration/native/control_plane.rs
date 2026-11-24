use super::{
    Owner, assert_owner_start_rejected, external_identity, native, spawn_owner, wait_ready,
};
use contracts::ObjectService;
use serde_json::json;
use std::{
    env, fs,
    net::{SocketAddr, TcpListener},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use transport::control::{Client, Placement, Request};

const AUTH: &str = "[auth]\nbind=\"127.0.0.1:0\"\npublic_origin=\"http://127.0.0.1\"\nallow_insecure_loopback=true\n";

fn address() -> SocketAddr {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn image(path: &Path) -> [u8; 16] {
    pool::Pool::create_image(path, 64 << 20, volume::Limits::default())
        .unwrap()
        .id()
}

fn kill(owner: &mut Owner) {
    owner.0.kill().unwrap();
    assert!(!owner.0.wait().unwrap().success());
}

// Run the production authority in a child so the test can kill it independently.
#[test]
#[ignore = "child entry point for the control outage test"]
fn serve_authority() {
    let args = [
        "serve".into(),
        env::var_os("GAMJA_TEST_AUTHORITY_CONFIG").expect("test authority configuration"),
    ];
    ::gamja_controller::run(&args).unwrap();
}

#[test]
fn control_outage_preserves_s3_and_reserved_range_activation_survives_restart() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    let gateway_path = dir.join("gateway.img");
    let gateway_pool = image(&gateway_path);
    {
        let pool = pool::Pool::open(&[gateway_path], volume::Limits::default()).unwrap();
        let files = pool.filesystem(model::DatasetId(24), true).unwrap();
        let inode = files
            .create_node(
                files.root(),
                "persistent",
                filesystem::model::Kind::File,
                &filesystem::model::SetAttributes {
                    uid: Some(1000),
                    gid: Some(1000),
                    mode: Some(0o600),
                    ..Default::default()
                },
                None,
            )
            .unwrap();
        files.write(inode, 0, b"before").unwrap();
    }
    image(&dir.join("first.img"));
    let new_pool = image(&dir.join("second.img"));
    let authority = address();
    let first = address();
    let new_owner = address();
    let peer_token = "s".repeat(32);
    let admin_token = "a".repeat(32);
    let api_token = "c".repeat(32);
    fs::write(dir.join("peer.token"), &peer_token).unwrap();
    fs::write(dir.join("admin.token"), &admin_token).unwrap();
    fs::write(dir.join("control.token"), &api_token).unwrap();

    let client_path = dir.join("client.json");
    let server_path = dir.join("server.json");
    let client_config = json!({"address":authority, "token_file":dir.join("control.token")});
    fs::write(&client_path, client_config.to_string()).unwrap();
    fs::write(
        &server_path,
        json!({
            "bind":authority, "state":dir.join("topology.img"),
            "token_file":dir.join("control.token"), "admin_token_file":dir.join("admin.token"),
        })
        .to_string(),
    )
    .unwrap();
    let client = Client::load(&client_path).unwrap();
    let start_control = || {
        let mut control = Owner(
            Command::new(env::current_exe().unwrap())
                .args([
                    "--exact",
                    "native_daemon_config::control_plane::serve_authority",
                    "--ignored",
                    "--nocapture",
                ])
                .env("GAMJA_TEST_AUTHORITY_CONFIG", &server_path)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        while client.call(&Request::Probe).is_err() {
            assert!(Instant::now() < deadline && control.0.try_wait().unwrap().is_none());
            std::thread::sleep(Duration::from_millis(20));
        }
        control
    };
    let mut control = start_control();

    let write_owner = |name: &str, address: SocketAddr, start: &str, end: &str| {
        let config = dir.join(format!("{name}.toml"));
        fs::write(&config, format!(
            "devices=[\"{name}.img\"]\ncontrol_socket=\"run/{name}.sock\"\n{AUTH}\n[object_routing]\nepoch=1\n[object_routing.owner]\nbind=\"{address}\"\ntoken_file=\"peer.token\"\ndataset=23\nstart={start:?}\n{end}"
        )).unwrap();
        config
    };
    let first_config = write_owner("first", first, "", "end=\"m\"\n");
    let second_config = write_owner("second", new_owner, "m", "");
    let mut first_process = spawn_owner(&first_config, None);
    wait_ready(&mut first_process, &dir.join("run/first.sock"));

    let idp = external_identity::Idp::new();
    let gateway = dir.join("gateway.toml");
    let socket = dir.join("run/gateway.sock");
    fs::write(dir.join("mapping.json"), json!({
        "role_arn":"arn:aws:iam::123456789012:role/native",
        "issuer":idp.issuer,
        "groups_any":["operators"], "enabled":true,
        "policy_json":json!({"Statement":[{"Effect":"Allow","Action":"s3:*","Resource":["arn:aws:s3:::distributed","arn:aws:s3:::distributed/*"]}]}).to_string()
    }).to_string()).unwrap();
    let boot = format!(
        r#"devices=["gateway.img"]
control_socket="run/gateway.sock"
control_plane="client.json"
{AUTH}
mapping_files=["mapping.json"]
[auth.oidc]
issuer={:?}
client_id="native-console"
allowed_algorithms=["EdDSA"]
[s3]
bind="127.0.0.1:0"
work_directory="s3-work"
[s3.buckets]
distributed=23
[nfs]
bind="127.0.0.1:0"
dataset=24
[object_routing]
epoch=1
[[object_routing.datasets]]
dataset=23
[[object_routing.datasets.ranges]]
start=""
shard=0
address="{first}"
token_file="peer.token"
[[object_routing.datasets.ranges]]
start="m"
shard=1
reserved=true
"#,
        idp.issuer
    );
    fs::write(&gateway, &boot).unwrap();
    let candidate = dir.join("candidate.toml");
    fs::write(
        &candidate,
        boot.replace(
            "reserved=true",
            &format!("address=\"{new_owner}\"\ntoken_file=\"peer.token\""),
        ),
    )
    .unwrap();
    let placement_file = dir.join("placement.json");
    let placement = json!({
        "gateway_pool":gateway_pool, "shard":1,
        "owner":{"pool":new_pool,"address":new_owner,"epoch":1,"dataset":23,"start":"m","end":null},
    });
    fs::write(&placement_file, placement.to_string()).unwrap();
    let approved = || serde_json::from_value::<Placement>(placement.clone()).unwrap();
    let register = |admin| Request::Register {
        owner: approved().owner,
        admin,
    };
    let place = || Request::Place {
        placement: approved(),
        admin: admin_token.clone(),
    };

    let mut frontend = spawn_owner(&gateway, None);
    let initial = wait_ready(&mut frontend, &socket);
    let gateway_pid = frontend.0.id();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let credentials = |status: &native::ControlReply| {
        rt.block_on(external_identity::sts(
            &http,
            status.auth.unwrap(),
            &idp.token(),
        ))
    };
    let auth = credentials(&initial);
    let s3 = |status: &native::ControlReply,
              auth: &external_identity::Credentials,
              method: &str,
              path: &str,
              payload: &[u8]| {
        rt.block_on(external_identity::signed(
            &http,
            status.s3.unwrap(),
            auth,
            method,
            path,
            payload,
        ))
    };
    let put = |path: &str, payload: &[u8]| s3(&initial, &auth, "PUT", path, payload).status();
    let apply = || {
        native::control(
            &socket,
            &native::ControlRequest::ActivateObjectRange {
                candidate: candidate.clone(),
                placement: placement_file.clone(),
            },
        )
        .unwrap()
    };

    assert!(put("/distributed/apple", b"approved before outage").is_success());
    assert_eq!(put("/distributed/zebra", b"reject"), 503);
    assert!(client.call(&place()).is_err());
    assert!(client.call(&register(api_token.clone())).is_err());
    assert!(!apply().ok);
    kill(&mut control);
    let mut second_process = spawn_owner(&second_config, None);
    wait_ready(&mut second_process, &dir.join("run/second.sock"));
    assert!(client.call(&register(admin_token.clone())).is_err());
    assert!(client.call(&place()).is_err());
    assert!(!apply().ok);
    assert_eq!(put("/distributed/zebra", b"still rejected"), 503);
    assert!(put("/distributed/apricot", b"approved during outage").is_success());
    assert_eq!(
        rt.block_on(s3(&initial, &auth, "GET", "/distributed/apple", b"").bytes())
            .unwrap(),
        b"approved before outage".as_slice()
    );

    let nfs_addr = initial.nfs.unwrap();
    let (handle, before) = super::read_nfs(nfs_addr);
    assert_eq!(before, b"before");
    let mut operations = nfs::wire::Encoder::default();
    operations.u32(22);
    operations.opaque(&handle);
    operations.u32(38);
    operations.fixed(&[0; 16]);
    operations.u64(0);
    operations.u32(2);
    operations.opaque(b"during");
    let reply = super::nfs_call(nfs_addr, &operations.bytes, 2);
    let mut decoded = nfs::wire::Decoder::new(&reply);
    assert_eq!(decoded.u32().unwrap(), 0);
    decoded.opaque(1024).unwrap();
    assert_eq!(decoded.u32().unwrap(), 2);
    assert_eq!((decoded.u32().unwrap(), decoded.u32().unwrap()), (22, 0));
    assert_eq!((decoded.u32().unwrap(), decoded.u32().unwrap()), (38, 0));
    assert_eq!((decoded.u32().unwrap(), decoded.u32().unwrap()), (6, 2));

    let mut control = start_control();
    let owner_file = dir.join("owner.json");
    fs::write(&owner_file, serde_json::to_vec(&approved().owner).unwrap()).unwrap();
    let submit = |action: &str, record: &Path| {
        ::gamja_controller::run(&[
            action.into(),
            client_path.clone().into_os_string(),
            record.as_os_str().to_owned(),
            dir.join("admin.token").into_os_string(),
        ])
        .unwrap();
    };
    submit("register", &owner_file);
    let rejected = apply();
    assert!(
        !rejected.ok
            && rejected
                .error
                .unwrap()
                .contains("no matching approved placement")
    );
    submit("place", &placement_file);
    kill(&mut control);
    assert!(!apply().ok);
    let mut control = start_control();
    let published = apply();
    assert!(published.ok, "{:?}", published.error);
    assert_eq!(frontend.0.id(), gateway_pid);
    assert!(put("/distributed/zebra", b"approved on new owner").is_success());
    assert!(
        apply().ok,
        "publication retry must succeed with an occupied target"
    );
    let listing = s3(&initial, &auth, "GET", "/distributed?list-type=2", b"");
    assert_eq!(listing.status(), 200);
    let listing = rt.block_on(listing.text()).unwrap();
    assert!(listing.contains("<Key>apple</Key>") && listing.contains("<Key>zebra</Key>"));
    let remote = transport::ObjectClient::with_config(
        transport::ClientConfig::new(new_owner, peer_token),
        1,
    )
    .unwrap();
    assert_eq!(
        remote
            .head_object(model::DatasetId(23), "zebra")
            .unwrap()
            .size,
        21
    );
    assert!(remote.head_object(model::DatasetId(23), "apple").is_err());
    kill(&mut control);
    kill(&mut frontend);
    kill(&mut second_process);
    assert_owner_start_rejected(&candidate, "managed gateway bootstrap routes changed");
    let mut second_process = spawn_owner(&second_config, None);
    wait_ready(&mut second_process, &dir.join("run/second.sock"));
    let mut frontend = spawn_owner(&gateway, None);
    let restarted = wait_ready(&mut frontend, &socket);
    assert_eq!(super::read_nfs(restarted.nfs.unwrap()).1, b"during");
    let auth = credentials(&restarted);
    for (key, expected) in [
        ("apple", b"approved before outage".as_slice()),
        ("apricot", b"approved during outage".as_slice()),
        ("zebra", b"approved on new owner".as_slice()),
    ] {
        let path = format!("/distributed/{key}");
        let read = s3(&restarted, &auth, "GET", &path, b"");
        assert_eq!(read.status(), 200);
        assert_eq!(rt.block_on(read.bytes()).unwrap(), expected);
    }
}
