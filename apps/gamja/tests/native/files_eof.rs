use super::{
    Path, external_identity, fs, native, nfs_call, nfs_reply, nfs_request, read_nfs_range,
    spawn_owner, wait_ready,
};
use filesystem::{
    BLOCK_BYTES,
    model::{Kind, SetAttributes},
};
use nfs::wire::{Decoder, Encoder};
use std::{
    io::Read,
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

fn read_attrs(address: SocketAddr, handle: &[u8]) -> (u64, u64) {
    let bits = (1 << 3) | (1 << 4); // change, size
    let mut ops = Encoder::default();
    ops.u32(22);
    ops.opaque(handle);
    ops.u32(9);
    ops.bitmap(bits);
    let response = nfs_call(address, &ops.bytes, 2);
    let mut decoder = Decoder::new(&response);
    assert_eq!(decoder.u32().unwrap(), 0);
    decoder.opaque(1024).unwrap();
    assert_eq!(decoder.u32().unwrap(), 2);
    assert_eq!((decoder.u32().unwrap(), decoder.u32().unwrap()), (22, 0));
    assert_eq!((decoder.u32().unwrap(), decoder.u32().unwrap()), (9, 0));
    assert_eq!(decoder.bitmap().unwrap(), bits);
    let mut attrs = Decoder::new(decoder.opaque(16).unwrap());
    let (change, size) = (attrs.u64().unwrap(), attrs.u64().unwrap());
    attrs.finish().unwrap();
    decoder.finish().unwrap();
    (change, size)
}

fn send_write(address: SocketAddr, xid: u32, record: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    nfs::rpc::write_record(&mut stream, record).unwrap();
    let response = nfs_reply(&mut stream, xid);
    let mut decoder = Decoder::new(&response);
    assert_eq!(decoder.u32().unwrap(), 0);
    decoder.opaque(1024).unwrap();
    assert_eq!(decoder.u32().unwrap(), 2);
    assert_eq!((decoder.u32().unwrap(), decoder.u32().unwrap()), (22, 0));
    assert_eq!((decoder.u32().unwrap(), decoder.u32().unwrap()), (38, 0));
    assert_eq!(decoder.u32().unwrap(), BLOCK_BYTES as u32);
    assert_eq!(decoder.u32().unwrap(), 2); // FILE_SYNC4
    decoder.fixed(8).unwrap();
    decoder.finish().unwrap();
    response
}

fn raw_generation(image: &Path) -> u64 {
    let mut bytes = [0; volume::PAGE_BYTES];
    fs::File::open(image)
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    let header = volume::format::DeviceHeader::decode(&bytes).unwrap();
    volume::device::Group::inspect_authoritative_root(image, &header)
        .unwrap()
        .generation
}

fn test_visible(
    runtime: &tokio::runtime::Runtime,
    http: &reqwest::Client,
    status: &native::ControlReply,
    credentials: &external_identity::Credentials,
    expected: &[u8],
) -> (Vec<u8>, u64, String) {
    let address = status.nfs.unwrap();
    let (handle, actual) = read_nfs_range(address, 0, BLOCK_BYTES as u32, true);
    assert_eq!(actual, expected);
    let (change, size) = read_attrs(address, &handle);
    assert_eq!(size, expected.len() as u64);
    let etag = runtime.block_on(async {
        let address = status.s3.unwrap();
        let head = external_identity::signed(
            http,
            address,
            credentials,
            "HEAD",
            "/shared/persistent",
            b"",
        )
        .await;
        assert_eq!(head.status(), 200);
        assert_eq!(
            head.headers()["content-length"]
                .to_str()
                .unwrap()
                .parse::<usize>()
                .unwrap(),
            expected.len()
        );
        let etag = head.headers()["etag"].to_str().unwrap().to_owned();
        let get =
            external_identity::signed(http, address, credentials, "GET", "/shared/persistent", b"")
                .await;
        assert_eq!(get.status(), 200);
        assert_eq!(get.headers()["etag"], etag.as_str());
        assert_eq!(get.bytes().await.unwrap().as_ref(), expected);
        etag
    });
    (handle, change, etag)
}

fn assert_crash_window(checkpointed: bool) -> bool {
    let root = tempfile::tempdir().unwrap();
    let image = root.path().join("pool.img");
    let dataset = model::DatasetId(7);
    let limits = volume::Limits::default();
    let pool = pool::Pool::create_image(&image, 128 << 20, limits.clone()).unwrap();
    let files = pool.filesystem(dataset, true).unwrap();
    let inode = files
        .create_node(
            1,
            "persistent",
            Kind::File,
            &SetAttributes {
                uid: Some(1000),
                gid: Some(1000),
                mode: Some(0o600),
                ..Default::default()
            },
            None,
        )
        .unwrap();
    let seed = files
        .create_node(1, "bootstrap", Kind::File, &SetAttributes::default(), None)
        .unwrap();
    files.write(seed, 0, &[2; BLOCK_BYTES]).unwrap();
    assert_eq!(files.getattr(inode).unwrap().size, 0);
    drop((files, pool));

    let idp = external_identity::Idp::new();
    fs::write(root.path().join("mapping.json"), serde_json::json!({
        "role_arn": "arn:aws:iam::123456789012:role/native",
        "issuer": idp.issuer,
        "groups_any": ["operators"], "enabled": true,
        "policy_json": serde_json::json!({"Statement": [{"Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::shared/*"}]}).to_string()
    }).to_string()).unwrap();
    let config = root.path().join("owner.toml");
    let socket = root.path().join("run/native.sock");
    fs::write(
        &config,
        format!(
            r#"devices = ["pool.img"]
control_socket = "run/native.sock"
[auth]
bind = "127.0.0.1:0"
public_origin = "http://127.0.0.1:33333"
allow_insecure_loopback = true
bootstrap_admin_password_env = "GAMJA_NATIVE_ADMIN_PASSWORD"
mapping_files = ["mapping.json"]
[auth.oidc]
issuer = {:?}
client_id = "native-console"
allowed_algorithms = ["EdDSA"]
[s3]
bind = "127.0.0.1:0"
work_directory = "spool"
[s3.buckets]
shared = 7
[nfs]
bind = "127.0.0.1:0"
dataset = 7
[storage]
journaled_file_writes = true
"#,
            idp.issuer
        ),
    )
    .unwrap();
    pool::Pool::provision_files_journal(std::slice::from_ref(&image), limits.clone(), dataset)
        .unwrap();
    pool::Pool::approve_files_overwrite(
        std::slice::from_ref(&image),
        limits.clone(),
        seed,
        0,
        &[3; BLOCK_BYTES],
    )
    .unwrap();

    let mut owner = spawn_owner(&config, None);
    let status = wait_ready(&mut owner, &socket);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let credentials = runtime.block_on(external_identity::sts(
        &http,
        status.auth.unwrap(),
        &idp.token(),
    ));
    let (handle, old_change, old_etag) = test_visible(&runtime, &http, &status, &credentials, &[]);
    let address = status.nfs.unwrap();
    let mut payload = [0; BLOCK_BYTES];
    let mut bits = 0xB734_CCEB_88FE_C012u64;
    for byte in &mut payload {
        bits ^= bits << 13;
        bits ^= bits >> 7;
        bits ^= bits << 17;
        *byte = bits as u8;
    }
    let mut ops = Encoder::default();
    ops.u32(22);
    ops.opaque(&handle);
    ops.u32(38);
    ops.fixed(&[0; 16]);
    ops.u64(0);
    ops.u32(2);
    ops.opaque(&payload);
    let (xid, packet) = nfs_request(&ops.bytes, 2);
    let baseline = native::control(&socket, &native::ControlRequest::Status)
        .unwrap()
        .generation;
    let ack = send_write(address, xid, &packet);
    if checkpointed {
        let (_, change, etag) = test_visible(&runtime, &http, &status, &credentials, &payload);
        assert_eq!(change, old_change + 1);
        assert_ne!(etag, old_etag);
        assert_eq!(send_write(address, xid, &packet), ack);
        assert_eq!(read_attrs(address, &handle), (change, BLOCK_BYTES as u64));
        let until = Instant::now() + Duration::from_secs(5);
        while native::control(&socket, &native::ControlRequest::Status)
            .unwrap()
            .generation
            == baseline
        {
            assert!(
                Instant::now() < until,
                "accepted EOF append was never checkpointed"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }
    owner.0.kill().unwrap();
    assert!(!owner.0.wait().unwrap().success());
    let durable_generation = raw_generation(&image);
    assert!(
        durable_generation >= baseline,
        "the raw root predates initial visibility"
    );
    let advanced = durable_generation != baseline;
    if checkpointed {
        assert!(
            advanced,
            "the acknowledged write must have reached a COW root"
        );
    }

    let mut owner = spawn_owner(&config, None);
    let recovered = wait_ready(&mut owner, &socket);
    let credentials = runtime.block_on(external_identity::sts(
        &http,
        recovered.auth.unwrap(),
        &idp.token(),
    ));
    let (current_handle, change, etag) =
        test_visible(&runtime, &http, &recovered, &credentials, &payload);
    assert_eq!(change, old_change + 1);
    assert_ne!(etag, old_etag);
    assert_eq!(current_handle, handle);
    // An unplanned restart may lose the volatile replay cache. This old RPC is
    // still a WRITE to offset zero, so accepting it cannot grow the file again.
    send_write(recovered.nfs.unwrap(), xid, &packet);
    test_visible(&runtime, &http, &recovered, &credentials, &payload);
    assert!(
        native::control(&socket, &native::ControlRequest::Drain)
            .unwrap()
            .ok
    );
    assert!(owner.0.wait().unwrap().success());
    let pool = pool::Pool::open(&[image], limits).unwrap();
    let view = pool.raw_store().snapshot().unwrap();
    let mut receipt = None;
    pool::roots::visit_live_receipts(&view, &mut |entry| {
        if entry.receipt.dataset_id == dataset
            && entry.receipt.content_hash == model::ChunkId::from_bytes(&payload)
        {
            receipt = Some(entry.receipt);
        }
        Ok(())
    })
    .unwrap();
    drop(view);
    let blob = pool.blob();
    let mut manifest = blob.manifest(&receipt.unwrap()).unwrap();
    let chunk = manifest.next_chunk().unwrap().unwrap();
    assert_eq!(
        manifest.locator(chunk.handle).unwrap().address.device,
        u32::MAX - 5
    );
    advanced == checkpointed
}

#[test]
fn native_files_journal_eof_file_sync_and_shared_reads_survive_both_crash_windows() {
    // The running checkpointer is unmodified. Accept an early sample only when
    // an inspection before replay proves the ACK did not reach the COW root.
    assert!(
        (0..4).any(|_| assert_crash_window(false)),
        "could not capture a pre-checkpoint ACK"
    );
    assert!(assert_crash_window(true));
}
