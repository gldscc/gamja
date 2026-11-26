use contracts::{
    block::{
        Access, Attachment, BlockAdmin, BlockImport, BlockOwner, Relocation, RelocationChange,
        RelocationImport, SECTOR_BYTES, VolumeId,
    },
    routing::{OwnerEpoch, ShardId},
};
use model::{Error, Result};
use pool::{Pool, block::NativeBlockShard};
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};
use transport::{
    AuthMode, BlockAdminClient, BlockAdminPeer, BlockClient, ClientConfig, ServerConfig,
    peer_writer_identity, start_block_tls,
};

const TOKEN: &str = "authorization-token-for-block-import-tests";
const SHARD: ShardId = ShardId(7);
const VOLUME: VolumeId = VolumeId([8; 16]);

#[test]
fn cow_relocation_uses_a_separate_authenticated_owner_and_resumes_after_disconnect() -> Result<()> {
    let fixture = tempfile::tempdir()?;
    let path = fixture.path();
    fs::copy(std::env::current_exe()?, path.join("owner-test"))?;
    certificates(path)?;
    let certificate = fs::read(path.join("writer.crt"))?;
    let writer = peer_writer_identity(&certificate)?;
    let admin_certificate = fs::read(path.join("admin.crt"))?;
    let ca = fs::read(path.join("ca.crt"))?;
    let admin_key = fs::read(path.join("admin.key"))?;
    let writer_key = fs::read(path.join("writer.key"))?;
    let access = Access {
        volume: VOLUME,
        shard: SHARD,
        owner_epoch: OwnerEpoch(11),
        attachment: Attachment {
            generation: 2,
            writer,
        },
    };
    let next = Access {
        owner_epoch: OwnerEpoch(12),
        attachment: Attachment {
            generation: 3,
            writer,
        },
        ..access
    };
    let source_pool = Pool::create_image(path.join("source"), 64 << 20, volume::Limits::default())?;
    let target_id =
        Pool::create_image(path.join("target"), 64 << 20, volume::Limits::default())?.id();
    let source = NativeBlockShard::new(source_pool.raw_store(), SHARD);
    source.create_volume(VOLUME, access.owner_epoch, 32 * SECTOR_BYTES as u64)?;
    source.attach(VOLUME, access.owner_epoch, access.attachment)?;
    source.write_and_flush(access, 0, &[7; 2 * SECTOR_BYTES])?;

    let mut target = Target::start(path)?;
    let import_client = |address| {
        BlockAdminClient::with_tls(
            ClientConfig::new(address, TOKEN),
            SHARD,
            target_id,
            &ca,
            &admin_certificate,
            &admin_key,
        )
    };
    let admin = import_client(target.address)?;
    let import = RelocationImport {
        volume: VOLUME,
        epoch: next.owner_epoch,
        source_pool: source_pool.id(),
        bytes: 32 * SECTOR_BYTES as u64,
        attachment: access.attachment,
    };
    let unauthorised = BlockAdminClient::with_tls(
        ClientConfig::new(target.address, TOKEN),
        SHARD,
        target_id,
        &ca,
        &certificate,
        &writer_key,
    )?;
    assert!(matches!(
        unauthorised.begin_import(import, false),
        Err(Error::Unauthorized)
    ));
    let ticket = admin.begin_import(import, false)?;
    let batch = [RelocationChange {
        index: 0,
        data: Some(&[7; SECTOR_BYTES]),
    }];
    assert!(matches!(
        admin.import_batch(import, ticket.revision, 2, &batch),
        Err(Error::Conflict(_))
    ));
    admin.import_batch(import, ticket.revision, 1, &batch)?;
    admin.import_batch(import, ticket.revision, 1, &batch)?;
    let altered = [RelocationChange {
        index: 0,
        data: Some(&[9; SECTOR_BYTES]),
    }];
    assert!(matches!(
        admin.import_batch(import, ticket.revision, 1, &altered),
        Err(Error::Conflict(_))
    ));
    assert!(
        admin
            .grant(VOLUME, next.owner_epoch, next.attachment)
            .is_err()
    );
    let initial = source.prepare_cow_relocation(&admin, access)?;
    assert!(
        admin
            .import_batch(import, ticket.revision, 2, &altered)
            .is_err()
    );
    source.write_and_flush(access, 0, &[11; SECTOR_BYTES])?;
    target.stop()?;
    let failed = initial.catch_up();
    assert!(failed.is_err());
    source.discard(access, SECTOR_BYTES as u64, SECTOR_BYTES)?;
    source.flush(access)?;

    let target = Target::start(path)?;
    let admin = import_client(target.address)?;
    let ready = source.prepare_cow_relocation(&admin, access)?;
    source.write_and_flush(access, 2 * SECTOR_BYTES as u64, &[13; SECTOR_BYTES])?;
    let ready = ready.catch_up()?;
    source.write_and_flush(access, 0, &[17; SECTOR_BYTES])?;
    source.flush(access)?;
    assert_eq!(ready.finish()?, next.owner_epoch);
    assert!(source.write(access, 0, &[99; SECTOR_BYTES]).is_err());
    admin.verify_relocation(
        VOLUME,
        next.owner_epoch,
        Relocation {
            source_pool: source_pool.id(),
            bytes: import.bytes,
            writer_generation: access.attachment.generation,
        },
    )?;
    assert!(
        admin
            .grant(VOLUME, next.owner_epoch, access.attachment)
            .is_err()
    );
    admin.grant(VOLUME, next.owner_epoch, next.attachment)?;
    let client = BlockClient::with_tls(
        ClientConfig::new(target.address, TOKEN),
        &ca,
        &certificate,
        &writer_key,
    )?;
    let mut actual = [0; 3 * SECTOR_BYTES];
    client.read(next, 0, &mut actual)?;
    assert_eq!(&actual[..SECTOR_BYTES], &[17; SECTOR_BYTES]);
    assert_eq!(&actual[SECTOR_BYTES..2 * SECTOR_BYTES], &[0; SECTOR_BYTES]);
    assert_eq!(&actual[2 * SECTOR_BYTES..], &[13; SECTOR_BYTES]);
    client.flush(next)?;
    Ok(())
}

struct Target {
    child: Child,
    address: SocketAddr,
}

impl Target {
    fn start(path: &Path) -> Result<Self> {
        let address_file = path.join("ready");
        if address_file.exists() {
            fs::remove_file(&address_file)?;
        }
        let child = Command::new(path.join("owner-test"))
            .args(["--ignored", "--exact", "block_import::block_import_target"])
            .env("GAMJA_IMPORT_TARGET_FIXTURE", path)
            .stdout(Stdio::null())
            .spawn()?;
        let mut target = Self {
            child,
            address: ([127, 0, 0, 1], 0).into(),
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Ok(value) = fs::read_to_string(&address_file)
                && let Ok(address) = value.parse()
            {
                target.address = address;
                return Ok(target);
            }
            if let Some(status) = target.child.try_wait()? {
                return Err(Error::Conflict(format!(
                    "Block import owner exited at startup: {status}"
                )));
            }
            if Instant::now() >= deadline {
                return Err(Error::Conflict("Block import fixture did not start".into()));
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn stop(&mut self) -> Result<()> {
        if self.child.try_wait()?.is_none() {
            self.child.kill()?;
            self.child.wait()?;
        }
        Ok(())
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[test]
#[ignore = "entry point for the separate Block import owner"]
fn block_import_target() -> Result<()> {
    let Some(path) = std::env::var_os("GAMJA_IMPORT_TARGET_FIXTURE") else {
        return Ok(());
    };
    let path = Path::new(&path);
    let pool = Pool::open(&[path.join("target")], volume::Limits::default())?;
    let owner = Arc::new(NativeBlockShard::new(pool.raw_store(), SHARD));
    let mut settings = ServerConfig::mtls(SocketAddr::from((IpAddr::V4(Ipv4Addr::LOCALHOST), 0)));
    settings.auth_mode = AuthMode::MtlsAndBearer;
    settings.token = TOKEN.into();
    settings.block_admin = Some(BlockAdminPeer {
        input_reserved: false,
        identity: peer_writer_identity(&fs::read(path.join("admin.crt"))?)?,
        owner: owner.clone(),
    });
    let server = start_block_tls(
        settings,
        owner,
        &fs::read(path.join("server.crt"))?,
        &fs::read(path.join("server.key"))?,
        &fs::read(path.join("ca.crt"))?,
    )?;
    fs::write(path.join("ready"), server.address().to_string())?;
    loop {
        std::thread::park();
    }
}

fn certificates(path: &Path) -> Result<()> {
    let openssl = |args: &[&str]| -> Result<()> {
        let result = Command::new("openssl")
            .current_dir(path)
            .args(args)
            .output()?;
        if !result.status.success() {
            return Err(Error::Conflict(format!(
                "TLS fixture: {}",
                String::from_utf8_lossy(&result.stderr)
            )));
        }
        Ok(())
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
        "/CN=Gamja Block import test",
    ])?;
    for (name, extensions) in [
        (
            "server",
            "extendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,URI:spiffe://gamja.local/role/agent/id/agent-srv\n",
        ),
        (
            "admin",
            "extendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://gamja.local/role/csi-controller/id/csi-ctrl-1\n",
        ),
        (
            "writer",
            "extendedKeyUsage=clientAuth\nsubjectAltName=URI:spiffe://gamja.local/role/csi-node/id/csi-node-1\n",
        ),
    ] {
        let key = format!("{name}.key");
        let request = format!("{name}.csr");
        let certificate = format!("{name}.crt");
        fs::write(path.join("extensions"), extensions)?;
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
            &request,
            "-subj",
            &format!("/CN={name}"),
        ])?;
        openssl(&[
            "x509",
            "-req",
            "-in",
            &request,
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-out",
            &certificate,
            "-days",
            "1",
            "-extfile",
            "extensions",
        ])?;
    }
    Ok(())
}
