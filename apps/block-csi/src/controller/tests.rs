use super::{
    Controller, DetachAuthority, Ledger, PublishGrant, Target, control::Control, rpc::MIN_VOLUME,
};
use crate::{
    blocking::Serial,
    config::{self, Route, STRIPE_BYTES},
    csi,
};
use contracts::block::{
    Attachment as Grant, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId, VolumeLayout,
};
use contracts::routing::OwnerMap;
use contracts::routing::{OwnerEpoch, ShardId};
use csi::controller_server::Controller as _;
use model::Error;
use node::{BlockFrontend, BlockRoute};
use pool::block::NativeBlockShard;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tonic::Request;
use volume::{Limits, Store, device::Group};

struct Interrupt {
    owner: Arc<NativeBlockShard>,
    fail: AtomicBool,
    fail_revoke: AtomicBool,
    revoke_attempts: std::sync::atomic::AtomicUsize,
}

impl BlockAdmin for Interrupt {
    fn shard(&self) -> ShardId {
        self.owner.shard()
    }
    fn pool_id(&self) -> [u8; 16] {
        self.owner.pool_id()
    }
    fn create(&self, volume: VolumeId, epoch: OwnerEpoch, bytes: u64) -> model::Result<()> {
        self.owner.create(volume, epoch, bytes)
    }
    fn grant(&self, volume: VolumeId, epoch: OwnerEpoch, grant: Grant) -> model::Result<()> {
        if self.fail.swap(false, Ordering::AcqRel) {
            return Err(Error::ResourceExhausted(
                "test owner interrupted before grant".into(),
            ));
        }
        self.owner.grant(volume, epoch, grant)
    }
    fn revoke(&self, volume: VolumeId, epoch: OwnerEpoch, grant: Grant) -> model::Result<()> {
        self.revoke_attempts.fetch_add(1, Ordering::AcqRel);
        if self.fail_revoke.swap(false, Ordering::AcqRel) {
            return Err(Error::ResourceExhausted(
                "test owner interrupted before revocation".into(),
            ));
        }
        self.owner.revoke(volume, epoch, grant)
    }
    fn delete(&self, volume: VolumeId, epoch: OwnerEpoch) -> model::Result<()> {
        self.owner.delete(volume, epoch)
    }
}

impl DetachAuthority for AtomicBool {
    fn authorize_revoke(&self, _: &str) -> model::Result<()> {
        if self.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(Error::Conflict("test worker remains powered on".into()))
        }
    }
}

#[tokio::test]
async fn durable_attach_retry_fences_an_interrupted_writer_on_both_pools()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let create_owner = |shard| -> model::Result<Arc<NativeBlockShard>> {
        Ok(Arc::new(NativeBlockShard::new(
            Arc::new(Store::new(
                Group::create_image(dir.path().join(format!("pool-{shard}")), 16 << 20)?,
                Limits::default(),
            )?),
            ShardId(shard),
        )))
    };
    let a = create_owner(1)?;
    let b = create_owner(2)?;
    let later = Arc::new(Interrupt {
        owner: b.clone(),
        fail: AtomicBool::new(true),
        fail_revoke: AtomicBool::new(false),
        revoke_attempts: std::sync::atomic::AtomicUsize::new(0),
    });
    let targets = || {
        [
            (1, a.clone() as Arc<dyn BlockAdmin>),
            (2, later.clone() as Arc<dyn BlockAdmin>),
        ]
        .into_iter()
        .map(|(id, admin)| {
            (
                config::hex(admin.pool_id()),
                Target {
                    route: Route {
                        shard: id,
                        pool: config::hex(admin.pool_id()),
                        address: format!("127.0.0.1:94{id:02}").parse().unwrap(),
                        epoch: 1,
                    },
                    capacity: MIN_VOLUME / 2,
                    node: None,
                    weight: 1,
                    admin,
                },
            )
        })
        .collect()
    };
    let cluster = [4; 16];
    let state = dir.path().join("controller.redb");
    let power_off = Arc::new(AtomicBool::new(false));
    let token = "p".repeat(32);
    let token_file = dir.path().join("control-token");
    std::fs::write(&token_file, &token)?;
    let serve_control = |port| {
        transport::control::start(
            transport::ServerConfig::loopback(port, token.clone()),
            None,
            Arc::new(|request| match request {
                transport::control::Request::Probe => Ok(()),
                _ => Err(model::Error::Unauthorized),
            }),
        )
    };
    let authority = serve_control(0)?;
    let authority_port = authority.address().port();
    let settings = transport::control::ClientSettings {
        address: authority.address().to_string(),
        token_file,
        tls: None,
    };
    let open = || {
        Ok::<_, model::Error>(Controller {
            operations: Serial::new(Control::new(
                Ledger::open(&state, &cluster)?,
                cluster,
                targets(),
                Some(power_off.clone()),
                Some(transport::control::Client::connect(&settings)?),
                false,
            )?),
        })
    };
    let control = open()?;
    let capability = csi::VolumeCapability {
        access_type: Some(csi::volume_capability::AccessType::Block(
            csi::volume_capability::BlockVolume {},
        )),
        access_mode: Some(csi::volume_capability::AccessMode {
            mode: csi::volume_capability::access_mode::Mode::SingleNodeWriter as i32,
        }),
    };
    let create = |name: &str| {
        Request::new(csi::CreateVolumeRequest {
            name: name.into(),
            volume_capabilities: vec![capability.clone()],
            ..Default::default()
        })
    };
    let id = control
        .create_volume(create("first"))
        .await?
        .into_inner()
        .volume
        .unwrap()
        .volume_id;
    assert_eq!(
        control
            .create_volume(create("first"))
            .await?
            .into_inner()
            .volume
            .unwrap()
            .volume_id,
        id
    );
    assert_eq!(
        control
            .create_volume(create("second"))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::ResourceExhausted
    );
    let old = format!("old@{}", config::hex([5; 16]));
    let next = format!("next@{}", config::hex([6; 16]));
    let publish = |node: &str| {
        Request::new(csi::ControllerPublishVolumeRequest {
            volume_id: id.clone(),
            node_id: node.into(),
            volume_capability: Some(capability.clone()),
            ..Default::default()
        })
    };
    let unpublish = |node: &str| {
        Request::new(csi::ControllerUnpublishVolumeRequest {
            volume_id: id.clone(),
            node_id: node.into(),
            ..Default::default()
        })
    };
    let delete = || {
        Request::new(csi::DeleteVolumeRequest {
            volume_id: id.clone(),
            ..Default::default()
        })
    };
    assert!(
        control
            .controller_publish_volume(publish(&old))
            .await
            .is_err()
    );
    drop(control);

    let control = open()?;
    assert!(
        control
            .controller_publish_volume(publish(&next))
            .await
            .is_err()
    );
    assert!(
        control
            .controller_unpublish_volume(unpublish(&old))
            .await
            .is_err()
    );
    assert_eq!(later.revoke_attempts.load(Ordering::Acquire), 0);
    power_off.store(true, Ordering::Release);
    later.fail_revoke.store(true, Ordering::Release);
    assert!(
        control
            .controller_unpublish_volume(unpublish(&old))
            .await
            .is_err()
    );
    assert!(
        control
            .controller_publish_volume(publish(&next))
            .await
            .is_err()
    );
    control.controller_unpublish_volume(unpublish(&old)).await?;
    let volume = VolumeId(config::identity(&id)?);
    let stale = Grant {
        generation: 1,
        writer: [5; 16],
    };
    assert!(a.grant(volume, OwnerEpoch(1), stale).is_err());
    assert!(b.grant(volume, OwnerEpoch(1), stale).is_err());
    authority.shutdown()?;
    assert_eq!(
        control
            .controller_publish_volume(publish(&next))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable,
    );
    let authority = serve_control(authority_port)?;
    let expected = control
        .controller_publish_volume(publish(&next))
        .await?
        .into_inner();
    assert_eq!(
        control
            .controller_publish_volume(publish(&next))
            .await?
            .into_inner(),
        expected
    );
    let grant: PublishGrant = serde_json::from_str(&expected.publish_context["gamja.grant"])?;
    assert_eq!(grant.generation, 2);
    let owners = OwnerMap::new(
        1,
        [
            (
                ShardId(1),
                BlockRoute {
                    owner_epoch: OwnerEpoch(1),
                    owner: a.clone(),
                },
            ),
            (
                ShardId(2),
                BlockRoute {
                    owner_epoch: OwnerEpoch(1),
                    owner: b.clone(),
                },
            ),
        ],
    )?;
    let layout = VolumeLayout::new(
        volume,
        grant.bytes,
        STRIPE_BYTES,
        grant
            .routes
            .iter()
            .map(|route| ShardId(route.shard))
            .collect(),
    )?;
    let frontend = BlockFrontend::new(
        layout,
        Arc::new(owners),
        Grant {
            generation: 2,
            writer: [6; 16],
        },
    )?;
    let payload = vec![7; SECTOR_BYTES * 2];
    frontend.write_and_flush(STRIPE_BYTES - SECTOR_BYTES as u64, &payload)?;
    let mut output = vec![0; payload.len()];
    frontend.read(STRIPE_BYTES - SECTOR_BYTES as u64, &mut output)?;
    assert_eq!(output, payload);
    authority.shutdown()?;
    let revocations = later.revoke_attempts.load(Ordering::Acquire);
    assert_eq!(
        control
            .controller_unpublish_volume(unpublish(&next))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable,
    );
    assert_eq!(later.revoke_attempts.load(Ordering::Acquire), revocations);
    assert_eq!(
        control
            .create_volume(create("second"))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    assert!(
        control
            .controller_publish_volume(publish(&old))
            .await
            .is_err()
    );
    let payload = vec![8; SECTOR_BYTES * 2];
    frontend.write_and_flush(STRIPE_BYTES - SECTOR_BYTES as u64, &payload)?;
    frontend.read(STRIPE_BYTES - SECTOR_BYTES as u64, &mut output)?;
    assert_eq!(output, payload);
    let authority = serve_control(authority_port)?;
    assert!(control.delete_volume(delete()).await.is_err());
    control
        .controller_unpublish_volume(unpublish(&next))
        .await?;
    assert!(frontend.flush().is_err());
    control.delete_volume(delete()).await?;
    control.delete_volume(delete()).await?;
    assert!(control.create_volume(create("first")).await.is_err());
    assert_ne!(
        control
            .create_volume(create("second"))
            .await?
            .into_inner()
            .volume
            .unwrap()
            .volume_id,
        id
    );
    authority.shutdown()?;
    Ok(())
}

#[test]
fn relocated_stripe_keeps_its_data_and_previous_grant_stays_fenced() -> model::Result<()> {
    let directory = tempfile::tempdir()?;
    let open = |name: &str, shard| -> model::Result<Arc<NativeBlockShard>> {
        Ok(Arc::new(NativeBlockShard::new(
            Arc::new(Store::new(
                Group::create_image(directory.path().join(name), 16 << 20)?,
                Limits::default(),
            )?),
            ShardId(shard),
        )))
    };
    let first = open("first", 1)?;
    let second = open("second", 2)?;
    let successor = open("successor", 1)?;
    let old_epoch = OwnerEpoch(1);
    let next_epoch = OwnerEpoch(2);
    let volume = VolumeId([4; 16]);
    let old_grant = Grant {
        generation: 1,
        writer: [5; 16],
    };
    let capacity = STRIPE_BYTES;
    let access = |epoch, grant| contracts::block::Access {
        volume,
        shard: ShardId(1),
        owner_epoch: epoch,
        attachment: grant,
    };
    first.create(volume, old_epoch, capacity)?;
    first.grant(volume, old_epoch, old_grant)?;
    second.create(volume, old_epoch, capacity)?;
    second.grant(volume, old_epoch, old_grant)?;
    let expected = [7; SECTOR_BYTES];
    first.write_and_flush(access(old_epoch, old_grant), 0, &expected)?;
    second.write_and_flush(
        contracts::block::Access {
            shard: ShardId(2),
            ..access(old_epoch, old_grant)
        },
        0,
        &expected,
    )?;
    first.revoke(volume, old_epoch, old_grant)?;
    second.revoke(volume, old_epoch, old_grant)?;

    let route = |shard, owner: &NativeBlockShard, epoch, port| config::Route {
        shard,
        pool: config::hex(owner.pool_id()),
        address: format!("127.0.0.1:{port}").parse().unwrap(),
        epoch,
    };
    let source = route(1, &first, 1, 9401);
    let sibling = route(2, &second, 1, 9402);
    let destination = route(1, &successor, 2, 9403);
    let change = || super::RouteChange {
        volume: config::hex(volume.0),
        source: source.clone(),
        destination: destination.clone(),
    };
    let state = directory.path().join("relocation.redb");
    let cluster = [9; 16];
    let ledger = Ledger::open(&state, &cluster)?;
    ledger.save(&super::ledger::Volume {
        name: "attached-data".into(),
        id: config::hex(volume.0),
        bytes: capacity * 2,
        routes: [source.clone(), sibling.clone()],
        phase: super::ledger::Phase::Ready,
        generation: 1,
        attachment: super::ledger::Attachment::Detached,
    })?;
    let targets = || {
        [
            (source.clone(), first.clone()),
            (sibling.clone(), second.clone()),
            (destination.clone(), successor.clone()),
        ]
        .into_iter()
        .map(|(route, admin)| {
            (
                route.pool.clone(),
                Target {
                    route,
                    admin,
                    capacity,
                    weight: 1,
                    node: None,
                },
            )
        })
        .collect()
    };
    let control = Control::new(ledger, cluster, targets(), None, None, true)?;
    assert!(
        control.rebind(change()).is_err(),
        "a blank Pool has no relocation proof"
    );
    assert_eq!(
        first.move_volume_to(&successor, volume, old_epoch)?,
        next_epoch
    );
    control.rebind(change())?;
    control.rebind(change())?;
    drop(control);

    let ledger = Ledger::open(&state, &cluster)?;
    let mut live_targets = targets();
    live_targets.remove(&source.pool);
    let control = Control::new(ledger, cluster, live_targets, None, None, true)?;
    let grant = control
        .publish(
            &config::hex(volume.0),
            format!("next@{}", config::hex([6; 16])),
        )
        .unwrap();
    assert_eq!(grant.routes, [destination, sibling]);
    assert_eq!(grant.generation, 2);
    assert!(
        first
            .write(access(old_epoch, old_grant), 0, &expected)
            .is_err()
    );
    assert!(
        successor
            .write(access(next_epoch, old_grant), 0, &expected)
            .is_err()
    );
    let mut data = [0; SECTOR_BYTES];
    successor.read(
        access(
            next_epoch,
            Grant {
                generation: 2,
                writer: [6; 16],
            },
        ),
        0,
        &mut data,
    )?;
    assert_eq!(data, expected);
    Ok(())
}
