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
    fail_activation_ack: AtomicBool,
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
    fn activate_relocation(
        &self,
        volume: VolumeId,
        epoch: OwnerEpoch,
        proof: contracts::block::Relocation,
        attachment: Grant,
    ) -> model::Result<()> {
        self.owner
            .activate_relocation(volume, epoch, proof, attachment)?;
        if self.fail_activation_ack.swap(false, Ordering::AcqRel) {
            return Err(Error::OutcomeUnknown("activation reply was lost".into()));
        }
        Ok(())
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
        fail_activation_ack: AtomicBool::new(false),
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
    let state = dir.path().join("controller.img");
    let power_off = Arc::new(AtomicBool::new(false));
    let now = transport::unix_now_secs();
    let (_, ca) = transport::CaAuthority::generate("csi-test-cluster", now)?;
    let ca_pin = ca.sha256_pin();
    let server_keys = transport::generate_keypair_and_pop(|_| Vec::new())?;
    let server_ip = [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    let server_dns = ["localhost".to_owned()];
    let server_cert = ca.sign_leaf(&transport::LeafCertSpec {
        serial: 1,
        role: contracts::controller::PeerRole::Controller,
        node_id: "ctrl-test",
        dns_names: &server_dns,
        ip_addrs: &server_ip,
        pubkey_sec1: &server_keys.pubkey_sec1,
        ttl_secs: 3600,
        now_unix_secs: now,
    })?;
    let client_keys = transport::generate_keypair_and_pop(|_| Vec::new())?;
    let client_cert = ca.sign_leaf(&transport::LeafCertSpec {
        serial: 2,
        role: contracts::controller::PeerRole::CsiController,
        node_id: "csi-test",
        dns_names: &[],
        ip_addrs: &[],
        pubkey_sec1: &client_keys.pubkey_sec1,
        ttl_secs: 3600,
        now_unix_secs: now,
    })?;
    let serve_control = |port| {
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let handler: Arc<transport::ControllerHandler> = Arc::new(move |req| {
            Box::pin(async move {
                if req.path == "/v1/ctrl/cluster/snapshot" {
                    let snapshot = contracts::controller::ClusterSnapshot {
                        cluster_id: "csi-test-cluster".into(),
                        revision: 1,
                        term: contracts::replication::AuthorityTerm(1),
                        committed_order: 1,
                        applied_order: 1,
                        leader_id: contracts::replication::ReplicaId([1; 16]),
                        leader_addr: format!("https://{addr}"),
                        quorum_size: 1,
                        controllers: Vec::new(),
                        agents: Vec::new(),
                        replica_groups: Vec::new(),
                        ca_sha256_pin: ca_pin,
                        active_join_tokens: 0,
                        issued_certs_count: 2,
                        audit_head_seq: 0,
                        audit_head_hash: [0; 32],
                        captured_at_ms: 0,
                    };
                    transport::ControllerHttpResponse::json(
                        200,
                        serde_json::to_vec(&snapshot).unwrap(),
                    )
                } else {
                    transport::ControllerHttpResponse::json(404, b"{}".to_vec())
                }
            })
        });
        transport::start_controller_tls(
            transport::ServerConfig::mtls(addr),
            transport::MultiplexServices::default().with_controller_api(handler),
            server_cert.cert_pem.as_bytes(),
            server_keys.key_pem.as_bytes(),
            ca.cert_pem().as_bytes(),
        )
    };
    let authority = serve_control(0)?;
    let authority_port = authority.address().port();
    let seeds = vec![format!("https://127.0.0.1:{authority_port}")];
    let open = || {
        Ok::<_, model::Error>(Controller {
            operations: Serial::new(Control::new(
                Ledger::open(&state, &cluster)?,
                cluster,
                targets(),
                Some(power_off.clone()),
                Some(transport::ControllerClient::connect_mtls(
                    seeds.clone(),
                    ca.cert_pem().as_bytes(),
                    client_cert.cert_pem.as_bytes(),
                    client_keys.key_pem.as_bytes(),
                )?),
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
    relocate_stripe(false)?;
    relocate_stripe(true)
}

#[test]
fn lane_publication_replays_both_owner_boundaries_with_the_same_writer() -> model::Result<()> {
    use super::ledger::{Attachment, Phase, Volume};
    use super::{HeldLane, LaneRelocation, LiveRelocation, ResumedLane, RouteChange};
    use contracts::block::{Access, RelocationAction, RelocationRequest, RelocationState};
    use std::sync::Mutex;

    struct Source {
        owner: Arc<NativeBlockShard>,
        target: Arc<NativeBlockShard>,
        copy: Mutex<Option<pool::block::CowRelocation<'static>>>,
        lose_finish: AtomicBool,
    }
    impl BlockAdmin for Source {
        fn shard(&self) -> ShardId {
            self.owner.shard()
        }
        fn pool_id(&self) -> [u8; 16] {
            self.owner.pool_id()
        }
        fn create(&self, _: VolumeId, _: OwnerEpoch, _: u64) -> model::Result<()> {
            unreachable!()
        }
        fn grant(&self, _: VolumeId, _: OwnerEpoch, _: Grant) -> model::Result<()> {
            unreachable!()
        }
        fn revoke(&self, _: VolumeId, _: OwnerEpoch, _: Grant) -> model::Result<()> {
            unreachable!()
        }
        fn delete(&self, _: VolumeId, _: OwnerEpoch) -> model::Result<()> {
            unreachable!()
        }
        fn relocate(
            &self,
            request: RelocationRequest,
            action: RelocationAction,
        ) -> model::Result<RelocationState> {
            let mut copy = self.copy.lock().unwrap();
            match action {
                RelocationAction::Prepare => {
                    *copy = Some(
                        self.owner
                            .prepare_owned_cow_relocation(self.target.clone(), request.source)?,
                    );
                    Ok(RelocationState::Prepared)
                }
                RelocationAction::CatchUp => {
                    *copy = Some(copy.take().unwrap().catch_up()?);
                    Ok(RelocationState::Prepared)
                }
                RelocationAction::Status if copy.is_some() => Ok(RelocationState::Prepared),
                RelocationAction::Status => Ok(self
                    .owner
                    .completed_cow_relocation(&*self.target, request.source)?
                    .map_or(RelocationState::Idle, RelocationState::Published)),
                RelocationAction::Finish => {
                    let epoch = copy.take().unwrap().finish()?;
                    if self.lose_finish.swap(false, Ordering::AcqRel) {
                        return Err(Error::OutcomeUnknown(
                            "source cutover reply was lost".into(),
                        ));
                    }
                    Ok(RelocationState::Published(epoch))
                }
                RelocationAction::Abort => unreachable!(),
            }
        }
    }

    let directory = tempfile::tempdir()?;
    let open = |name: &str, shard| -> model::Result<Arc<NativeBlockShard>> {
        Ok(Arc::new(NativeBlockShard::new(
            Arc::new(Store::new(
                Group::create_image(directory.path().join(name), 64 << 20)?,
                Limits::default(),
            )?),
            ShardId(shard),
        )))
    };
    let first = open("first", 1)?;
    let second = open("second", 2)?;
    let next = open("next", 1)?;
    let volume = VolumeId([4; 16]);
    let grant = Grant {
        generation: 3,
        writer: [12; 16],
    };
    let capacity = STRIPE_BYTES;
    let old_epoch = OwnerEpoch(1);
    let access = Access {
        volume,
        shard: ShardId(1),
        owner_epoch: old_epoch,
        attachment: grant,
    };
    let stationary = Access {
        shard: ShardId(2),
        ..access
    };
    let new_access = Access {
        owner_epoch: OwnerEpoch(2),
        ..access
    };
    first.create(volume, old_epoch, capacity)?;
    first.grant(volume, old_epoch, grant)?;
    second.create(volume, old_epoch, capacity)?;
    second.grant(volume, old_epoch, grant)?;
    let route = |owner: &NativeBlockShard, epoch, port| Route {
        shard: owner.shard().0,
        pool: config::hex(owner.pool_id()),
        address: format!("127.0.0.1:{port}").parse().unwrap(),
        epoch,
    };
    let source = route(&first, 1, 9401);
    let sibling = route(&second, 1, 9402);
    let destination = route(&next, 2, 9403);
    let node = format!("worker@{}", config::hex(grant.writer));
    let request = LaneRelocation {
        id: config::hex([38; 16]),
        intent: LiveRelocation {
            change: RouteChange {
                volume: config::hex(volume.0),
                source: source.clone(),
                destination: destination.clone(),
            },
            node: node.clone(),
            generation: grant.generation,
        },
    };
    let source_port: Arc<dyn BlockAdmin> = Arc::new(Source {
        owner: first.clone(),
        target: next.clone(),
        copy: Mutex::new(None),
        lose_finish: AtomicBool::new(true),
    });
    let target_port: Arc<dyn BlockAdmin> = Arc::new(Interrupt {
        owner: next.clone(),
        fail: AtomicBool::new(false),
        fail_revoke: AtomicBool::new(false),
        revoke_attempts: Default::default(),
        fail_activation_ack: AtomicBool::new(true),
    });
    let targets = || {
        [
            (source.clone(), source_port.clone()),
            (sibling.clone(), second.clone() as Arc<dyn BlockAdmin>),
            (destination.clone(), target_port.clone()),
        ]
        .into_iter()
        .map(|(route, admin)| {
            (
                route.pool.clone(),
                Target {
                    route,
                    admin,
                    capacity,
                    node: None,
                    weight: 1,
                },
            )
        })
        .collect()
    };
    let state = directory.path().join("lane.img");
    let cluster = [9; 16];
    let ledger = Ledger::open(&state, &cluster)?;
    ledger.save(&Volume {
        id: config::hex(volume.0),
        name: "managed-lane".into(),
        bytes: 2 * capacity,
        routes: [source.clone(), sibling.clone()],
        phase: Phase::Ready,
        generation: grant.generation,
        attachment: Attachment::Active(node.clone()),
    })?;
    drop(ledger);
    let reopen = || {
        Control::new(
            Ledger::open(&state, &cluster)?,
            cluster,
            targets(),
            None,
            None,
            true,
        )
    };
    let control = reopen()?;
    assert!(
        control
            .cut_over_lane(HeldLane {
                request: request.clone(),
                lane: 0
            })
            .is_err()
    );
    first.write_and_flush(access, 0, &[11; SECTOR_BYTES])?;
    control.prepare_lane(request.clone(), false)?;
    assert!(control.unpublish(&config::hex(volume.0), &node).is_err());
    first.write_and_flush(access, 0, &[13; SECTOR_BYTES])?;
    control.prepare_lane(request.clone(), true)?;
    assert!(
        control
            .cut_over_lane(HeldLane {
                request: request.clone(),
                lane: 1
            })
            .is_err()
    );
    let held = HeldLane {
        request: request.clone(),
        lane: 0,
    };
    assert!(matches!(
        control.cut_over_lane(held.clone()),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(first.flush(access).is_err());
    second.flush(stationary)?;
    assert!(next.flush(new_access).is_err());
    drop(control);

    let control = reopen()?;
    assert!(matches!(
        control.cut_over_lane(held.clone()),
        Err(Error::OutcomeUnknown(_))
    ));
    second.flush(stationary)?;
    next.flush(new_access)?;
    drop(control);

    let control = reopen()?;
    let published = control.cut_over_lane(held.clone())?;
    assert_eq!(published.routes, [destination, sibling]);
    assert_eq!(published.generation, grant.generation);
    assert_eq!(control.cut_over_lane(held)?, published);
    assert!(
        control
            .publish(&config::hex(volume.0), node.clone())
            .is_err()
    );
    let mut output = [0; SECTOR_BYTES];
    next.read(new_access, 0, &mut output)?;
    assert_eq!(output, [13; SECTOR_BYTES]);
    second.write_and_flush(stationary, 0, &[17; SECTOR_BYTES])?;
    let resumed = ResumedLane {
        request,
        grant: published.clone(),
    };
    control.complete_lane(resumed.clone())?;
    control.complete_lane(resumed)?;
    assert_eq!(
        control.publish(&config::hex(volume.0), node).unwrap(),
        published
    );
    Ok(())
}

fn relocate_stripe(live: bool) -> model::Result<()> {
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
    let node = format!("source@{}", config::hex(old_grant.writer));
    if !live {
        first.revoke(volume, old_epoch, old_grant)?;
        second.revoke(volume, old_epoch, old_grant)?;
    }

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
    let intent = || super::LiveRelocation {
        change: change(),
        node: node.clone(),
        generation: old_grant.generation,
    };
    let state = directory.path().join("relocation.img");
    let cluster = [9; 16];
    let ledger = Ledger::open(&state, &cluster)?;
    ledger.save(&super::ledger::Volume {
        name: "attached-data".into(),
        id: config::hex(volume.0),
        bytes: capacity * 2,
        routes: [source.clone(), sibling.clone()],
        phase: super::ledger::Phase::Ready,
        generation: 1,
        attachment: if live {
            super::ledger::Attachment::Active(node.clone())
        } else {
            super::ledger::Attachment::Detached
        },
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
    let control = if live {
        control.fence_live(intent())?;
        assert!(
            control
                .publish(&config::hex(volume.0), node.clone())
                .is_err()
        );
        assert!(control.unpublish(&config::hex(volume.0), &node).is_err());
        assert!(
            control.finish_live(intent()).is_err(),
            "a blank Pool has no relocation proof"
        );
        drop(control);
        let reopened = Control::new(
            Ledger::open(&state, &cluster)?,
            cluster,
            targets(),
            None,
            None,
            true,
        )?;
        reopened.fence_live(intent())?;
        assert!(first.flush(access(old_epoch, old_grant)).is_err());
        assert!(
            second
                .flush(contracts::block::Access {
                    shard: ShardId(2),
                    ..access(old_epoch, old_grant)
                })
                .is_err()
        );
        reopened
    } else {
        assert!(
            control.rebind(change()).is_err(),
            "a blank Pool has no relocation proof"
        );
        control
    };
    assert_eq!(
        first.move_volume_to(&successor, volume, old_epoch)?,
        next_epoch
    );
    let writer = if live {
        let grant = control.finish_live(intent())?;
        assert_eq!(grant, control.finish_live(intent())?);
        old_grant.writer
    } else {
        control.rebind(change())?;
        control.rebind(change())?;
        [6; 16]
    };
    drop(control);

    let ledger = Ledger::open(&state, &cluster)?;
    let mut live_targets = targets();
    live_targets.remove(&source.pool);
    let control = Control::new(ledger, cluster, live_targets, None, None, true)?;
    let grant = control
        .publish(
            &config::hex(volume.0),
            if live {
                node
            } else {
                format!("next@{}", config::hex(writer))
            },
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
                writer,
            },
        ),
        0,
        &mut data,
    )?;
    assert_eq!(data, expected);
    Ok(())
}
