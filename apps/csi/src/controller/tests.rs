#![allow(clippy::disallowed_types)]
use super::{
    Controller, DetachAuthority, HeldLane, LaneRelocation, Ledger, LiveRelocation, PublishGrant,
    ResumedLane, RouteChange, Target,
    control::Control,
    ledger::{Attachment, Phase, Volume},
    rpc::MIN_VOLUME,
};
use crate::{
    config::{self, Route, STRIPE_BYTES},
    csi,
};
use contracts::{
    block::{
        Access, Attachment as Grant, BlockAdmin, BlockOwner, MAX_BLOCK_IO_BYTES, RelocationAction,
        RelocationRequest, RelocationState, SECTOR_BYTES, VolumeId, VolumeLayout,
        flush_after_write_error,
    },
    routing::{OwnerEpoch, OwnerMap, ShardId},
};
use csi::controller_server::Controller as _;
use model::Error;
use pool::block::NativeBlockShard;
use std::{
    collections::BTreeMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};
use tonic::Request;
use volume::{Limits, Store, device::Group};

struct BlockRoute {
    owner_epoch: OwnerEpoch,
    owner: Arc<dyn BlockOwner>,
}

struct BlockFrontend {
    layout: VolumeLayout,
    routes: Arc<OwnerMap<BlockRoute>>,
    attachment: Grant,
    max_io_bytes: usize,
}

impl BlockFrontend {
    fn new(
        layout: VolumeLayout,
        routes: Arc<OwnerMap<BlockRoute>>,
        attachment: Grant,
    ) -> model::Result<Self> {
        attachment.validate()?;
        let mut max_io_bytes = MAX_BLOCK_IO_BYTES;
        for &shard in layout.active_shards() {
            let route = routes
                .get(shard)
                .ok_or_else(|| Error::Conflict("block volume has no active route".into()))?;
            max_io_bytes = max_io_bytes.min(route.owner.max_io_bytes());
        }
        Ok(Self {
            layout,
            routes,
            attachment,
            max_io_bytes,
        })
    }

    fn target(&self, shard: ShardId) -> model::Result<(Access, &dyn BlockOwner)> {
        let route = self
            .routes
            .get(shard)
            .ok_or_else(|| Error::Conflict("block volume has no active route".into()))?;
        Ok((
            Access {
                volume: self.layout.volume(),
                shard,
                owner_epoch: route.owner_epoch,
                attachment: self.attachment,
            },
            route.owner.as_ref(),
        ))
    }

    fn read(&self, offset: u64, output: &mut [u8]) -> model::Result<()> {
        for span in self
            .layout
            .segments_with_limit(offset, output.len(), self.max_io_bytes)?
        {
            let (access, owner) = self.target(span.shard)?;
            owner.read(
                access,
                span.offset,
                &mut output[span.buffer_offset..][..span.len],
            )?;
        }
        Ok(())
    }

    fn write_and_flush(&self, offset: u64, input: &[u8]) -> model::Result<()> {
        for (accepted, span) in self
            .layout
            .segments_with_limit(offset, input.len(), self.max_io_bytes)?
            .enumerate()
        {
            let (access, owner) = self.target(span.shard)?;
            if let Err(error) = owner.write(
                access,
                span.offset,
                &input[span.buffer_offset..][..span.len],
            ) {
                return if accepted == 0 {
                    Err(error)
                } else {
                    Err(Error::OutcomeUnknown(
                        format!("{accepted} block spans committed before failure: {error}").into(),
                    ))
                };
            }
        }
        self.flush().map_err(flush_after_write_error)
    }

    fn flush(&self) -> model::Result<()> {
        for &shard in self.layout.active_shards() {
            let (access, owner) = self.target(shard)?;
            owner.flush(access)?;
        }
        Ok(())
    }
}

struct Interrupt {
    owner: Arc<NativeBlockShard>,
    fail: AtomicBool,
    fail_revoke: AtomicBool,
    revoke_attempts: AtomicUsize,
    fail_activation_ack: AtomicBool,
}

impl Interrupt {
    fn new(owner: Arc<NativeBlockShard>, fail: bool, fail_act: bool) -> Arc<Self> {
        Arc::new(Self {
            owner,
            fail: AtomicBool::new(fail),
            fail_revoke: AtomicBool::new(false),
            revoke_attempts: AtomicUsize::new(0),
            fail_activation_ack: AtomicBool::new(fail_act),
        })
    }
}

impl BlockAdmin for Interrupt {
    fn shard(&self) -> ShardId {
        self.owner.shard()
    }
    fn pool_id(&self) -> [u8; 16] {
        self.owner.pool_id()
    }
    fn create(&self, v: VolumeId, e: OwnerEpoch, b: u64) -> model::Result<()> {
        self.owner.create(v, e, b)
    }
    fn grant(&self, v: VolumeId, e: OwnerEpoch, g: Grant) -> model::Result<()> {
        if self.fail.swap(false, Ordering::AcqRel) {
            return Err(Error::ResourceExhausted("interrupted before grant".into()));
        }
        self.owner.grant(v, e, g)
    }
    fn revoke(&self, v: VolumeId, e: OwnerEpoch, g: Grant) -> model::Result<()> {
        self.revoke_attempts.fetch_add(1, Ordering::AcqRel);
        if self.fail_revoke.swap(false, Ordering::AcqRel) {
            return Err(Error::ResourceExhausted("interrupted before revoke".into()));
        }
        self.owner.revoke(v, e, g)
    }
    fn delete(&self, v: VolumeId, e: OwnerEpoch) -> model::Result<()> {
        self.owner.delete(v, e)
    }
    fn activate_relocation(
        &self,
        v: VolumeId,
        e: OwnerEpoch,
        p: contracts::block::Relocation,
        a: Grant,
    ) -> model::Result<()> {
        self.owner.activate_relocation(v, e, p, a)?;
        if self.fail_activation_ack.swap(false, Ordering::AcqRel) {
            return Err(Error::OutcomeUnknown("activation reply lost".into()));
        }
        Ok(())
    }
}

impl DetachAuthority for AtomicBool {
    fn authorize_revoke(&self, _: &str) -> model::Result<()> {
        if self.load(Ordering::Acquire) {
            Ok(())
        } else {
            Err(Error::Conflict("powered on".into()))
        }
    }
}

fn open_owner(
    dir: &tempfile::TempDir,
    name: &str,
    shard: u32,
    size: u64,
) -> model::Result<Arc<NativeBlockShard>> {
    let grp = Group::create_image(dir.path().join(name), size)?;
    Ok(Arc::new(NativeBlockShard::new(
        Arc::new(Store::new(grp, Limits::default())?),
        ShardId(shard),
    )))
}

fn mk_route(owner: &NativeBlockShard, epoch: u64, port: u16) -> Route {
    Route {
        shard: owner.shard().0,
        pool: config::hex(owner.pool_id()),
        address: format!("127.0.0.1:{port}").parse().unwrap(),
        epoch,
    }
}

fn mk_targets(
    cap: u64,
    items: impl IntoIterator<Item = (Route, Arc<dyn BlockAdmin>)>,
) -> BTreeMap<String, Target> {
    items
        .into_iter()
        .map(|(route, admin)| {
            (
                route.pool.clone(),
                Target {
                    route,
                    capacity: cap,
                    node: None,
                    weight: 1,
                    admin,
                },
            )
        })
        .collect()
}

fn mk_vol(
    id: &str,
    name: &str,
    bytes: u64,
    routes: [Route; 2],
    generation: u64,
    att: Attachment,
) -> Volume {
    Volume {
        id: id.into(),
        name: name.into(),
        bytes,
        routes,
        phase: Phase::Ready,
        deleted_at_ms: None,
        generation,
        attachment: att,
    }
}

#[tokio::test]
async fn durable_attach_retry_fences_an_interrupted_writer_on_both_pools()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let a = open_owner(&dir, "pool-1", 1, 16 << 20)?;
    let b = open_owner(&dir, "pool-2", 2, 16 << 20)?;
    let later = Interrupt::new(b.clone(), true, false);
    let targets = || {
        mk_targets(
            MIN_VOLUME / 2,
            [
                (mk_route(&a, 1, 9401), a.clone() as Arc<dyn BlockAdmin>),
                (mk_route(&b, 1, 9402), later.clone() as Arc<dyn BlockAdmin>),
            ],
        )
    };
    let (cluster, state, power_off) = (
        [4; 16],
        dir.path().join("controller.img"),
        Arc::new(AtomicBool::new(false)),
    );
    let now = pki::now_secs();
    let (_, ca) = pki::CaAuthority::generate("csi-test-cluster", now)?;
    let ca_pin = ca.sha256_pin();
    let sk = pki::generate_keypair_and_pop(|_| Vec::new())?;
    let ck = pki::generate_keypair_and_pop(|_| Vec::new())?;
    let s_ip = [std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)];
    let s_dns = ["localhost".to_owned()];
    let sign = |serial, role, node_id, dns: &[String], ips: &[std::net::IpAddr], pk: &[u8]| {
        ca.sign_leaf(&pki::LeafCertSpec {
            serial,
            role,
            node_id,
            dns_names: dns,
            ip_addrs: ips,
            pubkey_sec1: pk,
            ttl_secs: 3600,
            now_unix_secs: now,
        })
    };
    let scert = sign(
        1,
        contracts::controller::PeerRole::Controller,
        "ctrl-test",
        &s_dns,
        &s_ip,
        &sk.pubkey_sec1,
    )?;
    let ccert = sign(
        2,
        contracts::controller::PeerRole::CsiController,
        "csi-test",
        &[],
        &[],
        &ck.pubkey_sec1,
    )?;
    let serve = |port| {
        let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let h: Arc<transport::ControllerHandler> = Arc::new(move |req| {
            Box::pin(async move {
                if req.path == "/v1/ctrl/cluster/snapshot" {
                    let snap = contracts::controller::ClusterSnapshot {
                        cluster_id: "csi-test-cluster".into(),
                        revision: 1,
                        term: contracts::replication::AuthorityTerm(1),
                        committed_order: 1,
                        applied_order: 1,
                        leader_id: contracts::replication::ReplicaId([1; 16]),
                        leader_addr: format!("https://{addr}"),
                        quorum_size: 1,
                        controllers: vec![],
                        agents: vec![],
                        replica_groups: vec![],
                        ca_sha256_pin: ca_pin,
                        active_join_tokens: 0,
                        issued_certs_count: 2,
                        audit_head_seq: 0,
                        audit_head_hash: [0; 32],
                        captured_at_ms: 0,
                    };
                    transport::ControllerHttpResponse::json(200, serde_json::to_vec(&snap).unwrap())
                } else {
                    transport::ControllerHttpResponse::json(404, b"{}".to_vec())
                }
            })
        });
        transport::start_controller_tls(
            transport::ServerConfig::mtls(addr),
            transport::MultiplexServices::default().with_controller_api(h),
            scert.cert_pem.as_bytes(),
            sk.key_pem.as_bytes(),
            ca.cert_pem().as_bytes(),
        )
    };
    let authority = serve(0)?;
    let port = authority.address().port();
    let seeds = vec![format!("https://127.0.0.1:{port}")];
    let open = || {
        let cli = transport::ControllerClient::connect_mtls(
            seeds.clone(),
            ca.cert_pem().as_bytes(),
            ccert.cert_pem.as_bytes(),
            ck.key_pem.as_bytes(),
        )?;
        let ctrl = Control::new(
            Ledger::open(&state, &cluster)?,
            cluster,
            targets(),
            Some(power_off.clone()),
            Some(cli),
            false,
        )?;
        Ok::<_, model::Error>(Controller::from_control(ctrl))
    };

    let cap = csi::VolumeCapability {
        access_type: Some(csi::volume_capability::AccessType::Block(
            csi::volume_capability::BlockVolume {},
        )),
        access_mode: Some(csi::volume_capability::AccessMode {
            mode: csi::volume_capability::access_mode::Mode::SingleNodeWriter as i32,
        }),
    };
    let mk_create = |n: &str| {
        Request::new(csi::CreateVolumeRequest {
            name: n.into(),
            volume_capabilities: vec![cap.clone()],
            ..Default::default()
        })
    };
    let control = open()?;
    let id = control
        .create_volume(mk_create("first"))
        .await?
        .into_inner()
        .volume
        .unwrap()
        .volume_id;
    let id2 = control
        .create_volume(mk_create("first"))
        .await?
        .into_inner()
        .volume
        .unwrap()
        .volume_id;
    assert_eq!(id2, id);
    assert_eq!(
        control
            .create_volume(mk_create("second"))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::ResourceExhausted
    );

    let old = format!("old@{}", config::hex([5; 16]));
    let next = format!("next@{}", config::hex([6; 16]));
    let mk_pub = |n: &str| {
        Request::new(csi::ControllerPublishVolumeRequest {
            volume_id: id.clone(),
            node_id: n.into(),
            volume_capability: Some(cap.clone()),
            ..Default::default()
        })
    };
    let mk_unpub = |n: &str| {
        Request::new(csi::ControllerUnpublishVolumeRequest {
            volume_id: id.clone(),
            node_id: n.into(),
            ..Default::default()
        })
    };
    let mk_del = || {
        Request::new(csi::DeleteVolumeRequest {
            volume_id: id.clone(),
            ..Default::default()
        })
    };

    assert!(
        control
            .controller_publish_volume(mk_pub(&old))
            .await
            .is_err()
    );
    drop(control);
    let control = open()?;
    assert!(
        control
            .controller_publish_volume(mk_pub(&next))
            .await
            .is_err()
    );
    assert!(
        control
            .controller_unpublish_volume(mk_unpub(&old))
            .await
            .is_err()
    );
    assert_eq!(later.revoke_attempts.load(Ordering::Acquire), 0);
    power_off.store(true, Ordering::Release);
    later.fail_revoke.store(true, Ordering::Release);
    assert!(
        control
            .controller_unpublish_volume(mk_unpub(&old))
            .await
            .is_err()
    );
    assert!(
        control
            .controller_publish_volume(mk_pub(&next))
            .await
            .is_err()
    );
    control.controller_unpublish_volume(mk_unpub(&old)).await?;

    let volume = VolumeId(config::identity(&id)?);
    let stale = Grant {
        generation: 1,
        writer: [5; 16],
    };
    assert!(
        a.grant(volume, OwnerEpoch(1), stale).is_err()
            && b.grant(volume, OwnerEpoch(1), stale).is_err()
    );
    authority.shutdown()?;
    assert_eq!(
        control
            .controller_publish_volume(mk_pub(&next))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );

    let authority = serve(port)?;
    let exp = control
        .controller_publish_volume(mk_pub(&next))
        .await?
        .into_inner();
    assert_eq!(
        control
            .controller_publish_volume(mk_pub(&next))
            .await?
            .into_inner(),
        exp
    );
    let grant: PublishGrant = serde_json::from_str(&exp.publish_context["gamja.grant"])?;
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
        grant.routes.iter().map(|r| ShardId(r.shard)).collect(),
    )?;
    let fe = BlockFrontend::new(
        layout,
        Arc::new(owners),
        Grant {
            generation: 2,
            writer: [6; 16],
        },
    )?;
    let (off, p1, mut out) = (
        STRIPE_BYTES - SECTOR_BYTES as u64,
        vec![7; SECTOR_BYTES * 2],
        vec![0; SECTOR_BYTES * 2],
    );
    fe.write_and_flush(off, &p1)?;
    fe.read(off, &mut out)?;
    assert_eq!(out, p1);

    authority.shutdown()?;
    let rev_before = later.revoke_attempts.load(Ordering::Acquire);
    assert_eq!(
        control
            .controller_unpublish_volume(mk_unpub(&next))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    assert_eq!(later.revoke_attempts.load(Ordering::Acquire), rev_before);
    assert_eq!(
        control
            .create_volume(mk_create("second"))
            .await
            .unwrap_err()
            .code(),
        tonic::Code::Unavailable
    );
    assert!(
        control
            .controller_publish_volume(mk_pub(&old))
            .await
            .is_err()
    );
    let p2 = vec![8; SECTOR_BYTES * 2];
    fe.write_and_flush(off, &p2)?;
    fe.read(off, &mut out)?;
    assert_eq!(out, p2);

    let authority = serve(port)?;
    assert!(control.delete_volume(mk_del()).await.is_err());
    control.controller_unpublish_volume(mk_unpub(&next)).await?;
    assert!(fe.flush().is_err());
    control.delete_volume(mk_del()).await?;
    control.delete_volume(mk_del()).await?;
    assert!(control.create_volume(mk_create("first")).await.is_err());
    let id3 = control
        .create_volume(mk_create("second"))
        .await?
        .into_inner()
        .volume
        .unwrap()
        .volume_id;
    assert_ne!(id3, id);
    authority.shutdown()?;
    Ok(())
}

#[test]
fn relocated_stripe_keeps_its_data_and_previous_grant_stays_fenced() -> model::Result<()> {
    for live in [false, true] {
        let dir = tempfile::tempdir()?;
        let first = open_owner(&dir, "first", 1, 16 << 20)?;
        let second = open_owner(&dir, "second", 2, 16 << 20)?;
        let succ = open_owner(&dir, "successor", 1, 16 << 20)?;
        let (old_ep, next_ep, vol, cap) = (
            OwnerEpoch(1),
            OwnerEpoch(2),
            VolumeId([4; 16]),
            STRIPE_BYTES,
        );
        let old_g = Grant {
            generation: 1,
            writer: [5; 16],
        };
        let acc = |s, e, g| Access {
            volume: vol,
            shard: ShardId(s),
            owner_epoch: e,
            attachment: g,
        };
        for sh in [&first, &second] {
            sh.create(vol, old_ep, cap)?;
            sh.grant(vol, old_ep, old_g)?;
        }
        let exp = [7; SECTOR_BYTES];
        first.write_and_flush(acc(1, old_ep, old_g), 0, &exp)?;
        second.write_and_flush(acc(2, old_ep, old_g), 0, &exp)?;
        let node = format!("source@{}", config::hex(old_g.writer));
        if !live {
            first.revoke(vol, old_ep, old_g)?;
            second.revoke(vol, old_ep, old_g)?;
        }

        let (src, sib, dst) = (
            mk_route(&first, 1, 9401),
            mk_route(&second, 1, 9402),
            mk_route(&succ, 2, 9403),
        );
        let vid = config::hex(vol.0);
        let change = || RouteChange {
            volume: vid.clone(),
            source: src.clone(),
            destination: dst.clone(),
        };
        let intent = || LiveRelocation {
            change: change(),
            node: node.clone(),
            generation: old_g.generation,
        };
        let (state, cluster) = (dir.path().join("reloc.img"), [9; 16]);
        let att = if live {
            Attachment::Active(node.clone())
        } else {
            Attachment::Detached
        };
        Ledger::open(&state, &cluster)?.save(&mk_vol(
            &vid,
            "attached-data",
            cap * 2,
            [src.clone(), sib.clone()],
            1,
            att,
        ))?;
        let targets = || {
            mk_targets(
                cap,
                [
                    (src.clone(), first.clone() as Arc<dyn BlockAdmin>),
                    (sib.clone(), second.clone() as Arc<dyn BlockAdmin>),
                    (dst.clone(), succ.clone() as Arc<dyn BlockAdmin>),
                ],
            )
        };
        let open_ctrl = |t| {
            Control::new(
                Ledger::open(&state, &cluster)?,
                cluster,
                t,
                None,
                None,
                true,
            )
        };
        let ctrl = open_ctrl(targets())?;
        let ctrl = if live {
            ctrl.fence_live(intent())?;
            assert!(
                ctrl.publish(&vid, node.clone()).is_err() && ctrl.unpublish(&vid, &node).is_err()
            );
            assert!(ctrl.finish_live(intent()).is_err());
            drop(ctrl);
            let reopened = open_ctrl(targets())?;
            reopened.fence_live(intent())?;
            assert!(
                first.flush(acc(1, old_ep, old_g)).is_err()
                    && second.flush(acc(2, old_ep, old_g)).is_err()
            );
            reopened
        } else {
            assert!(ctrl.rebind(change()).is_err());
            ctrl
        };
        assert_eq!(first.move_volume_to(&succ, vol, old_ep)?, next_ep);
        let writer = if live {
            let g = ctrl.finish_live(intent())?;
            assert_eq!(g, ctrl.finish_live(intent())?);
            old_g.writer
        } else {
            ctrl.rebind(change())?;
            ctrl.rebind(change())?;
            [6; 16]
        };
        drop(ctrl);

        let mut live_t = targets();
        live_t.remove(&src.pool);
        let ctrl = open_ctrl(live_t)?;
        let pub_node = if live {
            node
        } else {
            format!("next@{}", config::hex(writer))
        };
        let g = ctrl.publish(&vid, pub_node).unwrap();
        assert_eq!((g.routes, g.generation), (vec![dst, sib], 2));
        assert!(
            first.write(acc(1, old_ep, old_g), 0, &exp).is_err()
                && succ.write(acc(1, next_ep, old_g), 0, &exp).is_err()
        );
        let mut data = [0; SECTOR_BYTES];
        succ.read(
            acc(
                1,
                next_ep,
                Grant {
                    generation: 2,
                    writer,
                },
            ),
            0,
            &mut data,
        )?;
        assert_eq!(data, exp);
    }
    Ok(())
}

#[test]
fn lane_publication_replays_both_owner_boundaries_with_the_same_writer() -> model::Result<()> {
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
            req: RelocationRequest,
            action: RelocationAction,
        ) -> model::Result<RelocationState> {
            let mut copy = self.copy.lock().unwrap();
            match action {
                RelocationAction::Prepare => {
                    *copy = Some(
                        self.owner
                            .prepare_owned_cow_relocation(self.target.clone(), req.source)?,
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
                    .completed_cow_relocation(&*self.target, req.source)?
                    .map_or(RelocationState::Idle, RelocationState::Published)),
                RelocationAction::Finish => {
                    let ep = copy.take().unwrap().finish()?;
                    if self.lose_finish.swap(false, Ordering::AcqRel) {
                        return Err(Error::OutcomeUnknown("cutover reply lost".into()));
                    }
                    Ok(RelocationState::Published(ep))
                }
                RelocationAction::Abort => unreachable!(),
            }
        }
    }

    let dir = tempfile::tempdir()?;
    let first = open_owner(&dir, "first", 1, 64 << 20)?;
    let second = open_owner(&dir, "second", 2, 64 << 20)?;
    let next = open_owner(&dir, "next", 1, 64 << 20)?;
    let (vol, grant, cap, old_ep) = (
        VolumeId([4; 16]),
        Grant {
            generation: 3,
            writer: [12; 16],
        },
        STRIPE_BYTES,
        OwnerEpoch(1),
    );
    let acc = Access {
        volume: vol,
        shard: ShardId(1),
        owner_epoch: old_ep,
        attachment: grant,
    };
    let (stat, new_acc) = (
        Access {
            shard: ShardId(2),
            ..acc
        },
        Access {
            owner_epoch: OwnerEpoch(2),
            ..acc
        },
    );
    for sh in [&first, &second] {
        sh.create(vol, old_ep, cap)?;
        sh.grant(vol, old_ep, grant)?;
    }
    let (src, sib, dst) = (
        mk_route(&first, 1, 9401),
        mk_route(&second, 1, 9402),
        mk_route(&next, 2, 9403),
    );
    let (vid, node) = (
        config::hex(vol.0),
        format!("worker@{}", config::hex(grant.writer)),
    );
    let request = LaneRelocation {
        id: config::hex([38; 16]),
        intent: LiveRelocation {
            change: RouteChange {
                volume: vid.clone(),
                source: src.clone(),
                destination: dst.clone(),
            },
            node: node.clone(),
            generation: grant.generation,
        },
    };
    let src_port: Arc<dyn BlockAdmin> = Arc::new(Source {
        owner: first.clone(),
        target: next.clone(),
        copy: Mutex::new(None),
        lose_finish: AtomicBool::new(true),
    });
    let dst_port: Arc<dyn BlockAdmin> = Interrupt::new(next.clone(), false, true);
    let (state, cluster) = (dir.path().join("lane.img"), [9; 16]);
    Ledger::open(&state, &cluster)?.save(&mk_vol(
        &vid,
        "managed-lane",
        2 * cap,
        [src.clone(), sib.clone()],
        grant.generation,
        Attachment::Active(node.clone()),
    ))?;
    let reopen = || {
        Control::new(
            Ledger::open(&state, &cluster)?,
            cluster,
            mk_targets(
                cap,
                [
                    (src.clone(), src_port.clone()),
                    (sib.clone(), second.clone() as Arc<dyn BlockAdmin>),
                    (dst.clone(), dst_port.clone()),
                ],
            ),
            None,
            None,
            true,
        )
    };

    let ctrl = reopen()?;
    let held = HeldLane {
        request: request.clone(),
        lane: 0,
    };
    assert!(ctrl.cut_over_lane(held.clone()).is_err());
    first.write_and_flush(acc, 0, &[11; SECTOR_BYTES])?;
    ctrl.prepare_lane(request.clone(), false)?;
    assert!(ctrl.unpublish(&vid, &node).is_err());
    first.write_and_flush(acc, 0, &[13; SECTOR_BYTES])?;
    ctrl.prepare_lane(request.clone(), true)?;
    assert!(
        ctrl.cut_over_lane(HeldLane {
            request: request.clone(),
            lane: 1
        })
        .is_err()
    );
    assert!(matches!(
        ctrl.cut_over_lane(held.clone()),
        Err(Error::OutcomeUnknown(_))
    ));
    assert!(first.flush(acc).is_err() && next.flush(new_acc).is_err());
    second.flush(stat)?;
    drop(ctrl);

    let ctrl = reopen()?;
    assert!(matches!(
        ctrl.cut_over_lane(held.clone()),
        Err(Error::OutcomeUnknown(_))
    ));
    second.flush(stat)?;
    next.flush(new_acc)?;
    drop(ctrl);

    let ctrl = reopen()?;
    let published = ctrl.cut_over_lane(held.clone())?;
    assert_eq!(
        (&published.routes, published.generation),
        (&vec![dst, sib], grant.generation)
    );
    assert_eq!(ctrl.cut_over_lane(held)?, published);
    assert!(ctrl.publish(&vid, node.clone()).is_err());
    let mut out = [0; SECTOR_BYTES];
    next.read(new_acc, 0, &mut out)?;
    assert_eq!(out, [13; SECTOR_BYTES]);
    second.write_and_flush(stat, 0, &[17; SECTOR_BYTES])?;
    let resumed = ResumedLane {
        request,
        grant: published.clone(),
    };
    ctrl.complete_lane(resumed.clone())?;
    ctrl.complete_lane(resumed)?;
    assert_eq!(ctrl.publish(&vid, node).unwrap(), published);
    Ok(())
}

fn block_capability() -> csi::VolumeCapability {
    csi::VolumeCapability {
        access_type: Some(csi::volume_capability::AccessType::Block(
            csi::volume_capability::BlockVolume {},
        )),
        access_mode: Some(csi::volume_capability::AccessMode {
            mode: csi::volume_capability::access_mode::Mode::SingleNodeWriter as i32,
        }),
    }
}

fn create_request(name: &str) -> Request<csi::CreateVolumeRequest> {
    Request::new(csi::CreateVolumeRequest {
        name: name.into(),
        volume_capabilities: vec![block_capability()],
        ..Default::default()
    })
}

struct GatedCreateAdmin {
    owner: Arc<NativeBlockShard>,
    on_create: Arc<dyn Fn(VolumeId) + Send + Sync>,
}

impl BlockAdmin for GatedCreateAdmin {
    fn shard(&self) -> ShardId {
        self.owner.shard()
    }
    fn pool_id(&self) -> [u8; 16] {
        self.owner.pool_id()
    }
    fn create(&self, v: VolumeId, e: OwnerEpoch, b: u64) -> model::Result<()> {
        (self.on_create)(v);
        self.owner.create(v, e, b)
    }
    fn grant(&self, v: VolumeId, e: OwnerEpoch, g: Grant) -> model::Result<()> {
        self.owner.grant(v, e, g)
    }
    fn revoke(&self, v: VolumeId, e: OwnerEpoch, g: Grant) -> model::Result<()> {
        self.owner.revoke(v, e, g)
    }
    fn delete(&self, v: VolumeId, e: OwnerEpoch) -> model::Result<()> {
        self.owner.delete(v, e)
    }
}

#[tokio::test]
async fn concurrent_create_volume_overlaps_distinct_volumes_and_rejects_same_volume()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let a = open_owner(&dir, "pool-a", 1, 16 << 20)?;
    let b = open_owner(&dir, "pool-b", 2, 16 << 20)?;
    let cluster = [11; 16];
    let state = dir.path().join("concurrent.img");

    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));

    // Only shard 1 gates so each CreateVolume hits the barrier once.
    let active_hook = active.clone();
    let peak_hook = peak.clone();
    let barrier_hook = barrier.clone();
    let entered_hook = entered_tx.clone();
    let release_hook = release_rx.clone();
    let gated_a: Arc<dyn BlockAdmin> = Arc::new(GatedCreateAdmin {
        owner: a.clone(),
        on_create: Arc::new(move |_| {
            let now = active_hook.fetch_add(1, Ordering::AcqRel) + 1;
            peak_hook.fetch_max(now, Ordering::AcqRel);
            let is_first = entered_hook.lock().unwrap().take().is_some_and(|tx| {
                let _ = tx.send(());
                true
            });
            barrier_hook.wait();
            if is_first {
                release_hook.lock().unwrap().recv().unwrap();
            }
            active_hook.fetch_sub(1, Ordering::AcqRel);
        }),
    });

    let ctrl = Control::new(
        Ledger::open(&state, &cluster)?,
        cluster,
        mk_targets(
            MIN_VOLUME * 4,
            [
                (mk_route(&a, 1, 9501), gated_a),
                (mk_route(&b, 1, 9502), b.clone() as Arc<dyn BlockAdmin>),
            ],
        ),
        None,
        None,
        false,
    )?;
    let controller = Arc::new(Controller::from_control(ctrl));

    let c1 = controller.clone();
    let task_a = tokio::spawn(async move { c1.create_volume(create_request("vol-a")).await });
    entered_rx.await?;

    // Same volume (both CreateVolume and DeleteVolume) must be rejected while in-flight.
    let dup_create = controller.create_volume(create_request("vol-a")).await;
    assert_eq!(dup_create.unwrap_err().code(), tonic::Code::Aborted);
    let vol_a_id = controller.control.volume_id("vol-a");
    let concurrent_delete = controller
        .delete_volume(Request::new(csi::DeleteVolumeRequest {
            volume_id: vol_a_id.clone(),
            ..Default::default()
        }))
        .await;
    assert_eq!(concurrent_delete.unwrap_err().code(), tonic::Code::Aborted);

    // Unrelated Volume B must enter BlockAdmin::create concurrently and release the 2-party barrier.
    let c2 = controller.clone();
    let task_b = tokio::spawn(async move { c2.create_volume(create_request("vol-b")).await });
    let id_b = task_b.await??.into_inner().volume.unwrap().volume_id;
    release_tx.send(())?;
    let id_a = task_a.await??.into_inner().volume.unwrap().volume_id;

    assert_eq!(id_a, vol_a_id);
    assert_ne!(id_a, id_b);
    assert_eq!(peak.load(Ordering::Acquire), 2);
    Ok(())
}

#[tokio::test]
async fn concurrent_create_volume_enforces_capacity_budget_atomically()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let a = open_owner(&dir, "cap-a", 1, 16 << 20)?;
    let b = open_owner(&dir, "cap-b", 2, 16 << 20)?;
    let cluster = [12; 16];
    let state = dir.path().join("capacity.img");

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));

    let entered_hook = entered_tx.clone();
    let release_hook = release_rx.clone();
    let slow_a: Arc<dyn BlockAdmin> = Arc::new(GatedCreateAdmin {
        owner: a.clone(),
        on_create: Arc::new(move |_| {
            if let Some(tx) = entered_hook.lock().unwrap().take() {
                let _ = tx.send(());
                release_hook.lock().unwrap().recv().unwrap();
            }
        }),
    });

    // Pool capacity fits exactly ONE MIN_VOLUME across the two owners.
    let ctrl = Control::new(
        Ledger::open(&state, &cluster)?,
        cluster,
        mk_targets(
            MIN_VOLUME / 2,
            [
                (mk_route(&a, 1, 9511), slow_a),
                (mk_route(&b, 1, 9512), b.clone() as Arc<dyn BlockAdmin>),
            ],
        ),
        None,
        None,
        false,
    )?;
    let controller = Arc::new(Controller::from_control(ctrl));

    let c1 = controller.clone();
    let task_a = tokio::spawn(async move { c1.create_volume(create_request("cap-a")).await });
    entered_rx.await?;

    // Volume A has reserved capacity atomically before releasing the ledger lock;
    // Volume B runs concurrently on the KeyedGate and must observe ResourceExhausted.
    let second = controller.create_volume(create_request("cap-b")).await;
    assert_eq!(second.unwrap_err().code(), tonic::Code::ResourceExhausted);

    release_tx.send(())?;
    task_a.await??;
    Ok(())
}

#[tokio::test]
async fn cancelled_create_volume_keeps_per_volume_gate_until_blocking_io_completes()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let a = open_owner(&dir, "cancel-a", 1, 16 << 20)?;
    let b = open_owner(&dir, "cancel-b", 2, 16 << 20)?;
    let cluster = [13; 16];
    let state = dir.path().join("cancel.img");

    let target_vol_id = {
        let mut body = cluster.to_vec();
        body.extend_from_slice(b"cancel-a");
        let hash = model::ChunkId::from_bytes(&body);
        let mut prefix = [0u8; 16];
        prefix.copy_from_slice(&hash.0[..16]);
        VolumeId(prefix)
    };

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
    let finished_tx = Arc::new(Mutex::new(Some(finished_tx)));

    let entered_hook = entered_tx.clone();
    let release_hook = release_rx.clone();
    let finished_hook = finished_tx.clone();
    let gated_a: Arc<dyn BlockAdmin> = Arc::new(GatedCreateAdmin {
        owner: a.clone(),
        on_create: Arc::new(move |vol| {
            if vol == target_vol_id
                && let Some(tx) = entered_hook.lock().unwrap().take()
            {
                let _ = tx.send(());
                release_hook.lock().unwrap().recv().unwrap();
                if let Some(done) = finished_hook.lock().unwrap().take() {
                    let _ = done.send(());
                }
            }
        }),
    });

    let ctrl = Control::new(
        Ledger::open(&state, &cluster)?,
        cluster,
        mk_targets(
            MIN_VOLUME * 4,
            [
                (mk_route(&a, 1, 9521), gated_a),
                (mk_route(&b, 1, 9522), b.clone() as Arc<dyn BlockAdmin>),
            ],
        ),
        None,
        None,
        false,
    )?;
    let controller = Arc::new(Controller::from_control(ctrl));

    let c1 = controller.clone();
    let caller = tokio::spawn(async move { c1.create_volume(create_request("cancel-a")).await });
    entered_rx.await?;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());

    // Cancelled client RPC must still keep cancel-a gated until blocking create finishes.
    let retry_while_busy = controller.create_volume(create_request("cancel-a")).await;
    assert_eq!(retry_while_busy.unwrap_err().code(), tonic::Code::Aborted);

    // Unrelated Volume B succeeds concurrently while cancel-a is still finishing.
    let other_id = controller
        .create_volume(create_request("cancel-b"))
        .await?
        .into_inner()
        .volume
        .unwrap()
        .volume_id;
    assert_ne!(other_id, config::hex(target_vol_id.0));

    release_tx.send(())?;
    finished_rx.await?;

    // Once the cancelled blocking operation drains, idempotent retry succeeds.
    loop {
        match controller.create_volume(create_request("cancel-a")).await {
            Ok(resp) => {
                assert_eq!(
                    resp.into_inner().volume.unwrap().volume_id,
                    config::hex(target_vol_id.0)
                );
                break;
            }
            Err(status) if status.code() == tonic::Code::Aborted => {
                tokio::task::yield_now().await;
            }
            Err(status) => return Err(status.into()),
        }
    }
    Ok(())
}

#[test]
fn a3_deleted_ledger_entries_and_witnesses_purge_on_ttl_and_bound()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let state = dir.path().join("ctrl.img");
    let cluster = [9u8; 16];
    let a = open_owner(&dir, "pool-1", 1, 512 << 20)?;
    let b = open_owner(&dir, "pool-2", 2, 512 << 20)?;
    let r1 = mk_route(&a, 1, 9601);
    let r2 = mk_route(&b, 1, 9602);

    let mut r1_reloc = r1.clone();
    r1_reloc.epoch = 2;

    // 1. Direct Ledger::purge_deleted test: expired TTL + bounded tombstone cap + witness cleanup.
    let ledger = Ledger::open(&state, &cluster)?;
    for i in 1..=5u64 {
        let id = format!("{i:032x}");
        let mut vol = mk_vol(
            &id,
            &format!("vol-{i}"),
            MIN_VOLUME,
            [r1_reloc.clone(), r2.clone()],
            1,
            Attachment::Detached,
        );
        vol.phase = Phase::Deleted;
        vol.deleted_at_ms = Some(i * 1_000);
        ledger.publish_relocation(
            &vol,
            0,
            placement::PublishedOwner {
                source: config::identity(&r2.pool)?,
                destination: config::identity(&r1_reloc.pool)?,
                epoch: r1_reloc.epoch,
            },
        )?;
    }
    // At now=62_500, ttl=60_000: 1,2 are expired (age >= 60_000) and 3,4,5 remain; cap=2 evicts 3.
    let purged = ledger.purge_deleted(62_500, 60_000, 2)?;
    assert_eq!(purged, 3);
    for purged_i in 1..=3u64 {
        assert!(!ledger.has_witness(&format!("{purged_i:032x}"), 0)?);
    }
    for kept_i in 4..=5u64 {
        assert!(ledger.has_witness(&format!("{kept_i:032x}"), 0)?);
    }
    let mut remaining = Vec::new();
    ledger.visit(|v| {
        remaining.push(v.name);
        Ok(())
    })?;
    remaining.sort();
    assert_eq!(remaining, vec!["vol-4", "vol-5"]);
    drop(ledger);

    // 2. End-to-end Control churn > MAX_DELETED_TOMBSTONES keeps ledger bounded and active count 0.
    let churn_state = dir.path().join("churn.img");
    let ledger2 = Ledger::open(&churn_state, &cluster)?;
    let control = Control::new(
        ledger2,
        cluster,
        mk_targets(
            512 << 20,
            [
                (r1.clone(), a.clone() as Arc<dyn BlockAdmin>),
                (r2.clone(), b.clone() as Arc<dyn BlockAdmin>),
            ],
        ),
        None,
        None,
        false,
    )?;
    let total_cycles = super::ledger::MAX_DELETED_TOMBSTONES + 12;
    for i in 0..total_cycles {
        let name = format!("churn-{i}");
        let (vid, _) = control
            .create(name, MIN_VOLUME, MIN_VOLUME)
            .map_err(|e| format!("create {i} failed: {e:?}"))?;
        control
            .delete(&vid)
            .map_err(|e| format!("delete {i} failed: {e:?}"))?;
    }
    drop(control);

    let reopened = Ledger::open(&churn_state, &cluster)?;
    let mut total_entries = 0usize;
    reopened.visit(|v| {
        assert_eq!(v.phase, Phase::Deleted);
        total_entries += 1;
        Ok(())
    })?;
    assert_eq!(total_entries, super::ledger::MAX_DELETED_TOMBSTONES);
    Ok(())
}
