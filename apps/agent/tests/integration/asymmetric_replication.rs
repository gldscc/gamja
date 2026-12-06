//! Real multi-node TCP/mTLS end-to-end, SIGKILL catch-up, Tier 1 fault-injection,
//! Tier 2 `RS(2,1)` / `LRC(12,2,2)` repair, auto-seal, and orphan GC durability tests.
#![allow(clippy::disallowed_methods)]

use super::{ProcessGuard, env_cfg, free_addrs, gid, http_get, make_target, rid, sid, sign_leaf};
use contracts::{
    ObjectService,
    agent::{AgentAdmin, SealSegmentRequest},
    block::{Access, Attachment, BlockAdmin, BlockOwner, SECTOR_BYTES, VolumeId},
    replication::{
        AuthorityTerm, ErasureScheme, QuorumReplica, ReadFenceReply, ReadFenceRequest,
        ReplicaGroupId, ReplicaId, ReplicaRole, ShardDigest, ShardKey, ShardMeta, ShardStore,
        StripeState,
    },
    routing::{OwnerEpoch, ShardId},
};
use gamja_agent::{AgentConfig, AgentNode, config::EcSettings};
use model::{DatasetId, Error, ObjectCondition, Result};
use pki::{CaAuthority, PeerRole, now_secs};
use pool::{
    Pool,
    approval::{Owner, Runtime},
};
use replication::{
    ApprovalApplyPort, CatchupLog, ErasureReader, LocalShardStore, QuorumConfig, QuorumCoordinator,
    QuorumPeer, ReplState, ReplicaApplier, ReplicatedLog, SealRequest, SegmentSealer,
    read_closed_segment_bytes, segment_id_for_ref,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use transport::{
    AgentClient, BlockClient, ClientConfig, ObjectClient, ReplicationClient, ServerConfig,
    ServerHandle, bootstrap::write_pki_files_atomic, start_replication,
};
use volume::Limits;

const TOK: &str = "gamja-asymmetric-replication-test-token-32b";
const WRITER_HEX: &str = "11223344556677889900aabbccddeeff";
const WRITER_ID: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];
const VOL_ID: VolumeId = VolumeId([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);

fn pat(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(31)) ^ ((i >> 8) as u8))
        .collect()
}
fn acc(writer: [u8; 16]) -> Access {
    let attachment = Attachment {
        generation: 1,
        writer,
    };
    Access {
        volume: VOL_ID,
        shard: ShardId(1),
        owner_epoch: OwnerEpoch(1),
        attachment,
    }
}
fn rf(group: ReplicaGroupId, term: u64, leader: u8, read_order: u64) -> ReadFenceRequest {
    ReadFenceRequest {
        group,
        term: AuthorityTerm(term),
        leader: rid(leader),
        read_order,
    }
}
fn put_u(rt: &Arc<Runtime>, ds: u64, k: &str, v: &[u8]) -> Result<()> {
    rt.user_objects()
        .put_object_bytes(DatasetId(ds), k, v, ObjectCondition::Missing, &[])?;
    Ok(())
}

pub(crate) fn open_shared_rt(image: &Path) -> Result<Arc<Runtime>> {
    let (dl, p) = (
        Instant::now() + Duration::from_secs(2),
        [image.to_path_buf()],
    );
    loop {
        match Owner::open_for_serving(&p, None, Limits::default()) {
            Ok(o) => return Ok(o.into_runtime()),
            Err(Error::Conflict(m)) if m.contains("already owned") && Instant::now() < dl => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
}

pub(crate) struct QuorumTcpCluster {
    pub(crate) img_p: PathBuf,
    pub(crate) img_f1: PathBuf,
    pub(crate) rt_p: Arc<Runtime>,
    pub(crate) rt_f1: Arc<Runtime>,
    pub(crate) rt_f2: Arc<Runtime>,
    pub(crate) st_p: Arc<ReplState>,
    pub(crate) coord: Arc<QuorumCoordinator>,
    pub(crate) srv_f1: Option<ServerHandle>,
    pub(crate) srv_f2: Option<ServerHandle>,
    pub(crate) cli_f1: Arc<ReplicationClient>,
    pub(crate) cli_f2: Arc<ReplicationClient>,
    worker: Option<thread::JoinHandle<Result<()>>>,
}
impl QuorumTcpCluster {
    pub(crate) fn start(
        dir: &Path,
        grp: ReplicaGroupId,
        term: AuthorityTerm,
        tok: &str,
        cap: u64,
        fol: bool,
    ) -> Result<Self> {
        let (img_p, img_f1, img_f2) = (dir.join("p.img"), dir.join("f1.img"), dir.join("f2.img"));
        for p in [&img_p, &img_f1, &img_f2] {
            drop(Pool::create_image(p, cap, Limits::default())?);
        }
        let (rt_p, rt_f1, rt_f2) = (
            open_shared_rt(&img_p)?,
            open_shared_rt(&img_f1)?,
            open_shared_rt(&img_f2)?,
        );
        if fol {
            rt_f1.set_follower_mode();
            rt_f2.set_follower_mode();
        }
        let st_p = Arc::new(ReplState::new(rt_p.pool().raw_store()));
        let mk_srv = |id, rt: &Arc<Runtime>, tag| -> Result<ServerHandle> {
            let raw = rt.pool().raw_store();
            let cl = Arc::new(CatchupLog::open(dir.join(tag), raw.clone(), 4 << 20)?);
            let app = Arc::new(ReplicaApplier::new(
                grp,
                rid(id),
                rt.clone(),
                Arc::new(ReplState::new(raw)),
                cl,
            )?);
            start_replication(ServerConfig::loopback(0, tok), Some(app), None)
        };
        let (srv_f1, srv_f2) = (mk_srv(2, &rt_f1, "cl-f1")?, mk_srv(3, &rt_f2, "cl-f2")?);
        let mk_cli = |id, a| -> Result<Arc<ReplicationClient>> {
            let mut c = ClientConfig::new(a, tok);
            c.timeout = Duration::from_secs(2);
            Ok(Arc::new(ReplicationClient::with_config(rid(id), c)?))
        };
        let (cli_f1, cli_f2) = (mk_cli(2, srv_f1.address())?, mk_cli(3, srv_f2.address())?);
        let mut qcfg = QuorumConfig::new(grp, rid(1), term);
        qcfg.rpc_timeout = Duration::from_secs(2);
        let cl_p = Arc::new(CatchupLog::open(
            dir.join("cl-p"),
            rt_p.pool().raw_store(),
            4 << 20,
        )?);
        let peers = vec![
            QuorumPeer {
                replica: rid(2),
                node: "f1".into(),
                client: cli_f1.clone(),
            },
            QuorumPeer {
                replica: rid(3),
                node: "f2".into(),
                client: cli_f2.clone(),
            },
        ];
        let journal_p: Arc<dyn ApprovalApplyPort> = rt_p.clone();
        let log_p = ReplicatedLog::new(grp, rid(1), &journal_p, cl_p)?;
        let coord = QuorumCoordinator::new(qcfg, peers, st_p.clone(), log_p)?;
        rt_p.attach_quorum(coord.clone())?;
        let r = rt_p.clone();
        let worker = thread::spawn(move || -> Result<()> {
            while !r.is_closed_and_idle()? {
                match r.dispatch_batch(Duration::from_millis(10)) {
                    Ok(_) => {}
                    Err(Error::OutcomeUnknown(_)) => break,
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        });
        Ok(Self {
            img_p,
            img_f1,
            rt_p,
            rt_f1,
            rt_f2,
            st_p,
            coord,
            srv_f1: Some(srv_f1),
            srv_f2: Some(srv_f2),
            cli_f1,
            cli_f2,
            worker: Some(worker),
        })
    }
    pub(crate) fn shutdown(mut self) -> Result<()> {
        let _ = self.rt_p.close_admission();
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
        self.coord.shutdown();
        for s in [self.srv_f1.take(), self.srv_f2.take()]
            .into_iter()
            .flatten()
        {
            s.shutdown()?;
        }
        Ok(())
    }
}

pub(crate) struct CountingShardStore {
    inner: Arc<LocalShardStore>,
    reads: AtomicUsize,
}
impl CountingShardStore {
    pub(crate) fn new(inner: Arc<LocalShardStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            reads: AtomicUsize::new(0),
        })
    }
    pub(crate) fn reset(&self) {
        self.reads.store(0, Ordering::Release);
    }
    pub(crate) fn reads(&self) -> usize {
        self.reads.load(Ordering::Acquire)
    }
}
impl ShardStore for CountingShardStore {
    fn replica_id(&self) -> ReplicaId {
        self.inner.replica_id()
    }
    fn put_shard(&self, m: ShardMeta, i: &mut dyn Read) -> Result<()> {
        self.inner.put_shard(m, i)
    }
    fn get_shard(&self, k: ShardKey, o: &mut dyn Write) -> Result<ShardMeta> {
        self.reads.fetch_add(1, Ordering::AcqRel);
        self.inner.get_shard(k, o)
    }
    fn get_shard_range(
        &self,
        k: ShardKey,
        off: u64,
        len: u64,
        o: &mut dyn Write,
    ) -> Result<ShardMeta> {
        self.reads.fetch_add(1, Ordering::AcqRel);
        self.inner.get_shard_range(k, off, len, o)
    }
    fn head_shard(&self, k: ShardKey, v: bool) -> Result<ShardMeta> {
        self.inner.head_shard(k, v)
    }
    fn delete_shard(&self, k: ShardKey) -> Result<()> {
        self.inner.delete_shard(k)
    }
}

struct NodeFix {
    image: PathBuf,
    cfg_path: PathBuf,
    config: AgentConfig,
    shards: PathBuf,
}

#[allow(clippy::too_many_arguments)]
fn prep_node(
    base: &Path,
    idx: usize,
    role: &str,
    bind: SocketAddr,
    writer: [u8; 16],
    peers: &[(usize, SocketAddr)],
    tls: Option<&Path>,
    cap: u64,
) -> NodeFix {
    let root = base.join(format!("node-{idx}"));
    fs::create_dir_all(&root).unwrap();
    let image = root.join("pool.img");
    {
        let blk = Pool::create_image(&image, cap, Limits::default())
            .unwrap()
            .block_owner(ShardId(1));
        blk.create(VOL_ID, OwnerEpoch(1), (32 * SECTOR_BYTES) as u64)
            .unwrap();
        blk.grant(
            VOL_ID,
            OwnerEpoch(1),
            Attachment {
                generation: 1,
                writer,
            },
        )
        .unwrap();
    }
    let shards = root.join("shards");
    let peers_toml: String = peers.iter().map(|&(pi, pa)| format!(
        "\n[[replication.peers]]\nreplica_id=\"{}\"\nnode=\"node-{pi}\"\nrack=\"rack-{pi}\"\naddress=\"{pa}\"\nquorum=true\n",
        rid(pi as u8).to_hex()
    )).collect();
    let tls_l = tls
        .map(|p| format!("tls_dir={:?}\n", p.to_str().unwrap()))
        .unwrap_or_default();
    let lw_l = if tls.is_none() {
        format!("local_writer=\"{WRITER_HEX}\"\n")
    } else {
        String::new()
    };
    let txt = format!(
        "node_id=\"node-{idx}\"\nrack=\"rack-{idx}\"\nreplica_id=\"{}\"\ndevices=[{:?}]\nrpc_bind=\"{bind}\"\nheartbeat_interval_ms=5000\nmax_blocking_workers=4\ntoken=\"{TOK}\"\nallow_console_admin=true\nbuckets_enabled=false\nshares_enabled=false\n{tls_l}[gc]\ninterval_secs=0\nscrub_interval_secs=0\n[block]\nshard=1\n{lw_l}[replication]\nreplica_id=\"{}\"\ngroup_id=\"{}\"\nrole=\"{role}\"\nterm=1\nshard_directory={:?}\ncatchup_directory={:?}\nmax_catchup_bytes={}\nrpc_timeout_ms=2500\n[replication.reconcile]\ngrace_window_secs=0\nsweep_interval_ms=0\nverify_checksums_on_scrub=true\n{peers_toml}",
        rid(idx as u8).to_hex(),
        image.to_str().unwrap(),
        rid(idx as u8).to_hex(),
        gid(1).to_hex(),
        shards.to_str().unwrap(),
        root.join("catchup").to_str().unwrap(),
        64u64 << 20
    );
    let mut config: AgentConfig = toml::from_str(&txt).unwrap();
    config.network.metrics_bind = None;
    let cfg_path = root.join("agent.toml");
    fs::write(&cfg_path, &txt).unwrap();
    NodeFix {
        image,
        cfg_path,
        config,
        shards,
    }
}

fn find_shard(root: &Path) -> Option<PathBuf> {
    for b in fs::read_dir(root).ok()?.flatten() {
        if !b.file_type().ok()?.is_dir() {
            continue;
        }
        for e in fs::read_dir(b.path()).ok()?.flatten() {
            if e.file_name()
                .to_str()
                .is_some_and(|n| n.ends_with(".shard") && !n.starts_with(".tmp-"))
            {
                return Some(e.path());
            }
        }
    }
    None
}

pub(crate) fn flip_shard_byte(path: &Path, off: u64) {
    let mut f = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .unwrap();
    let mut b = [0u8; 1];
    f.seek(SeekFrom::Start(off)).unwrap();
    f.read_exact(&mut b).unwrap();
    b[0] ^= 0xa5;
    f.seek(SeekFrom::Start(off)).unwrap();
    f.write_all(&b).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn three_node_daemon_mtls_quorum_sigkill_catchup_rs_bitrot_heal_and_auth() {
    let dir = tempfile::tempdir().unwrap();
    let now = now_secs();
    let (_, ca) = CaAuthority::generate("repl-test-ca", now).unwrap();
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let ndirs: Vec<_> = (1..=3usize)
        .map(|i| {
            let (c, k) = sign_leaf(
                &ca,
                now,
                i as u64 + 1,
                PeerRole::Agent,
                &format!("node-{i}"),
            )
            .unwrap();
            let d = dir.path().join(format!("pki-{i}"));
            write_pki_files_atomic(&d, &ca_pem, &c, &k).unwrap();
            d
        })
        .collect();
    let (ag_c, ag_k) = sign_leaf(&ca, now, 10, PeerRole::Agent, "peer-probe").unwrap();
    let (adm_c, adm_k) = sign_leaf(&ca, now, 11, PeerRole::CliAdmin, "cli-adm").unwrap();
    let (csi_c, csi_k) = sign_leaf(&ca, now, 12, PeerRole::CsiNode, "csi-1").unwrap();
    let csi_w = pki::peer_writer_identity(&csi_c).unwrap();
    let (_, bad_ca) = CaAuthority::generate("untrusted", now).unwrap();
    let (rog_c, rog_k) = sign_leaf(&bad_ca, now, 20, PeerRole::Agent, "rogue").unwrap();

    let a = free_addrs(3);
    let ps: [&[(usize, SocketAddr)]; 3] = [
        &[(2, a[1]), (3, a[2])],
        &[(1, a[0]), (3, a[2])],
        &[(1, a[0]), (2, a[1])],
    ];
    let ns: Vec<_> = (0..3)
        .map(|i| {
            prep_node(
                dir.path(),
                i + 1,
                if i == 0 { "primary" } else { "follower" },
                a[i],
                csi_w,
                ps[i],
                Some(&ndirs[i]),
                64 << 20,
            )
        })
        .collect();
    let tls_adm = Some((ca_pem.as_slice(), adm_c.as_slice(), adm_k.as_slice()));
    let (mut p2, mut p3) = (
        ProcessGuard::spawn(&ns[1].cfg_path),
        ProcessGuard::spawn(&ns[2].cfg_path),
    );
    p2.wait_ready(a[1], TOK, tls_adm);
    p3.wait_ready(a[2], TOK, tls_adm);
    let primary = AgentNode::start(ns[0].config.clone()).unwrap();

    let mk_adm = |addr| {
        AgentClient::with_tls(ClientConfig::new(addr, TOK), &ca_pem, &adm_c, &adm_k).unwrap()
    };
    let adm1 = mk_adm(a[0]);
    let st1 = adm1.replication_status().unwrap().unwrap();
    assert!(
        st1.role == ReplicaRole::Primary
            && st1.term == AuthorityTerm(1)
            && !st1.fenced
            && st1.peers.len() == 2
    );

    let access = acc(csi_w);
    let cli = BlockClient::with_tls(ClientConfig::new(a[0], TOK), &ca_pem, &csi_c, &csi_k).unwrap();
    let (pa, pb) = (pat(8 * SECTOR_BYTES, 0x11), pat(8 * SECTOR_BYTES, 0x42));
    cli.write(access, 0, &pa).unwrap();
    cli.flush(access).unwrap();
    let oa = adm1.replication_status().unwrap().unwrap().committed_order;
    assert!(oa >= 1);

    let seg = sid(0x2a);
    let m = primary
        .seal_segment_bytes(seg, &pat(192 * 1024, 0x73), Some(ErasureScheme::RS_2_1))
        .unwrap();
    assert!(m.manifest_epoch == 1 && m.hot_local_released && m.shards.len() == 3);
    flip_shard_byte(&find_shard(&ns[1].shards).unwrap(), 4096 + 17);
    let h = adm1.trigger_reconcile().unwrap();
    assert!(
        (
            h.stripes_scanned,
            h.stripes_repaired,
            h.corrupt_shards_healed
        ) == (1, 1, 1)
            && h.brake_triggered.is_none()
    );
    let ok = adm1.trigger_reconcile().unwrap();
    assert!(
        (ok.stripes_healthy, ok.stripes_degraded, ok.shards_repaired) == (1, 0, 0)
            && mk_adm(a[1]).trigger_reconcile().is_err()
    );

    let k0 = ShardKey {
        segment: seg,
        shard_index: 0,
    };
    assert!(matches!(
        ReplicationClient::with_tls(
            rid(1),
            ClientConfig::new(a[0], "wrong-bearer-token-of-at-least-32-bytes"),
            &ca_pem,
            &ag_c,
            &ag_k
        )
        .unwrap()
        .head_shard(k0, false),
        Err(Error::Unauthorized)
    ));
    assert!(
        ReplicationClient::with_tls(
            rid(1),
            ClientConfig::new(a[0], TOK),
            &ca_pem,
            &rog_c,
            &rog_k
        )
        .unwrap()
        .head_shard(k0, false)
        .is_err()
    );
    assert!(matches!(
        ReplicationClient::with_tls(rid(1), ClientConfig::new(a[0], TOK), &ca_pem, &ag_c, &ag_k)
            .unwrap()
            .read_fence(rf(gid(1), 1, 1, 1))
            .unwrap(),
        ReadFenceReply::Confirmed {
            term: AuthorityTerm(1),
            ..
        }
    ));

    let oa = adm1.replication_status().unwrap().unwrap().committed_order;
    p3.kill_and_wait();
    cli.write(access, (8 * SECTOR_BYTES) as u64, &pb).unwrap();
    cli.flush(access).unwrap();
    let ob = adm1.replication_status().unwrap().unwrap().committed_order;
    assert!(ob > oa);
    let mut p3 = ProcessGuard::spawn(&ns[2].cfg_path);
    p3.wait_ready(a[2], TOK, tls_adm);
    assert_eq!(
        mk_adm(a[2])
            .replication_status()
            .unwrap()
            .unwrap()
            .applied_order,
        ob
    );

    drop(cli);
    primary.shutdown().unwrap();
    p2.terminate_and_wait();
    p3.terminate_and_wait();

    let exp = [pa, pb].concat();
    for f in &ns {
        let off = pool::OfflinePool::open(std::slice::from_ref(&f.image), None, Limits::default())
            .unwrap();
        let mut got = vec![0u8; exp.len()];
        off.block_owner(ShardId(1))
            .read(access, 0, &mut got)
            .unwrap();
        assert_eq!(got, exp);
        let ss = ReplState::new(off.raw_store())
            .list_stripe_manifests(None, 64)
            .unwrap();
        assert!(
            ss.len() == 1
                && ss[0].manifest_epoch == 2
                && ss[0].state == StripeState::Sealed
                && find_shard(&f.shards).is_some()
        );
    }
}

#[test]
fn tier1_quorum_fault_injection_and_tier2_lrc_12_2_2_over_tcp() -> Result<()> {
    // 1. Real TCP 2-down fail-closed + ReadFence higher-term durable step-down.
    {
        let dir = tempfile::tempdir()?;
        let mut c =
            QuorumTcpCluster::start(dir.path(), gid(2), AuthorityTerm(1), TOK, 64 << 20, false)?;
        put_u(&c.rt_p, 21, "k1", b"alpha")?;
        assert_eq!(
            (
                c.rt_p.last_order(),
                c.rt_f1.last_order(),
                c.rt_f2.last_order()
            ),
            (1, 1, 1)
        );
        c.srv_f2.take().unwrap().shutdown()?;
        put_u(&c.rt_p, 21, "k2", b"beta")?;
        assert_eq!((c.rt_p.last_order(), c.rt_f1.last_order()), (2, 2));
        c.srv_f1.take().unwrap().shutdown()?;
        let (vis, ord) = (c.rt_p.visible_sequences(), c.rt_p.last_order());
        assert!(matches!(
            put_u(&c.rt_p, 21, "k3", b"gamma"),
            Err(Error::OutcomeUnknown(_))
        ));
        // The failed approval stays a durable, invisible log entry of the fenced journal.
        assert!(
            c.rt_p.visible_sequences() == vis
                && c.rt_p.last_order() == ord + 1
                && c.rt_p.require_healthy().is_err()
        );
        c.shutdown()?;
    }
    {
        let dir = tempfile::tempdir()?;
        let grp = gid(3);
        let c = QuorumTcpCluster::start(dir.path(), grp, AuthorityTerm(2), TOK, 64 << 20, false)?;
        put_u(&c.rt_p, 22, "ok", b"ok")?;
        c.rt_p.read_fence()?;
        for cli in [&c.cli_f1, &c.cli_f2] {
            assert!(matches!(
                cli.read_fence(rf(grp, 3, 4, 1))?,
                ReadFenceReply::Confirmed {
                    term: AuthorityTerm(3),
                    ..
                }
            ));
        }
        assert!(
            matches!(c.rt_p.read_fence(), Err(Error::Conflict(_)))
                && c.coord.is_stepped_down()
                && c.coord.current_term() == AuthorityTerm(3)
        );
        assert!(matches!(
            put_u(&c.rt_p, 22, "no", b"no"),
            Err(Error::Conflict(_))
        ));
        let (img_p, st_p) = (c.img_p.clone(), c.st_p.clone());
        c.shutdown()?;
        assert_eq!(st_p.load_meta()?.unwrap().current_term, AuthorityTerm(3));
        drop(st_p);
        let rt2 = open_shared_rt(&img_p)?;
        let raw = rt2.pool().raw_store();
        let cl2 = Arc::new(CatchupLog::open(
            dir.path().join("cl-p"),
            raw.clone(),
            4 << 20,
        )?);
        let q = QuorumConfig::new(grp, rid(1), AuthorityTerm(2));
        let journal2: Arc<dyn ApprovalApplyPort> = rt2.clone();
        let log2 = ReplicatedLog::new(grp, rid(1), &journal2, cl2)?;
        assert!(matches!(
            QuorumCoordinator::new(q, vec![], Arc::new(ReplState::new(raw)), log2),
            Err(Error::Conflict(_))
        ));
    }
    // 2. Real TCP Tier 2 LRC(12,2,2) seal + exact k/l=6 local XOR repair + 3-shard degraded read.
    {
        let dir = tempfile::tempdir()?;
        let store = Pool::create_image(dir.path().join("meta.img"), 64 << 20, Limits::default())?
            .raw_store();
        let rs = Arc::new(ReplState::new(store.clone()));
        let (mut cs, mut ss, mut ts, mut map) = (vec![], vec![], vec![], BTreeMap::new());
        for i in 1..=16u8 {
            let l = Arc::new(LocalShardStore::open(
                rid(i),
                dir.path().join(format!("s-{i:02}")),
                store.clone(),
            )?);
            let c = CountingShardStore::new(l);
            let s = start_replication(ServerConfig::loopback(0, TOK), None, Some(c.clone()))?;
            map.insert(
                rid(i),
                Arc::new(ReplicationClient::with_config(
                    rid(i),
                    ClientConfig::new(s.address(), TOK),
                )?) as Arc<dyn ShardStore>,
            );
            ts.push(make_target(i, 4));
            cs.push(c);
            ss.push(Some(s));
        }
        let (seg, data) = (sid(0x55), pat(384 * 1024, 0x91));
        let exclude = BTreeSet::new();
        let req = SealRequest {
            group: gid(5),
            segment: seg,
            scheme: ErasureScheme::LRC_12_2_2,
            targets: &ts,
            exclude_replicas: &exclude,
            stores: &map,
            manifests: rs.as_ref(),
        }
        .with_cluster_map(None);
        let m =
            SegmentSealer::new(store.clone(), dir.path().join("scr"))?.seal_bytes(&data, req)?;
        let s0 = (m.shards[0].replica.0[15] - 1) as usize;
        ss[s0].take().unwrap().shutdown()?;
        cs.iter().for_each(|c| c.reset());
        let reader = ErasureReader::new(store, map);
        let mut rep0 = Vec::new();
        let rr = reader.read_shard_repaired(&m, 0, &mut rep0)?;
        assert!(
            rep0 == data[..32 * 1024]
                && rr.degraded
                && rr.local_lrc_repair
                && rr.shards_read.len() == 6
        );
        assert_eq!(cs.iter().map(|c| c.reads()).sum::<usize>(), 6);
        for s in [6, 14] {
            ss[(m.shards[s].replica.0[15] - 1) as usize]
                .take()
                .unwrap()
                .shutdown()?;
        }
        let (rec, sr) = reader.read_segment_to_vec(&m)?;
        assert!(rec == data && sr.degraded);
        for s in ss.into_iter().flatten() {
            s.shutdown()?;
        }
    }
    Ok(())
}

#[test]
fn tier2_auto_seal_orphan_gc_real_tcp_and_prometheus_metrics() {
    let dir = tempfile::tempdir().unwrap();
    let pimg = dir.path().join("env.img");
    drop(Pool::create_image(&pimg, 64 << 20, Limits::default()).unwrap());
    let ps = pimg.to_string_lossy().into_owned();
    let e = env_cfg(&[
        ("GAMJA_NODE_ID", "agent-ec"),
        ("GAMJA_DEVICES", &ps),
        ("GAMJA_AGENT_TOKEN", TOK),
        ("GAMJA_EC_AUTO_SEAL_ENABLED", "true"),
        ("GAMJA_EC_AUTO_SEAL_INTERVAL_SECS", "45"),
        ("GAMJA_EC_AUTO_SEAL_BANDWIDTH_MIB_S", "32"),
        ("GAMJA_EC_ORPHAN_GRACE_SECS", "180"),
        ("GAMJA_EC_ORPHAN_SCRUB_INTERVAL_SECS", "90"),
    ])
    .unwrap()
    .ec;
    assert_eq!(
        (
            e.auto_seal_enabled,
            e.auto_seal_interval_secs,
            e.auto_seal_bandwidth_mib_s,
            e.orphan_grace_secs,
            e.orphan_scrub_interval_secs
        ),
        (true, 45, 32, 180, 90)
    );
    assert!(
        env_cfg(&[
            ("GAMJA_DEVICES", &ps),
            ("GAMJA_AGENT_TOKEN", TOK),
            ("GAMJA_EC_AUTO_SEAL_BANDWIDTH_MIB_S", "0")
        ])
        .is_err()
    );

    let a = free_addrs(4);
    let ec_cfg = EcSettings {
        auto_seal_enabled: true,
        auto_seal_interval_secs: 60,
        auto_seal_bandwidth_mib_s: 64,
        orphan_grace_secs: 1,
        orphan_scrub_interval_secs: 60,
    };
    let psets: [&[(usize, SocketAddr)]; 4] = [
        &[(2, a[1]), (3, a[2]), (4, a[3])],
        &[(1, a[0]), (3, a[2])],
        &[(1, a[0]), (2, a[1])],
        &[(1, a[0])],
    ];
    let fixes: Vec<_> = (0..4)
        .map(|i| {
            let mut f = prep_node(
                dir.path(),
                i + 1,
                if i == 0 { "primary" } else { "follower" },
                a[i],
                WRITER_ID,
                psets[i],
                None,
                320 << 20,
            );
            f.config.ec = ec_cfg;
            if i == 0 {
                f.config.replication.as_mut().unwrap().peers[2].quorum = false;
                f.config.network.metrics_bind = Some(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)));
                (
                    f.config.datasets.buckets_enabled,
                    f.config.datasets.buckets,
                    f.config.storage.small_object_threshold_bytes,
                ) = (true, BTreeMap::from([("archive".into(), 10)]), 0);
            }
            f
        })
        .collect();
    let mut fols: Vec<_> = (1..4)
        .map(|i| Some(AgentNode::start(fixes[i].config.clone()).unwrap()))
        .collect();
    let primary = AgentNode::start(fixes[0].config.clone()).unwrap();
    let maddr = primary.metrics_addr().unwrap();

    let seg_payload = pat(160 * 1024 + 23, 0x6d);
    ObjectClient::with_config(ClientConfig::new(a[0], TOK), 1)
        .unwrap()
        .with_scope("user")
        .unwrap()
        .put_object_bytes(
            DatasetId(10),
            "auto.bin",
            &seg_payload,
            ObjectCondition::Missing,
            &[],
        )
        .unwrap();
    let rt1 = primary.pool_runtime().unwrap();
    rt1.pool()
        .raw_store()
        .transaction(|tx| {
            let addr = tx.append_bytes(&seg_payload)?;
            let ext = volume::extent::ExtentRef {
                address: addr,
                byte_len: seg_payload.len() as u32,
                flags: 1,
            };
            let mut k = volume::extent::EXTENT_REF_PREFIX.to_vec();
            k.extend_from_slice(b"auto-seal-seg");
            tx.put(&k, &ext.encode())?;
            Ok(())
        })
        .unwrap();
    while rt1.checkpoint(rt1.checkpoint_batch_limit()).unwrap() != 0 {}
    drop(rt1);
    let store1 = primary.raw_store().unwrap();
    store1.seal_active_data_segments().unwrap();
    let snap = store1.snapshot().unwrap();
    let seg_ref = snap
        .allocated_closed_segments(snap.generation() + 1)
        .unwrap()[0];
    let (seg_id, exp) = (
        segment_id_for_ref(gid(1), seg_ref),
        read_closed_segment_bytes(&snap, seg_ref).unwrap(),
    );
    drop(snap);

    let adm = AgentClient::with_config(ClientConfig::new(a[0], TOK)).unwrap();
    let sreq = |dry_run| SealSegmentRequest {
        segment: Some(seg_id),
        scheme: None,
        dry_run,
    };
    assert_eq!(adm.seal_segment(sreq(true)).unwrap().segments_sealed, 0);
    let s1 = adm.seal_segment(sreq(false)).unwrap();
    assert_eq!(
        (
            s1.segments_sealed,
            s1.bytes_sealed,
            adm.seal_segment(sreq(false)).unwrap().segments_sealed
        ),
        (1, exp.len() as u64, 0)
    );

    let mv1 = primary
        .pool_runtime()
        .unwrap()
        .get_stripe_manifest(seg_id)
        .unwrap()
        .unwrap();
    let vp = mv1
        .shards
        .iter()
        .find(|p| p.replica != rid(1))
        .unwrap()
        .clone();
    let (vkey, okey, obytes) = (
        ShardKey {
            segment: seg_id,
            shard_index: vp.shard_index,
        },
        ShardKey {
            segment: sid(0xfe),
            shard_index: 0,
        },
        pat(64 * 1024, 0xaa),
    );
    primary
        .local_shards()
        .unwrap()
        .put_shard(
            ShardMeta {
                key: okey,
                len: obytes.len() as u64,
                digest: ShardDigest::from_bytes(&obytes),
                manifest_epoch: 1,
            },
            &mut std::io::Cursor::new(&obytes),
        )
        .unwrap();
    let fidx = (vp.replica.0[15] - 2) as usize;
    fols[fidx].take().unwrap().shutdown().unwrap();
    assert_eq!(adm.trigger_reconcile().unwrap().shards_repaired, 1);
    let mv2 = primary
        .pool_runtime()
        .unwrap()
        .get_stripe_manifest(seg_id)
        .unwrap()
        .unwrap();
    assert!(
        mv2.manifest_epoch == 2 && mv2.shards[usize::from(vp.shard_index)].replica != vp.replica
    );
    fols[fidx] = Some(AgentNode::start(fixes[fidx + 1].config.clone()).unwrap());
    assert!(
        http_get(maddr, "/metrics")
            .unwrap()
            .1
            .contains("gamja_ec_orphan_pending_deletes 1")
    );

    thread::sleep(Duration::from_millis(1_150));
    let tick = primary.trigger_orphan_gc().unwrap();
    assert_eq!(
        (
            tick.pending_sweep.unwrap().deleted,
            tick.reverse_scrub.deleted_orphans
        ),
        (1, 1)
    );
    let vlocal = fols[fidx].as_ref().unwrap().local_shards().unwrap();
    assert!(
        matches!(vlocal.head_shard(vkey, false), Err(Error::NotFound))
            && matches!(
                primary.local_shards().unwrap().head_shard(okey, false),
                Err(Error::NotFound)
            )
    );

    let tcp_stores: BTreeMap<ReplicaId, Arc<dyn ShardStore>> = (0..4)
        .map(|i| {
            let mut c = ClientConfig::new(a[i], TOK);
            c.timeout = Duration::from_secs(3);
            (
                rid((i + 1) as u8),
                Arc::new(ReplicationClient::with_config(rid((i + 1) as u8), c).unwrap())
                    as Arc<dyn ShardStore>,
            )
        })
        .collect();
    assert_eq!(
        ErasureReader::new(store1.clone(), tcp_stores)
            .read_segment_to_vec(&mv2)
            .unwrap()
            .0,
        exp
    );

    let prom = http_get(maddr, "/metrics").unwrap().1;
    for s in [
        "gamja_ec_auto_sealed_segments_total 1".into(),
        format!("gamja_ec_auto_sealed_bytes_total {}", exp.len()),
        "gamja_ec_orphan_pending_deletes 0".into(),
        "gamja_ec_orphan_deleted_total 2".into(),
        format!(
            "gamja_ec_orphan_reclaimed_bytes_total {}",
            mv1.shard_bytes + obytes.len() as u64
        ),
    ] {
        assert!(prom.contains(&s), "missing {s}");
    }
    drop(store1);
    primary.shutdown().unwrap();
    for n in fols.into_iter().flatten() {
        n.shutdown().unwrap();
    }
}
