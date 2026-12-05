use super::{
    MAX_VOLUMES, Node, State,
    kernel::{Device, KernelBackend, RebindGrants},
};
use crate::{
    blocking::KeyedGate,
    config::{self, Credentials, Route, STRIPE_BYTES},
    csi::{self, node_server::Node as _},
    protocol::PublishGrant,
};
use contracts::block::VolumeId;
use parking_lot::Mutex;
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Barrier,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};
use tonic::Request;

struct MockKernel {
    on_open: Arc<dyn Fn(VolumeId) -> io::Result<Device> + Send + Sync>,
}

impl KernelBackend for MockKernel {
    fn open(
        &self,
        _: &Path,
        volume: VolumeId,
        _: &PublishGrant,
        _: [u8; 16],
        _: &Credentials,
    ) -> io::Result<Device> {
        (self.on_open)(volume)
    }

    fn adopt(
        &self,
        _: &Path,
        _: VolumeId,
        _: &PublishGrant,
        _: [u8; 16],
        _: u64,
    ) -> io::Result<Option<Device>> {
        Ok(None)
    }

    fn detach(&self, _: &Path, _: VolumeId, _: &PublishGrant, _: [u8; 16]) -> io::Result<()> {
        Ok(())
    }

    fn queue(
        &self,
        _: &str,
        _: &Path,
        _: VolumeId,
        _: &PublishGrant,
        _: [u8; 16],
        _: Option<usize>,
    ) -> io::Result<()> {
        Ok(())
    }

    fn rebind(
        &self,
        _: &Path,
        _: VolumeId,
        _: [u8; 16],
        _: &Credentials,
        _: RebindGrants<'_>,
    ) -> io::Result<()> {
        Ok(())
    }
}

fn test_node(
    dir: &tempfile::TempDir,
    kernel: Arc<dyn KernelBackend>,
) -> io::Result<(Arc<Node>, PathBuf)> {
    let state_dir = dir.path().join("state");
    let kubelet = dir.path().join("kubelet");
    fs::create_dir_all(&state_dir)?;
    fs::create_dir_all(&kubelet)?;
    let directory = state_dir.canonicalize()?;
    let kubelet = kubelet.canonicalize()?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(directory.join("node.lock"))?;
    let writer = [7u8; 16];
    let node = Arc::new(Node {
        state: Arc::new(State {
            _ownership: lock,
            directory: directory.clone(),
            kubelet: kubelet.clone(),
            writer,
            credentials: Credentials {
                ca: directory.join("ca.pem"),
                certificate: directory.join("cert.pem"),
                key: directory.join("key.pem"),
            },
            devices: Mutex::new(BTreeMap::new()),
            kernel,
        }),
        gate: KeyedGate::default_bounded(),
        node_id: format!("worker@{}", config::hex(writer)),
    });
    Ok((node, kubelet))
}

fn sample_grant() -> PublishGrant {
    PublishGrant {
        bytes: STRIPE_BYTES * 2,
        routes: vec![
            Route {
                shard: 1,
                pool: config::hex([1; 16]),
                address: "127.0.0.1:9401".parse().unwrap(),
                epoch: 1,
            },
            Route {
                shard: 2,
                pool: config::hex([2; 16]),
                address: "127.0.0.1:9402".parse().unwrap(),
                epoch: 1,
            },
        ],
        generation: 1,
    }
}

fn stage_request(
    kubelet: &Path,
    volume_id: &str,
) -> io::Result<Request<csi::NodeStageVolumeRequest>> {
    let parent = kubelet.join(volume_id);
    fs::create_dir_all(&parent)?;
    let stage = parent.join("stage");
    let cap = csi::VolumeCapability {
        access_type: Some(csi::volume_capability::AccessType::Block(
            csi::volume_capability::BlockVolume {},
        )),
        access_mode: Some(csi::volume_capability::AccessMode {
            mode: csi::volume_capability::access_mode::Mode::SingleNodeWriter as i32,
        }),
    };
    Ok(Request::new(csi::NodeStageVolumeRequest {
        volume_id: volume_id.to_owned(),
        publish_context: sample_grant().into_context().unwrap(),
        staging_target_path: stage.to_str().unwrap().to_owned(),
        volume_capability: Some(cap),
        ..Default::default()
    }))
}

#[tokio::test]
async fn concurrent_node_stage_volume_overlaps_distinct_volumes_and_rejects_same_volume()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let next_rdev = Arc::new(AtomicU64::new(100));
    let barrier = Arc::new(Barrier::new(2));
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));

    let active_hook = active.clone();
    let peak_hook = peak.clone();
    let rdev_hook = next_rdev.clone();
    let barrier_hook = barrier.clone();
    let entered_hook = entered_tx.clone();
    let release_hook = release_rx.clone();
    let kernel: Arc<dyn KernelBackend> = Arc::new(MockKernel {
        on_open: Arc::new(move |_| {
            let now = active_hook.fetch_add(1, Ordering::AcqRel) + 1;
            peak_hook.fetch_max(now, Ordering::AcqRel);
            let is_first = entered_hook.lock().take().is_some_and(|tx| {
                let _ = tx.send(());
                true
            });
            barrier_hook.wait();
            if is_first {
                release_hook.lock().recv().unwrap();
            }
            active_hook.fetch_sub(1, Ordering::AcqRel);
            let rdev = rdev_hook.fetch_add(1, Ordering::AcqRel);
            Ok(Device::for_test(
                PathBuf::from(format!("/dev/gamja{rdev}")),
                rdev,
            ))
        }),
    });

    let (node, kubelet) = test_node(&dir, kernel)?;
    let vol_a = config::hex([0xaa; 16]);
    let vol_b = config::hex([0xbb; 16]);

    let n1 = node.clone();
    let req_a = stage_request(&kubelet, &vol_a)?;
    let task_a = tokio::spawn(async move { n1.node_stage_volume(req_a).await });
    entered_rx.await?;

    // Duplicate stage on Volume A is rejected immediately with Aborted.
    let dup_a = node
        .node_stage_volume(stage_request(&kubelet, &vol_a)?)
        .await;
    assert_eq!(dup_a.unwrap_err().code(), tonic::Code::Aborted);

    // Distinct Volume B overlaps inside kernel open() and releases the barrier.
    let n2 = node.clone();
    let req_b = stage_request(&kubelet, &vol_b)?;
    let task_b = tokio::spawn(async move { n2.node_stage_volume(req_b).await });
    task_b.await??;

    release_tx.send(())?;
    task_a.await??;

    assert_eq!(peak.load(Ordering::Acquire), 2);
    let devices = node.state.devices.lock();
    assert!(matches!(devices.get(&vol_a), Some(Some(_))));
    assert!(matches!(devices.get(&vol_b), Some(Some(_))));
    Ok(())
}

#[tokio::test]
async fn node_stage_volume_reserves_budget_atomically_and_rolls_back_on_failure()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let vol_a_bytes = [0x1a; 16];
    let vol_a = config::hex(vol_a_bytes);
    let vol_b = config::hex([0x1b; 16]);

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));

    let entered_hook = entered_tx.clone();
    let release_hook = release_rx.clone();
    let kernel: Arc<dyn KernelBackend> = Arc::new(MockKernel {
        on_open: Arc::new(move |vol| {
            if vol == VolumeId(vol_a_bytes) {
                if let Some(tx) = entered_hook.lock().take() {
                    let _ = tx.send(());
                }
                release_hook.lock().recv().unwrap();
                return Err(io::Error::other("simulated kernel attach failure"));
            }
            Ok(Device::for_test(PathBuf::from("/dev/gamja31"), 31))
        }),
    });

    let (node, kubelet) = test_node(&dir, kernel)?;
    {
        let mut devices = node.state.devices.lock();
        for idx in 0..(MAX_VOLUMES - 1) {
            let mut bytes = [0u8; 16];
            bytes[15] = (idx as u8) + 1;
            devices.insert(
                config::hex(bytes),
                Some(Device::for_test(
                    PathBuf::from(format!("/dev/gamja{idx}")),
                    idx as u64,
                )),
            );
        }
    }

    let n1 = node.clone();
    let req_a = stage_request(&kubelet, &vol_a)?;
    let task_a = tokio::spawn(async move { n1.node_stage_volume(req_a).await });
    entered_rx.await?;

    // Last device slot is reserved by Volume A; Volume B fails immediately with ResourceExhausted.
    let overflow = node
        .node_stage_volume(stage_request(&kubelet, &vol_b)?)
        .await;
    assert_eq!(overflow.unwrap_err().code(), tonic::Code::ResourceExhausted);

    // Fail Volume A's open; reservation must roll back cleanly so Volume B can now succeed.
    release_tx.send(())?;
    assert!(task_a.await?.is_err());
    assert_eq!(node.state.devices.lock().len(), MAX_VOLUMES - 1);

    node.node_stage_volume(stage_request(&kubelet, &vol_b)?)
        .await?;
    assert_eq!(node.state.devices.lock().len(), MAX_VOLUMES);
    Ok(())
}

#[tokio::test]
async fn cancelled_node_stage_volume_keeps_per_volume_gate_until_open_completes()
-> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let vol_a_bytes = [0x2a; 16];
    let vol_a = config::hex(vol_a_bytes);
    let vol_b = config::hex([0x2b; 16]);

    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Arc::new(Mutex::new(release_rx));
    let (finished_tx, finished_rx) = tokio::sync::oneshot::channel();
    let finished_tx = Arc::new(Mutex::new(Some(finished_tx)));

    let entered_hook = entered_tx.clone();
    let release_hook = release_rx.clone();
    let finished_hook = finished_tx.clone();
    let kernel: Arc<dyn KernelBackend> = Arc::new(MockKernel {
        on_open: Arc::new(move |vol| {
            if vol == VolumeId(vol_a_bytes)
                && let Some(tx) = entered_hook.lock().take()
            {
                let _ = tx.send(());
                release_hook.lock().recv().unwrap();
                if let Some(done) = finished_hook.lock().take() {
                    let _ = done.send(());
                }
                return Ok(Device::for_test(PathBuf::from("/dev/gamja0"), 200));
            }
            Ok(Device::for_test(PathBuf::from("/dev/gamja1"), 201))
        }),
    });

    let (node, kubelet) = test_node(&dir, kernel)?;
    let n1 = node.clone();
    let req_a = stage_request(&kubelet, &vol_a)?;
    let caller = tokio::spawn(async move { n1.node_stage_volume(req_a).await });
    entered_rx.await?;
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());

    // Volume A remains gated until its cancelled blocking open completes.
    let busy = node
        .node_stage_volume(stage_request(&kubelet, &vol_a)?)
        .await;
    assert_eq!(busy.unwrap_err().code(), tonic::Code::Aborted);

    // Unrelated Volume B succeeds concurrently.
    node.node_stage_volume(stage_request(&kubelet, &vol_b)?)
        .await?;

    release_tx.send(())?;
    finished_rx.await?;

    // Once the cancelled blocking operation finishes, Volume A's gate is released.
    let stage_a = kubelet.join(&vol_a).join("stage");
    loop {
        let req = Request::new(csi::NodeUnstageVolumeRequest {
            volume_id: vol_a.clone(),
            staging_target_path: stage_a.to_str().unwrap().to_owned(),
        });
        match node.node_unstage_volume(req).await {
            Ok(_) => break,
            Err(status) if status.code() == tonic::Code::Aborted => {
                tokio::task::yield_now().await;
            }
            Err(status) => return Err(status.into()),
        }
    }
    assert!(!node.state.devices.lock().contains_key(&vol_a));
    Ok(())
}
