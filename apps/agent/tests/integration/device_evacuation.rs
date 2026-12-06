//! Integration tests proving `DeviceOpRequest::Drain { device: Some(_) }` and
//! `DeviceOpRequest::Remove { device }` validate device IDs fail-closed and invoke
//! real `pool::evacuation` to relocate extents off retiring members.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::base_cfg;
use contracts::{
    ObjectService,
    agent::{AgentAdmin, DeviceOpRequest, NodeState},
};
use gamja_agent::AgentNode;
use model::{DatasetId, Error, ObjectCondition, Result};
use std::{collections::BTreeMap, path::PathBuf};
use transport::{AgentClient, ClientConfig, ObjectClient};

const TOK: &str = "gamja-agent-device-evacuation-token-32bytes";

fn incompressible_payload(len: usize, seed: u64) -> Vec<u8> {
    let mut out = vec![0u8; len];
    for (idx, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate() {
        *chunk = model::splitmix64((idx as u64).wrapping_add(seed)).to_le_bytes();
    }
    out
}

fn read_all(objs: &dyn ObjectService, head: &model::ObjectInfo) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(head.size as usize);
    let mut offset = 0u64;
    let step = 64 * 1024u64;
    while offset < head.size {
        let len = (head.size - offset).min(step);
        objs.get_range(head, offset, len, &mut out)?;
        offset += len;
    }
    Ok(out)
}

fn start_agent(devices: Vec<PathBuf>, join_candidates: Vec<PathBuf>) -> Result<AgentNode> {
    let mut cfg = base_cfg(&devices[0], TOK, false);
    cfg.identity.node_id = "agent-evacuation-1".into();
    cfg.datasets.devices = devices;
    cfg.datasets.join_candidates = join_candidates;
    cfg.datasets.buckets_enabled = true;
    cfg.datasets.buckets = BTreeMap::from([("archive".into(), 10)]);
    cfg.storage.small_object_threshold_bytes = 0;
    AgentNode::start(cfg)
}

#[test]
fn device_drain_and_remove_validate_device_and_evacuate_extents() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let [a, b, c, d] = ["a.img", "b.img", "c.img", "d.img"].map(|n| dir.path().join(n));
    // Create a small 2 MiB control member so a 3.2 MiB incompressible object spills onto member 1.
    drop(pool::Pool::create_image(
        &a,
        2 << 20,
        volume::Limits::default(),
    )?);

    let node1 = start_agent(vec![a.clone()], vec![b.clone(), c.clone()])?;
    let cc1 = ClientConfig::new(node1.rpc_addr(), TOK);
    let adm1 = AgentClient::with_config(cc1.clone())?;

    // 1. Validation checks fail closed without flipping node state to Draining.
    assert!(matches!(
        adm1.device_op(DeviceOpRequest::Drain {
            device: Some(0),
            timeout_ms: None,
        }),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        adm1.device_op(DeviceOpRequest::Drain {
            device: Some(99),
            timeout_ms: None,
        }),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        adm1.device_op(DeviceOpRequest::Remove { device: 0 }),
        Err(Error::InvalidArgument(_))
    ));
    assert!(matches!(
        adm1.device_op(DeviceOpRequest::Remove { device: 99 }),
        Err(Error::NotFound)
    ));
    assert!(matches!(
        adm1.device_op(DeviceOpRequest::Drain {
            device: None,
            timeout_ms: Some(0),
        }),
        Err(Error::InvalidArgument(_))
    ));
    assert_eq!(adm1.status()?.node_state, NodeState::Active);

    // 2. Join member 1 (64 MiB), write 3.2 MiB incompressible object spilling onto member 1,
    //    then join member 2 (64 MiB) as the evacuation destination.
    let join1 = adm1.device_op(DeviceOpRequest::Join {
        candidate: 0,
        capacity_bytes: Some(512 << 20),
    })?;
    assert!(join1.detail.contains("Device 1 joined"));
    let base_dev1_committed = adm1
        .telemetry()?
        .devices
        .into_iter()
        .find(|d| d.id == 1)
        .unwrap()
        .committed_bytes;

    let objects: Vec<(String, Vec<u8>)> = (0..64u64)
        .map(|i| {
            (
                format!("evacuation-body-{i}.bin"),
                incompressible_payload(64 * 1024, 0x55aa_1122_3344_7788 + i * 1_000_003),
            )
        })
        .collect();
    let objs1 = ObjectClient::with_config(cc1, 1)?.with_scope("user")?;
    for (key, payload) in &objects {
        let written = objs1
            .put_object(
                DatasetId(10),
                key,
                &mut std::io::Cursor::new(payload),
                ObjectCondition::Missing,
                b"evac-meta",
            )
            .expect("put_object failed");
        assert_eq!(written.size, payload.len() as u64);
    }
    // Seed physical volume ExtentRef segments on member 1 so device evacuation relocates chunks.
    {
        let store1 = node1.raw_store().unwrap();
        for (idx, (_, payload)) in objects.iter().take(36).enumerate() {
            let mut k = volume::extent::EXTENT_REF_PREFIX.to_vec();
            k.extend_from_slice(format!("agent-evac/{idx:02}").as_bytes());
            for chunk in payload.chunks(512 * 1024) {
                store1.transaction(|tx| {
                    let addr = tx.append_bytes(chunk)?;
                    let ext = volume::extent::ExtentRef {
                        address: addr,
                        byte_len: chunk.len() as u32,
                        flags: 1,
                    };
                    tx.put(&k, &ext.encode())?;
                    Ok(())
                })?;
            }
        }
    }
    // Confirm payloads actually spilled onto member 1 before joining member 2.
    let devs_before_join2 = adm1.telemetry()?.devices;
    assert!(
        devs_before_join2
            .iter()
            .any(|d| d.id == 1 && d.committed_bytes > base_dev1_committed + 1_000_000),
        "expected extents on device 1 (base={base_dev1_committed}): {devs_before_join2:?}"
    );

    let join2 = adm1
        .device_op(DeviceOpRequest::Join {
            candidate: 1,
            capacity_bytes: Some(512 << 20),
        })
        .expect("join2 failed");
    assert!(join2.detail.contains("Device 2 joined"));
    assert_eq!(adm1.telemetry().expect("telemetry1").devices.len(), 3);

    // 3. Evacuate member 1 via DeviceOpRequest::Drain { device: Some(1), .. }.
    let drain_out = adm1
        .device_op(DeviceOpRequest::Drain {
            device: Some(1),
            timeout_ms: Some(30_000),
        })
        .expect("drain1 failed");
    assert!(drain_out.submitted);
    assert!(
        drain_out.detail.contains("Device 1 evacuated and removed")
            && !drain_out.detail.contains("(0 chunks,"),
        "expected real extent relocation detail, got: {}",
        drain_out.detail
    );
    assert_eq!(
        adm1.status().expect("status1").node_state,
        NodeState::Draining
    );
    let remaining_ids: Vec<u32> = adm1
        .telemetry()
        .expect("telemetry2")
        .devices
        .iter()
        .map(|d| d.id)
        .collect();
    assert_eq!(remaining_ids, vec![0, 2]);
    node1.shutdown().expect("shutdown1");
    // Retired member 1 must fail standalone reopen.
    assert!(volume::device::Group::open(&[b]).is_err());

    // 4. Reopen agent WITHOUT member 1 ([a, c]), verify full object integrity,
    //    join member 3 (d.img), and evacuate member 2 via DeviceOpRequest::Remove { device: 2 }.
    let node2 = start_agent(vec![a.clone(), c.clone()], vec![d.clone()]).expect("start node2");
    let cc2 = ClientConfig::new(node2.rpc_addr(), TOK);
    let objs2 = ObjectClient::with_config(cc2.clone(), 1)?.with_scope("user")?;
    for (key, payload) in &objects {
        let head = objs2.head_object(DatasetId(10), key).expect("head2");
        assert_eq!(read_all(&objs2, &head).expect("read2"), *payload);
    }

    let adm2 = AgentClient::with_config(cc2)?;
    let join3 = adm2
        .device_op(DeviceOpRequest::Join {
            candidate: 0,
            capacity_bytes: Some(512 << 20),
        })
        .expect("join3");
    assert!(join3.detail.contains("Device 3 joined"));

    let remove_out = adm2
        .device_op(DeviceOpRequest::Remove { device: 2 })
        .expect("remove2");
    assert!(remove_out.submitted);
    assert!(
        remove_out.detail.contains("Device 2 evacuated and removed")
            && !remove_out.detail.contains("(0 chunks,"),
        "expected real extent relocation detail on Remove, got: {}",
        remove_out.detail
    );
    let remaining_ids2: Vec<u32> = adm2
        .telemetry()
        .expect("telemetry3")
        .devices
        .iter()
        .map(|d| d.id)
        .collect();
    assert_eq!(remaining_ids2, vec![0, 3]);
    node2.shutdown().expect("shutdown2");
    assert!(volume::device::Group::open(&[c]).is_err());

    // 5. Reopen agent WITHOUT members 1 or 2 ([a, d]) and verify byte-for-byte integrity.
    let node3 = start_agent(vec![a, d], vec![]).expect("start node3");
    let cc3 = ClientConfig::new(node3.rpc_addr(), TOK);
    let objs3 = ObjectClient::with_config(cc3, 1)?.with_scope("user")?;
    for (key, payload) in &objects {
        let head = objs3.head_object(DatasetId(10), key).expect("head3");
        assert_eq!(read_all(&objs3, &head).expect("read3"), *payload);
    }
    node3.shutdown()
}
