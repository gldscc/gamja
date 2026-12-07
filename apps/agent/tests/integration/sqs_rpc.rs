use super::{env_cfg, sign_leaf};
use contracts::{
    controller::PeerRole,
    sqs::{CreateQueueReq, DeleteMessageReq, ReceiveMessageReq, SendMessageReq, SqsPort},
};
use gamja_agent::AgentNode;
use model::Result;
use pki::{CaAuthority, now_secs};
use std::net::SocketAddr;
use transport::{AgentEndpoint, AgentPool, AgentPoolConfig, bootstrap::write_pki_files_atomic};
use volume::Limits;

fn mtls_pool(
    addr: SocketAddr,
    ca: &CaAuthority,
    ca_pem: &[u8],
    serial: u64,
    role: PeerRole,
    node_id: &str,
) -> Result<AgentPool> {
    let (cert, key) = sign_leaf(ca, now_secs(), serial, role, node_id)?;
    let cfg = AgentPoolConfig::mtls(ca_pem, &cert, &key)?;
    AgentPool::direct(AgentEndpoint::direct(addr), cfg)
}

#[test]
fn sqs_rpc_extension_enforces_mtls_rbac_and_persists_inline_and_slab_messages() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let img = dir.path().join("agent-sqs.img");
    drop(pool::Pool::create_image(&img, 64 << 20, Limits::default())?);

    let now = now_secs();
    let (_, ca) = CaAuthority::generate("agent-sqs-ca", now)?;
    let ca_pem = ca.cert_pem().as_bytes().to_vec();
    let (ac, ak) = sign_leaf(&ca, now, 2, PeerRole::Agent, "agent-sqs-1")?;
    let tls_dir = dir.path().join("pki");
    write_pki_files_atomic(&tls_dir, &ca_pem, &ac, &ak)?;

    let node = AgentNode::start(env_cfg(&[
        ("GAMJA_NODE_ID", "agent-sqs-1"),
        ("GAMJA_DEVICES", img.to_str().unwrap()),
        ("GAMJA_AGENT_BIND", "127.0.0.1:0"),
        ("GAMJA_METRICS_BIND", "off"),
        ("GAMJA_TLS_DIR", tls_dir.to_str().unwrap()),
    ])?)?;
    let addr = node.rpc_addr();

    let gw_sqs_pool = mtls_pool(addr, &ca, &ca_pem, 30, PeerRole::GatewaySqs, "gw-sqs-1")?;
    let gw_table_pool = mtls_pool(addr, &ca, &ca_pem, 31, PeerRole::GatewayTable, "gw-table-1")?;

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    rt.block_on(async {
        let sqs = gw_sqs_pool.sqs_client().unwrap();
        let created = sqs
            .create_queue(&CreateQueueReq {
                queue_name: "live-rpc-q".into(),
                ..Default::default()
            })
            .await
            .unwrap();

        // Inline (<4 KiB) + real SlabFabric spill (>=4 KiB)
        sqs.send_message(&SendMessageReq {
            queue_url: created.queue_url.clone(),
            message_body: "small-payload".into(),
            ..Default::default()
        })
        .await
        .unwrap();
        let big = "Z".repeat(8192);
        sqs.send_message(&SendMessageReq {
            queue_url: created.queue_url.clone(),
            message_body: big.clone(),
            ..Default::default()
        })
        .await
        .unwrap();

        let rec = sqs
            .receive_message(&ReceiveMessageReq {
                queue_url: created.queue_url.clone(),
                max_number_of_messages: Some(10),
                ..Default::default()
            })
            .await
            .unwrap();
        assert_eq!(rec.messages.len(), 2);
        assert!(rec.messages.iter().any(|m| m.body == "small-payload"));
        assert!(rec.messages.iter().any(|m| m.body == big));
        for m in rec.messages {
            sqs.delete_message(&DeleteMessageReq {
                queue_url: created.queue_url.clone(),
                receipt_handle: m.receipt_handle,
            })
            .await
            .unwrap();
        }

        // GatewayTable peer MUST be rejected on /v1/sqs/* by SPIFFE mTLS RBAC.
        let unauth_sqs = gw_table_pool.sqs_client().unwrap();
        assert!(
            unauth_sqs
                .create_queue(&CreateQueueReq {
                    queue_name: "denied-q".into(),
                    ..Default::default()
                })
                .await
                .is_err()
        );
    });

    drop(gw_sqs_pool);
    drop(gw_table_pool);
    node.shutdown()?;
    Ok(())
}
