use super::common::build_single_node_cluster;
use contracts::{
    branch::{
        AsOfPoint, BranchId, BranchPort, BranchRef, BranchScope, BranchStatus, CreateBranchReq,
        DeleteBranchReq, DiffBranchReq, MergeBranchReq, MergeStrategy,
    },
    controller::PeerRole,
};
use gamja_controller::{ControllerNode, api, branch_ctrl::ControllerBranchService};
use model::{Error, Result};
use transport::{ControllerHttpRequest, pki::PeerPrincipal};

#[test]
fn controller_branch_catalog_lifecycle_reopen_and_ops_api_rbac() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, _init) = build_single_node_cluster(dir.path(), "branch-ctrl-cluster")?;
    let mut node = ControllerNode::start(cfg.clone())?;

    // 1. Direct BranchPort lifecycle via ControllerBranchService.
    let svc = ControllerBranchService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);
    let created = svc.create_branch(&CreateBranchReq {
        branch_id: BranchId::parse("exp/rag-v2")?,
        parent_branch: None,
        scope: BranchScope::Table("docs_rag".into()),
        as_of: None,
    })?;
    assert_eq!(created.branch_id.as_str(), "exp/rag-v2");
    assert_eq!(created.status, BranchStatus::Active);

    // Child branch pinned to parent.
    let child = svc.create_branch(&CreateBranchReq {
        branch_id: BranchId::parse("exp/rag-v2-child")?,
        parent_branch: Some(BranchId::parse("exp/rag-v2")?),
        scope: BranchScope::Table("docs_rag".into()),
        as_of: None,
    })?;
    assert_eq!(child.parent_branch.as_ref().unwrap().as_str(), "exp/rag-v2");

    // Cannot delete parent while active child exists.
    let del_parent_err = svc.delete_branch(&DeleteBranchReq {
        branch_id: BranchId::parse("exp/rag-v2")?,
    });
    assert!(matches!(del_parent_err, Err(Error::Conflict(_))));

    // Time-travel resolve_as_of (Latest, Generation, TimestampMs).
    let latest_gen = svc.resolve_as_of(AsOfPoint::Latest)?;
    assert!(latest_gen >= 2);
    assert_eq!(svc.resolve_as_of(AsOfPoint::Generation(1))?, 1);
    assert!(matches!(
        svc.resolve_as_of(AsOfPoint::Generation(999_999)),
        Err(Error::NotFound)
    ));
    let resolved_ts_gen = svc.resolve_as_of(AsOfPoint::TimestampMs(u64::MAX))?;
    assert!(resolved_ts_gen >= 1);

    // 2. Restart controller and confirm BranchRef catalog + timestamp index survive reopen.
    node.shutdown()?;
    node = ControllerNode::start(cfg)?;

    let restarted_svc =
        ControllerBranchService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);
    let listed = restarted_svc.list_branches(Some(&BranchScope::Table("docs_rag".into())))?;
    assert_eq!(listed.len(), 2);
    assert_eq!(
        restarted_svc.get_branch(&BranchId::parse("exp/rag-v2")?)?,
        created
    );
    assert!(restarted_svc.resolve_as_of(AsOfPoint::TimestampMs(u64::MAX))? >= 1);

    // 3. HTTP-over-mTLS handler routes + role enforcement.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let handler = api::build_handler(node.consensus().clone());
    let agent_peer = PeerPrincipal {
        fingerprint: [1u8; 16],
        node_id: "agent-1".into(),
        role: PeerRole::Agent,
    };
    let admin_peer = PeerPrincipal {
        fingerprint: [2u8; 16],
        node_id: "console-1".into(),
        role: PeerRole::Console,
    };

    // Agent role is forbidden from creating/merging/deleting branches (403).
    let forbidden_create = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/branches/create".into(),
        body: serde_json::to_vec(&CreateBranchReq {
            branch_id: BranchId::parse("agent-should-fail")?,
            parent_branch: None,
            scope: BranchScope::Bucket("b1".into()),
            as_of: None,
        })
        .unwrap(),
        peer: Some(agent_peer),
        fingerprint: None,
    }));
    assert_eq!(forbidden_create.status, 403);

    // Console admin creates, diffs, merges child, and deletes child + parent.
    let http_create = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/branches/create".into(),
        body: serde_json::to_vec(&CreateBranchReq {
            branch_id: BranchId::parse("bucket-exp")?,
            parent_branch: None,
            scope: BranchScope::Bucket("ml-data".into()),
            as_of: None,
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(http_create.status, 200);
    let http_created_ref: BranchRef = serde_json::from_slice(&http_create.body).unwrap();
    assert_eq!(http_created_ref.branch_id.as_str(), "bucket-exp");

    let http_list = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/branches/list".into(),
        body: Vec::new(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(http_list.status, 200);
    let all_branches: Vec<BranchRef> = serde_json::from_slice(&http_list.body).unwrap();
    assert_eq!(all_branches.len(), 3);

    let http_diff = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/branches/diff".into(),
        body: serde_json::to_vec(&DiffBranchReq {
            source_branch: BranchId::parse("bucket-exp")?,
            target_branch: BranchId::main(),
            prefix_hex: None,
            limit: Some(100),
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(http_diff.status, 200);

    let http_merge = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/branches/merge".into(),
        body: serde_json::to_vec(&MergeBranchReq {
            source_branch: BranchId::parse("bucket-exp")?,
            target_branch: BranchId::main(),
            strategy: MergeStrategy::FailOnConflict,
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(http_merge.status, 200);
    let merge_rep: contracts::branch::MergeReport =
        serde_json::from_slice(&http_merge.body).unwrap();
    assert_eq!(merge_rep.source_branch.as_str(), "bucket-exp");

    let http_del_child = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/branches/delete".into(),
        body: serde_json::to_vec(&DeleteBranchReq {
            branch_id: BranchId::parse("exp/rag-v2-child")?,
        })
        .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(http_del_child.status, 200);

    let http_del_parent = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/branches/delete".into(),
        body: serde_json::to_vec(&DeleteBranchReq {
            branch_id: BranchId::parse("exp/rag-v2")?,
        })
        .unwrap(),
        peer: Some(admin_peer),
        fingerprint: None,
    }));
    assert_eq!(http_del_parent.status, 200);

    node.shutdown()?;
    Ok(())
}
