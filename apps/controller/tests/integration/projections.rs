use super::common::build_single_node_cluster;
use contracts::{
    branch::BranchId,
    controller::PeerRole,
    unified_view::{
        CreateProjectionReq, DeleteProjectionReq, MountProjectionSpec, ProjectionId,
        ProjectionMode, ProjectionRbacScope, ProjectionRef, ProjectionSource,
    },
};
use gamja_controller::{ControllerNode, api, projection_ctrl::ControllerProjectionService};
use model::{Error, Result};
use transport::{ControllerHttpRequest, pki::PeerPrincipal};

#[test]
fn controller_projection_catalog_lifecycle_reopen_and_ops_api_rbac() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let (cfg, _init) = build_single_node_cluster(dir.path(), "proj-ctrl-cluster")?;
    let mut node = ControllerNode::start(cfg.clone())?;

    let svc = ControllerProjectionService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);
    let created = svc.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse("proj-s3-lake")?,
        export_path: "/lake/parquet".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "ml-data".into(),
            prefix: "train/".into(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: vec!["bob".into()],
            allow_read_roles: vec!["reader".into()],
            allow_write_roles: vec![],
            read_only_for_non_owners: true,
        },
        entries: Vec::new(),
    }))?;
    assert_eq!(created.projection_id.as_str(), "proj-s3-lake");
    assert_eq!(created.export_path, "/lake/parquet");
    assert_eq!(created.copied_bytes, 0);

    // Duplicate projection ID must fail with Conflict.
    let dup = svc.create_projection(&CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse("proj-s3-lake")?,
        export_path: "/lake/other".into(),
        source: ProjectionSource::S3Bucket {
            bucket: "ml-data".into(),
            prefix: String::new(),
        },
        mode: ProjectionMode::ReadOnly,
        rbac: ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: Vec::new(),
            allow_read_roles: Vec::new(),
            allow_write_roles: Vec::new(),
            read_only_for_non_owners: true,
        },
        entries: Vec::new(),
    }));
    assert!(matches!(dup, Err(Error::Conflict(_))));

    // Restart controller and confirm ProjectionRef survives snapshot/reopen cleanly.
    node.shutdown()?;
    node = ControllerNode::start(cfg)?;

    let restarted =
        ControllerProjectionService::new(node.consensus(), "cli-admin", PeerRole::CliAdmin);
    let listed = restarted.list_projections()?;
    assert_eq!(listed.len(), 1);
    assert_eq!(
        restarted.get_projection(&ProjectionId::parse("proj-s3-lake")?)?,
        created
    );

    // HTTP-over-mTLS handler routes + role enforcement.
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

    // Agent role is forbidden from creating/deleting projections (403).
    let forbidden_create = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/projections/create".into(),
        body: serde_json::to_vec(&CreateProjectionReq::new(MountProjectionSpec {
            projection_id: ProjectionId::parse("agent-should-fail")?,
            export_path: "/denied".into(),
            source: ProjectionSource::S3Bucket {
                bucket: "b1".into(),
                prefix: String::new(),
            },
            mode: ProjectionMode::ReadOnly,
            rbac: ProjectionRbacScope {
                owner_principal: "alice".into(),
                allowed_principals: Vec::new(),
                allow_read_roles: Vec::new(),
                allow_write_roles: Vec::new(),
                read_only_for_non_owners: true,
            },
            entries: Vec::new(),
        }))
        .unwrap(),
        peer: Some(agent_peer),
        fingerprint: None,
    }));
    assert_eq!(forbidden_create.status, 403);

    // Console admin creates an OCI COW projection, lists, gets, and deletes both.
    let oci_req = CreateProjectionReq::new(MountProjectionSpec {
        projection_id: ProjectionId::parse("proj-oci-model")?,
        export_path: "/models/llama".into(),
        source: ProjectionSource::OciRepositoryTag {
            repository: "team-a/llama3".into(),
            reference: "latest".into(),
        },
        mode: ProjectionMode::CowBranchOverlay {
            branch_id: BranchId::parse("exp/model-mount")?,
        },
        rbac: ProjectionRbacScope {
            owner_principal: "alice".into(),
            allowed_principals: Vec::new(),
            allow_read_roles: Vec::new(),
            allow_write_roles: Vec::new(),
            read_only_for_non_owners: true,
        },
        entries: Vec::new(),
    });
    let http_create = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/projections/create".into(),
        body: serde_json::to_vec(&oci_req).unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(http_create.status, 200);
    let created_oci: ProjectionRef = serde_json::from_slice(&http_create.body).unwrap();
    assert_eq!(created_oci.projection_id.as_str(), "proj-oci-model");

    let http_list = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/projections/list".into(),
        body: Vec::new(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(http_list.status, 200);
    let all_projections: Vec<ProjectionRef> = serde_json::from_slice(&http_list.body).unwrap();
    assert_eq!(all_projections.len(), 2);

    let http_get = rt.block_on(handler(ControllerHttpRequest {
        path: "/v1/ctrl/ops/projections/get".into(),
        body: serde_json::to_vec(&serde_json::json!({ "projection_id": "proj-oci-model" }))
            .unwrap(),
        peer: Some(admin_peer.clone()),
        fingerprint: None,
    }));
    assert_eq!(http_get.status, 200);
    let got_oci: ProjectionRef = serde_json::from_slice(&http_get.body).unwrap();
    assert_eq!(got_oci, created_oci);

    for pid in ["proj-s3-lake", "proj-oci-model"] {
        let http_del = rt.block_on(handler(ControllerHttpRequest {
            path: "/v1/ctrl/ops/projections/delete".into(),
            body: serde_json::to_vec(&DeleteProjectionReq {
                projection_id: ProjectionId::parse(pid)?,
            })
            .unwrap(),
            peer: Some(admin_peer.clone()),
            fingerprint: None,
        }));
        assert_eq!(http_del.status, 200);
    }

    assert!(restarted.list_projections()?.is_empty());
    node.shutdown()?;
    Ok(())
}
