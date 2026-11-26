//! CSI service adapter for the Linux node plugin.
use super::{MAX_VOLUMES, Node};
use crate::{
    blocking::Reply,
    csi,
    protocol::{PublishGrant, check_capabilities},
};
use tonic::{Request, Response, Status};

#[tonic::async_trait]
impl csi::node_server::Node for Node {
    async fn node_stage_volume(
        &self,
        request: Request<csi::NodeStageVolumeRequest>,
    ) -> Reply<csi::NodeStageVolumeResponse> {
        self.operations
            .run("a CSI device change is in progress", |node| {
                let request = request.into_inner();
                check_capabilities(request.volume_capability.as_slice())?;
                let grant = PublishGrant::from_context(&request.publish_context)?;
                node.stage(request.volume_id, &request.staging_target_path, grant)?;
                Ok(csi::NodeStageVolumeResponse {})
            })
            .await
    }
    async fn node_unstage_volume(
        &self,
        request: Request<csi::NodeUnstageVolumeRequest>,
    ) -> Reply<csi::NodeUnstageVolumeResponse> {
        self.operations
            .run("a CSI device change is in progress", |node| {
                let request = request.into_inner();
                node.unstage(&request.volume_id, &request.staging_target_path)?;
                Ok(csi::NodeUnstageVolumeResponse {})
            })
            .await
    }
    async fn node_publish_volume(
        &self,
        request: Request<csi::NodePublishVolumeRequest>,
    ) -> Reply<csi::NodePublishVolumeResponse> {
        self.operations
            .run("a CSI device change is in progress", |node| {
                let request = request.into_inner();
                check_capabilities(request.volume_capability.as_slice())?;
                if request.readonly {
                    return Err(Status::invalid_argument(
                        "read-only publication is not supported",
                    ));
                }
                let grant = PublishGrant::from_context(&request.publish_context)?;
                node.publish(
                    &request.volume_id,
                    &request.target_path,
                    &request.staging_target_path,
                    grant,
                )?;
                Ok(csi::NodePublishVolumeResponse {})
            })
            .await
    }
    async fn node_unpublish_volume(
        &self,
        request: Request<csi::NodeUnpublishVolumeRequest>,
    ) -> Reply<csi::NodeUnpublishVolumeResponse> {
        self.operations
            .run("a CSI device change is in progress", |node| {
                let request = request.into_inner();
                node.unpublish(&request.volume_id, &request.target_path)?;
                Ok(csi::NodeUnpublishVolumeResponse {})
            })
            .await
    }
    async fn node_get_capabilities(
        &self,
        _: Request<csi::NodeGetCapabilitiesRequest>,
    ) -> Reply<csi::NodeGetCapabilitiesResponse> {
        use csi::node_service_capability::{Rpc, Type, rpc};
        Ok(Response::new(csi::NodeGetCapabilitiesResponse {
            capabilities: vec![csi::NodeServiceCapability {
                r#type: Some(Type::Rpc(Rpc {
                    r#type: rpc::Type::StageUnstageVolume as i32,
                })),
            }],
        }))
    }
    async fn node_get_info(
        &self,
        _: Request<csi::NodeGetInfoRequest>,
    ) -> Reply<csi::NodeGetInfoResponse> {
        Ok(Response::new(csi::NodeGetInfoResponse {
            node_id: self.node_id.clone(),
            max_volumes_per_node: MAX_VOLUMES as i64,
            accessible_topology: None,
        }))
    }
}
