//! Translate CSI requests and gRPC statuses at the transport boundary.
use super::{
    Controller,
    control::{Control, Rejection},
};
use crate::{
    blocking::{Reply, volume_key},
    config::STRIPE_BYTES,
    csi,
    protocol::check_capabilities,
};
use contracts::block::SECTOR_BYTES;
use model::Error;
use tonic::{Request, Response, Status};

pub(super) const MIN_VOLUME: u64 = STRIPE_BYTES * 2;

impl Controller {
    async fn run<T: Send + 'static>(
        &self,
        key: String,
        call: impl FnOnce(&Control) -> Result<T, Status> + Send + 'static,
    ) -> Reply<T> {
        let control = self.control.clone();
        self.gate
            .run(
                key,
                "another CSI owner operation is in progress",
                move || call(&control),
            )
            .await
    }
}

impl From<Rejection> for Status {
    fn from(error: Rejection) -> Self {
        match error {
            Rejection::ReservationConflict => {
                Self::already_exists("PVC name already has a different or retired reservation")
            }
            Rejection::UnknownVolume => Self::not_found("unknown Block volume"),
            Rejection::Precondition(reason) => Self::failed_precondition(reason),
            Rejection::Limit(reason) => Self::resource_exhausted(reason),
            Rejection::Backend(error) => backend_status(error),
        }
    }
}

fn capacity(range: Option<&csi::CapacityRange>) -> Result<u64, Status> {
    let (required, limit) = range.map_or((0, 0), |range| (range.required_bytes, range.limit_bytes));
    if required < 0 || limit < 0 {
        return Err(Status::invalid_argument("negative Block capacity"));
    }
    let size = (required as u64)
        .max(MIN_VOLUME)
        .div_ceil(SECTOR_BYTES as u64)
        * SECTOR_BYTES as u64;
    if size > i64::MAX as u64 || (limit > 0 && size > limit as u64) {
        return Err(Status::out_of_range(
            "capacity limit cannot hold the aligned request",
        ));
    }
    Ok(size)
}

pub(super) fn backend_status(error: Error) -> Status {
    match error {
        Error::InvalidArgument(reason) => Status::invalid_argument(reason),
        Error::NotFound => Status::not_found("Block resource does not exist"),
        Error::Unauthorized => Status::permission_denied("Block owner rejected the principal"),
        Error::Conflict(_) => Status::failed_precondition(
            "Block owner or ledger state conflicts with the requested operation",
        ),
        Error::ResourceExhausted(_) => {
            Status::resource_exhausted("Block owner reached its admission or capacity limit")
        }
        Error::Corruption(_) => Status::data_loss("invalid persisted Block state"),
        _ => Status::unavailable(
            "Block owner or controller state is unavailable; retry the same request",
        ),
    }
}

#[tonic::async_trait]
impl csi::controller_server::Controller for Controller {
    async fn create_volume(
        &self,
        request: Request<csi::CreateVolumeRequest>,
    ) -> Reply<csi::CreateVolumeResponse> {
        let request = request.into_inner();
        if request.name.is_empty()
            || request.name.len() > 256
            || request.volume_content_source.is_some()
            || !request.parameters.is_empty()
            || !request.secrets.is_empty()
        {
            return Err(Status::invalid_argument(
                "expected a named, empty raw Block volume with no per-request credentials",
            ));
        }
        check_capabilities(&request.volume_capabilities)?;
        let size = capacity(request.capacity_range.as_ref())?;
        let limit = request
            .capacity_range
            .map_or(0, |range| range.limit_bytes as u64);
        let key = self.control.volume_id(&request.name);
        self.run(key, move |state| {
            let (id, bytes) = state.create(request.name, size, limit)?;
            Ok(csi::CreateVolumeResponse {
                volume: Some(csi::Volume {
                    volume_id: id,
                    capacity_bytes: bytes as i64,
                    ..Default::default()
                }),
            })
        })
        .await
    }

    async fn delete_volume(
        &self,
        request: Request<csi::DeleteVolumeRequest>,
    ) -> Reply<csi::DeleteVolumeResponse> {
        let volume_id = request.into_inner().volume_id;
        let key = volume_key(&volume_id);
        self.run(key, move |state| {
            state.delete(&volume_id)?;
            Ok(csi::DeleteVolumeResponse {})
        })
        .await
    }

    async fn controller_publish_volume(
        &self,
        request: Request<csi::ControllerPublishVolumeRequest>,
    ) -> Reply<csi::ControllerPublishVolumeResponse> {
        let request = request.into_inner();
        if request.readonly || !request.secrets.is_empty() {
            return Err(Status::invalid_argument(
                "expected a writable single-node block attachment",
            ));
        }
        check_capabilities(request.volume_capability.as_slice())?;
        let key = volume_key(&request.volume_id);
        self.run(key, move |state| {
            let grant = state.publish(&request.volume_id, request.node_id)?;
            Ok(csi::ControllerPublishVolumeResponse {
                publish_context: grant.into_context()?,
            })
        })
        .await
    }

    async fn controller_unpublish_volume(
        &self,
        request: Request<csi::ControllerUnpublishVolumeRequest>,
    ) -> Reply<csi::ControllerUnpublishVolumeResponse> {
        let request = request.into_inner();
        let key = volume_key(&request.volume_id);
        self.run(key, move |state| {
            state.unpublish(&request.volume_id, &request.node_id)?;
            Ok(csi::ControllerUnpublishVolumeResponse {})
        })
        .await
    }

    async fn validate_volume_capabilities(
        &self,
        request: Request<csi::ValidateVolumeCapabilitiesRequest>,
    ) -> Reply<csi::ValidateVolumeCapabilitiesResponse> {
        let request = request.into_inner();
        let key = volume_key(&request.volume_id);
        self.run(key, move |state| {
            if !state.is_ready(&request.volume_id)? {
                return Err(Status::not_found("unknown Block volume"));
            }
            if let Err(error) = check_capabilities(&request.volume_capabilities) {
                return Ok(csi::ValidateVolumeCapabilitiesResponse {
                    confirmed: None,
                    message: error.message().into(),
                });
            }
            Ok(csi::ValidateVolumeCapabilitiesResponse {
                confirmed: Some(csi::validate_volume_capabilities_response::Confirmed {
                    volume_context: request.volume_context,
                    volume_capabilities: request.volume_capabilities,
                    parameters: request.parameters,
                    mutable_parameters: Default::default(),
                }),
                message: String::new(),
            })
        })
        .await
    }

    async fn controller_get_capabilities(
        &self,
        _: Request<csi::ControllerGetCapabilitiesRequest>,
    ) -> Reply<csi::ControllerGetCapabilitiesResponse> {
        use csi::controller_service_capability::{Rpc, Type, rpc};
        Ok(Response::new(csi::ControllerGetCapabilitiesResponse {
            capabilities: [
                rpc::Type::CreateDeleteVolume,
                rpc::Type::PublishUnpublishVolume,
            ]
            .into_iter()
            .map(|operation| csi::ControllerServiceCapability {
                r#type: Some(Type::Rpc(Rpc {
                    r#type: operation as i32,
                })),
            })
            .collect(),
        }))
    }
}
