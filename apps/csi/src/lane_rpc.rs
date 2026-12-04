//! Local lane administration on the existing private CSI Unix socket.
use gamja_csi::{
    config,
    controller::{Controller, LaneRelocation},
    lane::{self, Step, lane_control_client::LaneControlClient, lane_control_server::LaneControl},
};
use hyper_util::rt::TokioIo;
use serde::{Serialize, de::DeserializeOwned};
use std::{path::Path, sync::Arc, time::Duration};
use tokio::net::UnixStream;
use tonic::{Request, Response, Status, transport::Endpoint};

const DOCUMENT_LIMIT: usize = 16 * 1024;
pub(super) const MESSAGE_LIMIT: usize = 2 * DOCUMENT_LIMIT + 128;

pub(super) enum Service {
    Controller(Arc<Controller>),
    #[cfg(target_os = "linux")]
    Node(Arc<gamja_csi::node::Node>),
}

fn read<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, Status> {
    serde_json::from_slice(bytes)
        .map_err(|_| Status::invalid_argument("invalid Block lane document"))
}

fn write(value: &impl Serialize) -> Result<Vec<u8>, Status> {
    serde_json::to_vec(value).map_err(|_| Status::internal("cannot encode Block lane document"))
}

#[tonic::async_trait]
impl LaneControl for Service {
    async fn advance(
        &self,
        request: Request<lane::Request>,
    ) -> Result<Response<lane::Reply>, Status> {
        let request = request.into_inner();
        if request.record.len() > DOCUMENT_LIMIT || request.grant.len() > DOCUMENT_LIMIT {
            return Err(Status::invalid_argument(
                "Block lane document exceeds its limit",
            ));
        }
        let step = Step::try_from(request.step)
            .map_err(|_| Status::invalid_argument("invalid Block lane step"))?;
        if (step == Step::Resume) == request.grant.is_empty() {
            return Err(Status::invalid_argument(
                "only lane resume requires a grant",
            ));
        }
        let record = match (self, step) {
            (Self::Controller(controller), Step::Prepare | Step::CatchUp) => {
                controller
                    .prepare_lane(read(&request.record)?, step == Step::CatchUp)
                    .await?;
                Vec::new()
            }
            (Self::Controller(controller), Step::CutOver) => {
                write(&controller.cut_over_lane(read(&request.record)?).await?)?
            }
            (Self::Controller(controller), Step::Complete) => {
                controller.complete_lane(read(&request.record)?).await?;
                Vec::new()
            }
            #[cfg(target_os = "linux")]
            (Self::Node(node), Step::Hold) => {
                write(&node.hold_managed_lane(read(&request.record)?).await?)?
            }
            #[cfg(target_os = "linux")]
            (Self::Node(node), Step::Resume) => write(
                &node
                    .resume_managed_lane(read(&request.record)?, read(&request.grant)?)
                    .await?,
            )?,
            _ => {
                return Err(Status::unimplemented(
                    "this CSI socket does not own the requested Block lane step",
                ));
            }
        };
        Ok(Response::new(lane::Reply { record }))
    }
}

pub(super) async fn command(args: &[std::ffi::OsString]) -> Result<(), Box<dyn std::error::Error>> {
    let [socket, action, document, rest @ ..] = args else {
        return Err("expected socket, lane action and input document".into());
    };
    if !Path::new(socket).is_absolute() {
        return Err("CSI socket path must be absolute".into());
    }
    let step = match action.to_str() {
        Some("prepare") => Step::Prepare,
        Some("catch-up") => Step::CatchUp,
        Some("hold") => Step::Hold,
        Some("cut-over") => Step::CutOver,
        Some("resume") => Step::Resume,
        Some("complete") => Step::Complete,
        _ => return Err("invalid Block lane action".into()),
    };
    let grant = match (step, rest) {
        (Step::Resume, [path]) => model::fs::read_bounded(Path::new(path), DOCUMENT_LIMIT)?,
        (Step::Resume, _) => return Err("lane resume requires the published grant".into()),
        (_, []) => Vec::new(),
        _ => return Err("unexpected Block lane arguments".into()),
    };
    let record = match step {
        Step::CutOver | Step::Complete => {
            model::fs::read_bounded(Path::new(document), DOCUMENT_LIMIT)?
        }
        _ => write(&config::read_config::<LaneRelocation>(Path::new(document))?)?,
    };
    let path = Path::new(socket).to_owned();
    let connection = Endpoint::from_static("http://localhost")
        .connect_timeout(Duration::from_secs(5))
        .connect_with_connector(tower::service_fn(move |_| {
            let path = path.clone();
            async { UnixStream::connect(path).await.map(TokioIo::new) }
        }))
        .await?;
    let reply = LaneControlClient::new(connection)
        .max_decoding_message_size(MESSAGE_LIMIT)
        .advance(lane::Request {
            step: step as i32,
            record,
            grant,
        })
        .await?
        .into_inner();
    if !reply.record.is_empty() {
        println!("{}", std::str::from_utf8(&reply.record)?);
    }
    Ok(())
}
