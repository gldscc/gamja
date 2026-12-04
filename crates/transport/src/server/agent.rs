//! Server handlers for `/v1/agent/status`, `/v1/agent/telemetry`, and `/v1/agent/admin`
//! (`contracts::agent::AgentAdmin`, commands `90..=100`).

use super::{ResponseBody, ServerState, dispatch::RpcRequest, work};
use crate::wire::{Decoder, agent as agent_wire};
use contracts::agent::{
    AgentAdmin, DeviceOpRequest, NodeStateRequest, OnlineGcRequest, PromoteTermRequest,
    SealSegmentRequest, StepDownRequest,
};
use hyper::Response;
use model::{Error, io::Class};
use std::sync::Arc;

#[derive(Clone, Copy)]
enum ReadOnlyRoute {
    Status,
    Telemetry,
    Other,
}

pub(super) async fn read_only(
    request: RpcRequest,
    service: Arc<dyn AgentAdmin>,
    state: &ServerState,
) -> Response<ResponseBody> {
    let route = match request.path() {
        agent_wire::PATH_STATUS => ReadOnlyRoute::Status,
        agent_wire::PATH_TELEMETRY => ReadOnlyRoute::Telemetry,
        _ => ReadOnlyRoute::Other,
    };
    work::message_class(request.into_body(), state, Class::Control, move |bytes| {
        let (cmd, d) = Decoder::request(bytes)?;
        d.finish()?;
        match (route, cmd) {
            (ReadOnlyRoute::Status, agent_wire::CMD_STATUS) => {
                agent_wire::encode_json_response(&service.status()?)
            }
            (ReadOnlyRoute::Telemetry, agent_wire::CMD_TELEMETRY) => {
                agent_wire::encode_json_response(&service.telemetry()?)
            }
            (
                ReadOnlyRoute::Status | ReadOnlyRoute::Telemetry,
                agent_wire::CMD_REPLICATION_STATUS,
            ) => agent_wire::encode_json_response(&service.replication_status()?),
            _ => Err(Error::InvalidArgument(
                "unknown or disallowed read-only agent RPC command".into(),
            )),
        }
    })
    .await
}

pub(super) async fn admin(
    request: RpcRequest,
    service: Arc<dyn AgentAdmin>,
    state: &ServerState,
) -> Response<ResponseBody> {
    work::message_class(request.into_body(), state, Class::Control, move |bytes| {
        let (cmd, mut d) = Decoder::request(bytes)?;
        match cmd {
            agent_wire::CMD_TRIGGER_ONLINE_GC => {
                let req: OnlineGcRequest = agent_wire::decode_json_request(&mut d)?;
                d.finish()?;
                req.validate()?;
                let report =
                    model::io::with_class(Class::Background, || service.trigger_online_gc(req))?;
                agent_wire::encode_json_response(&report)
            }
            agent_wire::CMD_TRIGGER_RECONCILE => {
                d.finish()?;
                let report =
                    model::io::with_class(Class::Background, || service.trigger_reconcile())?;
                agent_wire::encode_json_response(&report)
            }
            agent_wire::CMD_SET_NODE_STATE => {
                let req: NodeStateRequest = agent_wire::decode_json_request(&mut d)?;
                d.finish()?;
                req.validate()?;
                let next = service.set_node_state(req)?;
                agent_wire::encode_json_response(&next)
            }
            agent_wire::CMD_PLANNED_STEP_DOWN => {
                let req: StepDownRequest = agent_wire::decode_json_request(&mut d)?;
                d.finish()?;
                req.validate()?;
                let reply = service.planned_step_down(req)?;
                agent_wire::encode_json_response(&reply)
            }
            agent_wire::CMD_PROMOTE_TERM => {
                let req: PromoteTermRequest = agent_wire::decode_json_request(&mut d)?;
                d.finish()?;
                req.validate()?;
                let reply = service.promote_term(req)?;
                agent_wire::encode_json_response(&reply)
            }
            agent_wire::CMD_SEAL_SEGMENT => {
                let req: SealSegmentRequest = agent_wire::decode_json_request(&mut d)?;
                d.finish()?;
                req.validate()?;
                let report =
                    model::io::with_class(Class::Background, || service.seal_segment(req))?;
                agent_wire::encode_json_response(&report)
            }
            agent_wire::CMD_ANALYZE_CAPACITY => {
                d.finish()?;
                let dto = model::io::with_class(Class::Background, || service.analyze_capacity())?;
                agent_wire::encode_json_response(&dto)
            }
            agent_wire::CMD_DEVICE_OP => {
                let req: DeviceOpRequest = agent_wire::decode_json_request(&mut d)?;
                d.finish()?;
                let outcome = model::io::with_class(Class::Background, || service.device_op(req))?;
                agent_wire::encode_json_response(&outcome)
            }
            _ => Err(Error::InvalidArgument(
                "unknown agent admin RPC command".into(),
            )),
        }
    })
    .await
}
