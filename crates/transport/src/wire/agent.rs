//! Wire codecs for `/v1/agent/*` (`contracts::agent::AgentAdmin`, commands `90..=100`).

use super::{Decoder, Encoder, MAX_MESSAGE};
use model::{Error, Result};
use serde::{Serialize, de::DeserializeOwned};

pub(crate) const PATH_STATUS: &str = "/v1/agent/status";
pub(crate) const PATH_TELEMETRY: &str = "/v1/agent/telemetry";
pub(crate) const PATH_ADMIN: &str = "/v1/agent/admin";

pub(crate) const CMD_STATUS: u8 = 90;
pub(crate) const CMD_TELEMETRY: u8 = 91;
pub(crate) const CMD_REPLICATION_STATUS: u8 = 92;
pub(crate) const CMD_TRIGGER_ONLINE_GC: u8 = 93;
pub(crate) const CMD_TRIGGER_RECONCILE: u8 = 94;
pub(crate) const CMD_SET_NODE_STATE: u8 = 95;
pub(crate) const CMD_PLANNED_STEP_DOWN: u8 = 96;
pub(crate) const CMD_PROMOTE_TERM: u8 = 97;
pub(crate) const CMD_SEAL_SEGMENT: u8 = 98;
pub(crate) const CMD_ANALYZE_CAPACITY: u8 = 99;
pub(crate) const CMD_DEVICE_OP: u8 = 100;

pub(crate) fn encode_empty_request(cmd: u8) -> Encoder {
    Encoder::request(cmd)
}

pub(crate) fn encode_json_request<T: Serialize>(cmd: u8, payload: &T) -> Result<Encoder> {
    let json = serde_json::to_vec(payload)
        .map_err(|_| Error::InvalidArgument("failed to encode agent RPC request".into()))?;
    if json.len() > MAX_MESSAGE - 32 {
        return Err(Error::InvalidArgument(
            "agent RPC request exceeds limit".into(),
        ));
    }
    let mut enc = Encoder::request(cmd);
    enc.u32(model::binary::checked_u32_len(
        json.len(),
        "agent RPC request JSON",
    )?);
    enc.raw_slice(&json);
    Ok(enc)
}

pub(crate) fn decode_json_request<T: DeserializeOwned>(d: &mut Decoder<'_>) -> Result<T> {
    let len = d.u32()? as usize;
    if len > MAX_MESSAGE - 32 {
        return Err(Error::InvalidArgument(
            "agent RPC request exceeds limit".into(),
        ));
    }
    let raw = d.take(len)?;
    serde_json::from_slice(raw)
        .map_err(|_| Error::InvalidArgument("invalid agent RPC JSON request".into()))
}

pub(crate) fn encode_json_response<T: Serialize>(payload: &T) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(payload).map_err(Error::backend)?;
    if json.len() > MAX_MESSAGE - 32 {
        return Err(Error::ResourceExhausted(
            "agent RPC response exceeds limit".into(),
        ));
    }
    let mut enc = Encoder::response();
    enc.u32(model::binary::checked_u32_len(
        json.len(),
        "agent RPC response JSON",
    )?);
    enc.raw_slice(&json);
    enc.finish()
}

pub(crate) fn decode_json_response<T: DeserializeOwned>(d: &mut Decoder<'_>) -> Result<T> {
    let len = d.u32()? as usize;
    if len > MAX_MESSAGE - 32 {
        return Err(Error::Corruption("agent RPC response exceeds limit".into()));
    }
    let raw = d.take(len)?;
    serde_json::from_slice(raw)
        .map_err(|_| Error::Corruption("invalid agent RPC JSON response".into()))
}
