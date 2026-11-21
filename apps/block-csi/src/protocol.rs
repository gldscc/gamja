//! Shared controller-to-node attachment data and validation at the CSI boundary.
use crate::{
    config::{self, Route},
    csi,
};
use model::Error;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tonic::Status;

const GRANT_KEY: &str = "gamja.grant";

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PublishGrant {
    pub bytes: u64,
    pub generation: u64,
    pub routes: [Route; 2],
}

impl PublishGrant {
    pub(crate) fn into_context(self) -> Result<HashMap<String, String>, Status> {
        let grant =
            serde_json::to_string(&self).map_err(|_| Status::internal("invalid CSI grant"))?;
        Ok(HashMap::from([(GRANT_KEY.into(), grant)]))
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn from_context(context: &HashMap<String, String>) -> Result<Self, Status> {
        let grant = context
            .get(GRANT_KEY)
            .ok_or_else(|| Status::invalid_argument("missing controller attachment grant"))?;
        serde_json::from_str(grant)
            .map_err(|_| Status::invalid_argument("invalid controller attachment grant"))
    }
}

pub(crate) struct WriterIdentity<'a> {
    pub name: &'a str,
    pub writer: [u8; 16],
}

impl<'a> WriterIdentity<'a> {
    pub(crate) fn parse(node: &'a str) -> model::Result<Self> {
        let (name, writer) = node.rsplit_once('@').ok_or(Error::InvalidArgument(
            "missing writer identity in CSI node ID",
        ))?;
        if name.is_empty()
            || name.len() > 253
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-'))
        {
            return Err(Error::InvalidArgument("invalid CSI node name"));
        }
        let writer = config::identity(writer)?;
        Ok(Self { name, writer })
    }
}

pub fn parse_node_id(node: &str) -> Result<[u8; 16], Status> {
    WriterIdentity::parse(node)
        .map(|identity| identity.writer)
        .map_err(|error| match error {
            Error::InvalidArgument(reason) => Status::invalid_argument(reason),
            _ => Status::invalid_argument("invalid CSI writer identity"),
        })
}

pub fn check_capabilities(capabilities: &[csi::VolumeCapability]) -> Result<(), Status> {
    use csi::volume_capability::{AccessType, access_mode::Mode};
    if capabilities.is_empty()
        || capabilities.iter().any(|capability| {
            !matches!(capability.access_type, Some(AccessType::Block(_)))
                || !capability.access_mode.as_ref().is_some_and(|access| {
                    access.mode == Mode::SingleNodeWriter as i32
                        || access.mode == Mode::SingleNodeSingleWriter as i32
                })
        })
    {
        return Err(Status::invalid_argument(
            "use raw Block with single-node write access",
        ));
    }
    Ok(())
}
