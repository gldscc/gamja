//! Persistent catalog schema and bounded record encoding.
use super::*;
use serde::{Deserialize, Serialize};
#[derive(Serialize, Deserialize)]
pub(super) struct Record {
    pub container: Container,
    pub phase: String,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
}
#[derive(Serialize, Deserialize)]
pub(super) struct Retired {
    pub dataset: u64,
    pub after: Option<u64>,
}
#[derive(Serialize, Deserialize)]
pub(super) struct Control {
    pub root_dataset: Option<u64>,
    pub next: u64,
    pub slot: u32,
    pub epoch: u64,
}
pub(super) fn key(kind: Kind, name: &str) -> String {
    format!("{}/{name}", kind.prefix())
}
pub(super) fn encode(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|e| Error::Backend(Box::new(e)))
}
pub(super) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > 4096 {
        return Err(Error::Corruption("oversized container record".into()));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Corruption("invalid container record".into()))
}
pub(super) fn put(key: String, value: Vec<u8>) -> StateMutation {
    StateMutation {
        key,
        condition: StateCondition::Any,
        value: Some(value),
    }
}
pub(super) fn capacity_error(e: &Error) -> bool {
    match e {
        Error::ResourceExhausted(_) => true,
        Error::Io(e) => e.kind() == std::io::ErrorKind::StorageFull,
        Error::Backend(e) => {
            if let Some(e) = e.downcast_ref::<Error>() {
                capacity_error(e)
            } else if let Some(e) = e.downcast_ref::<filesystem::model::Error>() {
                match e {
                    filesystem::model::Error::Resource => true,
                    filesystem::model::Error::Storage(e) => capacity_error(e),
                    _ => false,
                }
            } else {
                false
            }
        }
        _ => false,
    }
}
pub(super) fn map(e: filesystem::model::Error) -> Error {
    Error::Backend(Box::new(e))
}
