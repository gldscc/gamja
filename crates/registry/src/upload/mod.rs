use crate::{
    server::{
        State,
        spool::{StagedBody, StagedObject, StagedPayload},
    },
    storage::{self, change, encoded},
    wire::{self, Error, Result},
};
use model::ObjectCondition;
use serde::{Deserialize, Serialize};
use std::{io::Write, sync::Arc};
#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct Upload {
    pub id: String,
    pub repo: String,
    pub owner: String,
    pub bytes: u64,
    pub parts: u32,
    pub phase: String,
    pub expires: u64,
    pub digest: Option<String>,
    pub cleanup: u32,
}
#[derive(Serialize, Deserialize)]
struct Part {
    key: String,
    bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    object_version: Option<String>,
}
fn key(id: &str) -> String {
    format!("upload/{id}")
}
fn part_key(id: &str, part: u32) -> String {
    format!("part/{id}/{part:08}")
}
#[derive(Serialize, Deserialize)]
pub(crate) struct Intent {
    pub key: String,
    pub bytes: u64,
    pub id: String,
}

mod append;
mod cleanup;
mod finish;
mod preflight;
mod start;
pub(crate) use append::append;
pub(crate) use cleanup::{cancel, cleanup, cleanup_intent};
use cleanup::{cleanup_parts, terminal};
pub(crate) use finish::finish;
pub(crate) use preflight::{validate_append, validate_start};
pub(crate) use start::{create, get};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn part_provenance_fields_are_backward_compatible() {
        let legacy: Part =
            serde_json::from_slice(br#"{"key":"upload-data/u1/0","bytes":42}"#).unwrap();
        assert_eq!(legacy.key, "upload-data/u1/0");
        assert_eq!(legacy.bytes, 42);
        assert_eq!(legacy.sha256, None);
        assert_eq!(legacy.object_version, None);
        let serialized_legacy = serde_json::to_string(&legacy).unwrap();
        assert!(!serialized_legacy.contains("sha256"));
        assert!(!serialized_legacy.contains("object_version"));

        let enriched = Part {
            key: "upload-data/u1/0".into(),
            bytes: 42,
            sha256: Some(format!("sha256:{}", "a".repeat(64))),
            object_version: Some("b".repeat(64)),
        };
        let encoded = serde_json::to_vec(&enriched).unwrap();
        let decoded: Part = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.sha256, enriched.sha256);
        assert_eq!(decoded.object_version, enriched.object_version);
    }
}
