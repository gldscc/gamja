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
    sha256: String,
    object_version: String,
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
    fn part_provenance_fields_are_required_and_round_trip() {
        assert!(
            serde_json::from_slice::<Part>(br#"{"key":"upload-data/u1/0","bytes":42}"#).is_err()
        );
        assert!(
            serde_json::from_slice::<Part>(
                format!(
                    r#"{{"key":"upload-data/u1/0","bytes":42,"sha256":"sha256:{}"}}"#,
                    "a".repeat(64)
                )
                .as_bytes(),
            )
            .is_err()
        );
        assert!(
            serde_json::from_slice::<Part>(
                format!(
                    r#"{{"key":"upload-data/u1/0","bytes":42,"object_version":"{}"}}"#,
                    "b".repeat(64)
                )
                .as_bytes(),
            )
            .is_err()
        );

        let enriched = Part {
            key: "upload-data/u1/0".into(),
            bytes: 42,
            sha256: format!("sha256:{}", "a".repeat(64)),
            object_version: "b".repeat(64),
        };
        let encoded = serde_json::to_vec(&enriched).unwrap();
        let decoded: Part = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded.sha256, enriched.sha256);
        assert_eq!(decoded.object_version, enriched.object_version);
    }
}
