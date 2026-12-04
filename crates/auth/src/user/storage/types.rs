//! Core value types and path validation for user-facing file/bucket share storage.

use model::{Error, Result};
use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub struct Share {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub read_only: bool,
    pub export_path: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct Node {
    pub name: String,
    pub kind: String,
    pub size: u64,
    pub modified_unix_seconds: i64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub version: String,
}

#[derive(Serialize)]
pub struct Directory {
    pub version: String,
    pub entries: Vec<Node>,
    pub next_cursor: Option<String>,
}

#[derive(Serialize)]
pub struct MoveOutcome {
    pub source_removed: bool,
}

pub struct Binding {
    pub id: String,
    pub lease: std::sync::Arc<dyn Send + Sync>,
}

#[derive(Clone, Copy)]
pub struct Collection<'a> {
    pub share: &'a str,
    pub source: &'a str,
    pub source_version: &'a str,
    pub target: &'a str,
    pub target_version: Option<&'a str>,
    pub epoch: u64,
    pub recursive: bool,
}

pub fn validate_path(path: &str) -> Result<()> {
    if path.len() > 4096
        || path.starts_with('/')
        || path.ends_with('/')
        || (!path.is_empty()
            && path.split('/').any(|s| {
                s.is_empty() || s == "." || s == ".." || s.len() > 255 || s.contains('\0')
            }))
    {
        return Err(Error::InvalidArgument("invalid share-relative path".into()));
    }
    Ok(())
}
