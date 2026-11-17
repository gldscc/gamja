//! Resumable upload values. A session ID never grants access by itself.
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub name: String,
    pub size: u64,
    pub modified: u64,
    pub fingerprint: String,
    pub content_type: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Session {
    pub id: String,
    pub path: String,
    pub source: Source,
    pub part_bytes: u64,
    pub expires_at: Option<u64>,
    pub status: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Part {
    pub number: i32,
    pub size: u64,
    pub sha256: String,
}
#[derive(Serialize, Deserialize)]
pub struct Status {
    pub session: Session,
    pub parts: Vec<Part>,
    pub next_part: Option<i32>,
}
#[derive(Serialize, Deserialize)]
pub struct Page {
    pub sessions: Vec<Session>,
    pub next_cursor: Option<String>,
}
