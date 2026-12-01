//! Streaming web upload port. HTTP and session authorization remain in the authority.
use contracts::{containers::Kind, uploads::Source};
use model::Result;
use serde::Deserialize;
use std::{future::Future, pin::Pin};
pub type Work<T> = Pin<Box<dyn Future<Output = Result<T>> + Send>>;
pub type Body =
    Pin<Box<dyn futures_util::Stream<Item = std::io::Result<bytes::Bytes>> + Send + Sync>>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub operation: String,
    pub kind: Kind,
    pub share: String,
    pub path: String,
    pub id: Option<String>,
    pub source: Option<Source>,
    pub expected_version: Option<String>,
    pub after: Option<String>,
    pub after_part: Option<i32>,
    pub sha256: Option<String>,
}
/// Asynchronous resumable web-upload backend port delegated by the authentication authority.
///
/// Enforces per-upload byte caps via [`Uploads::max_bytes`], executes control commands
/// (`init`, `status`, `complete`, `abort`), and streams SHA-256-checked part bodies under
/// the authenticated `owner` principal.
pub trait Uploads: Send + Sync {
    fn max_bytes(&self) -> u64;
    fn command(&self, owner: String, command: Command) -> Work<serde_json::Value>;
    fn part(
        &self,
        owner: String,
        command: Command,
        number: i32,
        length: u64,
        sha256: String,
        body: Body,
    ) -> Work<contracts::uploads::Part>;
}
