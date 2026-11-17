use crate::{
    server::{State, shard, spool::Spool},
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
}
fn key(id: &str) -> String {
    format!("upload/{id}")
}
fn part_key(id: &str, part: u32) -> String {
    format!("part/{id}/{part:08}")
}
#[derive(Serialize, Deserialize)]
struct Intent {
    key: String,
    bytes: u64,
    id: String,
}

use std::sync::atomic::Ordering;
mod append;
mod cleanup;
mod finish;
mod preflight;
mod start;
pub(crate) use append::append;
pub(crate) use cleanup::{cancel, cleanup};
use cleanup::{cleanup_intent, cleanup_parts, terminal};
pub(crate) use finish::finish;
pub(crate) use preflight::{validate_append, validate_start};
pub(crate) use start::{create, get};
