//! Multipart state owned by the raw authority. Files are transient unacknowledged input only.
mod complete;
mod listing;
mod part;
mod quota;
mod reader;
pub(super) mod records;
mod session;
pub mod web;

pub(crate) use complete::complete;
pub(crate) use listing::{parts, uploads};
pub(crate) use part::upload;
pub(crate) use records::initialize;
pub(crate) use session::{abort, cleanup, create};

use super::{part::StoredPart, session::Session};
use serde::{Deserialize, Serialize};

const SESSION_CHARGE: u64 = 64 * 1024;
const PART_CHARGE: u64 = 4096;
const RETRIES: usize = 16;

#[derive(Clone, Serialize, Deserialize)]
struct Control {
    version: u8,
    #[serde(default)]
    dataset_indexed: bool,
    slots: u64,
    bytes: u64,
}
impl Default for Control {
    fn default() -> Self {
        Self {
            version: 1,
            dataset_indexed: true,
            slots: 0,
            bytes: 0,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub(super) struct Upload {
    id: String,
    #[serde(default)]
    web: Option<super::web::Metadata>,
    dataset: u64,
    sequence: u64,
    session: Session,
    phase: Phase,
    inflight: Option<String>,
}
#[derive(Serialize, Deserialize)]
enum Phase {
    Open,
    Completing {
        signature: String,
        condition: Frozen,
        #[serde(default)]
        publication_signature: Option<[u8; 32]>,
    },
    Done,
    Aborting,
}
#[derive(Clone, Serialize, Deserialize)]
enum Frozen {
    Missing,
    Version([u8; 32]),
}
impl Frozen {
    fn condition(&self) -> model::ObjectCondition {
        match self {
            Self::Missing => model::ObjectCondition::Missing,
            Self::Version(version) => {
                model::ObjectCondition::Version(model::ObjectVersion(*version))
            }
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Intent {
    id: String,
    upload: String,
    part: i32,
    dataset: u64,
    new_data: String,
    new_charge: u64,
    old_data: Option<String>,
    old_charge: u64,
    published: bool,
}
#[derive(Serialize, Deserialize)]
struct PartRecord {
    dataset: u64,
    part: StoredPart,
}

struct Loaded<T> {
    value: T,
    bytes: contracts::StateValue,
}

fn native(state: &crate::server::State) -> &crate::PersistentState {
    state
        .config
        .persistent_state
        .as_ref()
        .expect("native multipart backend selected")
}
fn data_key(upload: &str, data: &str) -> String {
    format!("data/{upload}/{data}")
}
fn dataset_prefix(dataset: u64) -> String {
    format!("d/{dataset:020}/")
}
fn dataset_key(upload: &Upload) -> String {
    format!("{}{}", dataset_prefix(upload.dataset), upload.id)
}
fn upload_key(id: &str) -> String {
    format!("u/{id}")
}
fn part_key(id: &str, number: i32) -> String {
    format!("p/{id}/{number:05}")
}
fn intent_key(id: &str, intent: &str) -> String {
    format!("q/{id}/{intent}")
}
fn ttl_key(upload: &Upload) -> String {
    format!("t/{:020}/{}", upload.session.touched, upload.id)
}
fn index_prefix(bucket: &str, owner: &str) -> String {
    use sha2::Digest;
    format!(
        "i/{bucket}/{}/",
        hex::encode(sha2::Sha256::digest(owner.as_bytes()))
    )
}
fn ordered_key(key: &str) -> String {
    key.replace('\0', "\0\u{1}") + "\0\0"
}
fn web_index_prefix(bucket: &str, owner: &str) -> String {
    use sha2::Digest;
    let mut hash = sha2::Sha256::new();
    hash.update((bucket.len() as u64).to_be_bytes());
    hash.update(bucket.as_bytes());
    hash.update(owner.as_bytes());
    format!("wi/{}/", hex::encode(hash.finalize()))
}
fn index_key(upload: &Upload) -> String {
    if upload.web.is_some() {
        return format!(
            "{}{}",
            web_index_prefix(&upload.session.bucket, &upload.session.owner),
            upload.id
        );
    }
    format!(
        "{}{}{}",
        index_prefix(&upload.session.bucket, &upload.session.owner),
        ordered_key(&upload.session.key),
        upload.id
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ordered_encoding_preserves_prefixes_nuls_and_utf8() {
        let keys = ["a", "a\0", "a\0x", "a\u{1}", "a-", "a/", "감"];
        let mut original = keys.to_vec();
        original.sort();
        let mut encoded = keys
            .into_iter()
            .map(|key| (ordered_key(key), key))
            .collect::<Vec<_>>();
        encoded.sort_by(|left, right| left.0.cmp(&right.0));
        assert_eq!(
            encoded.into_iter().map(|(_, key)| key).collect::<Vec<_>>(),
            original
        );
    }
}
