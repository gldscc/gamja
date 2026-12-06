use crate::{
    server::State,
    wire::{Error, Result},
};
use contracts::{StateCondition, StateMutation};
use model::ChunkId;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Counters {
    pub version: u8,
    pub uploads: u64,
    pub bytes: u64,
}
impl Default for Counters {
    fn default() -> Self {
        Self {
            version: 1,
            uploads: 0,
            bytes: 0,
        }
    }
}
pub(crate) fn now() -> u64 {
    model::time::now_secs()
}
pub(crate) fn encoded(value: &impl Serialize) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value)
        .map_err(|_| Error::new(500, "UNKNOWN", "registry state encoding failed"))?;
    if bytes.len() > 60 * 1024 {
        return Err(Error::new(
            413,
            "SIZE_INVALID",
            "registry metadata record too large",
        ));
    }
    Ok(bytes)
}
pub(crate) fn decode<T: DeserializeOwned>(
    raw: contracts::StateValue,
) -> Result<(T, contracts::StateValue)> {
    if raw.len() > 60 * 1024 {
        return Err(Error::new(
            500,
            "UNKNOWN",
            "oversized registry state record",
        ));
    }
    let value = serde_json::from_slice(&raw)
        .map_err(|_| Error::new(500, "UNKNOWN", "invalid registry state record"))?;
    Ok((value, raw))
}
pub(crate) fn load_from<T: DeserializeOwned>(
    records: &dyn contracts::StateStore,
    key: &str,
) -> Result<Option<(T, contracts::StateValue)>> {
    records.load(key)?.map(decode).transpose()
}
pub(crate) fn load<T: DeserializeOwned>(
    state: &State,
    key: &str,
) -> Result<Option<(T, contracts::StateValue)>> {
    load_from(state.records.as_ref(), key)
}
pub(crate) fn change(key: String, old: Option<&[u8]>, value: Option<Vec<u8>>) -> StateMutation {
    StateMutation {
        key,
        condition: old.map_or(StateCondition::Missing, |old| {
            StateCondition::Revision(ChunkId::from_bytes(old))
        }),
        value,
    }
}
pub(crate) fn any(key: String, value: Option<Vec<u8>>) -> StateMutation {
    StateMutation {
        key,
        condition: StateCondition::Any,
        value,
    }
}
pub(crate) fn counters(state: &State) -> Result<(Counters, contracts::StateValue)> {
    load(state, "control")?
        .ok_or_else(|| Error::new(500, "UNKNOWN", "registry control record missing"))
}
pub(crate) fn mark_repo(repo: &str) -> StateMutation {
    any(
        format!("repo/{}", model::hex::encode(repo.as_bytes())),
        Some(repo.as_bytes().to_vec()),
    )
}
pub(crate) fn repo_exists(state: &State, repo: &str) -> Result<bool> {
    Ok(state
        .records
        .load(&format!("repo/{}", model::hex::encode(repo.as_bytes())))?
        .is_some())
}

pub(crate) fn preflight(changes: &[StateMutation]) -> Result<()> {
    let mut bytes = 0usize;
    if changes.is_empty() || changes.len() > contracts::state::MAX_STATE_MUTATIONS {
        return Err(Error::new(
            413,
            "SIZE_INVALID",
            "registry atomic metadata batch too large",
        ));
    }
    for (index, change) in changes.iter().enumerate() {
        if change.key.len() > contracts::state::MAX_STATE_KEY_BYTES
            || changes[..index].iter().any(|old| old.key == change.key)
        {
            return Err(Error::new(
                413,
                "SIZE_INVALID",
                "invalid registry metadata batch",
            ));
        }
        bytes = bytes
            .checked_add(change.key.len())
            .and_then(|n| n.checked_add(change.value.as_ref().map_or(0, Vec::len)))
            .filter(|n| *n <= contracts::state::MAX_ATOMIC_STATE_BYTES)
            .ok_or_else(|| {
                Error::new(
                    413,
                    "SIZE_INVALID",
                    "registry atomic metadata bytes exceed bound",
                )
            })?;
    }
    Ok(())
}
