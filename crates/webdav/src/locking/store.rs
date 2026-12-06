use super::Locks;
use crate::{Error, Result, request};
use contracts::StateStore;
use dav_server::{davpath::DavPath, ls::DavLock};
use serde::{Deserialize, Serialize};
use std::time::{Duration, UNIX_EPOCH};
use xmltree::Element;

pub(super) const MAX_LOCKS: u64 = 256;
pub(super) const MAX_PRUNE_PER_SCAN: usize = contracts::state::MAX_STATE_MUTATIONS - 1;
pub(super) const MAX_CAS_RETRIES: usize = 16;

#[derive(Serialize, Deserialize, Default)]
pub(super) struct Control {
    pub(super) count: u64,
    pub(super) after: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct Record {
    pub(super) path: String,
    pub(super) token: String,
    pub(super) principal: String,
    pub(super) owner: Option<String>,
    pub(super) expires: u64,
    pub(super) shared: bool,
    pub(super) deep: bool,
}

impl Record {
    pub(super) fn dav(&self) -> Result<DavLock> {
        let path = DavPath::new(&request::path::url(&self.path))
            .map_err(|_| Error::Corruption("invalid DAV lock path".into()))?;
        Ok(DavLock {
            token: self.token.clone(),
            path: Box::new(path),
            principal: Some(self.principal.clone()),
            owner: self
                .owner
                .as_ref()
                .and_then(|s| Element::parse(s.as_bytes()).ok())
                .map(Box::new),
            timeout_at: Some(UNIX_EPOCH + Duration::from_secs(self.expires)),
            timeout: Some(Duration::from_secs(self.expires.saturating_sub(now()))),
            shared: self.shared,
            deep: self.deep,
        })
    }
}

pub(super) fn now() -> u64 {
    model::time::now_secs()
}

pub(super) fn revision_mutation(
    key: String,
    rev: model::ChunkId,
    value: Option<Vec<u8>>,
) -> contracts::StateMutation {
    contracts::StateMutation {
        key,
        condition: contracts::StateCondition::Revision(rev),
        value,
    }
}

pub(super) fn load_control(store: &dyn StateStore) -> Result<(Control, Option<model::ChunkId>)> {
    match load_with_rev::<Control>(store, "control")? {
        Some((control, rev)) => Ok((control, Some(rev))),
        None => Ok((Control::default(), None)),
    }
}

pub(super) fn control_mutation(
    control: &Control,
    rev: Option<model::ChunkId>,
) -> Result<contracts::StateMutation> {
    Ok(contracts::StateMutation {
        key: "control".into(),
        condition: match rev {
            Some(rev) => contracts::StateCondition::Revision(rev),
            None => contracts::StateCondition::Missing,
        },
        value: Some(encode(control)?),
    })
}

pub(super) struct ScannedLocks {
    pub(super) active: Vec<(String, Record, model::ChunkId)>,
    pub(super) expired: Vec<(String, model::ChunkId)>,
}

pub(super) fn scan_prefix_with_revs(store: &dyn StateStore, prefix: &str) -> Result<ScannedLocks> {
    let mut active = Vec::new();
    let mut expired = Vec::new();
    let mut after = None;
    let cutoff = now();
    loop {
        let page = store.list(prefix, after.as_deref(), 16)?;
        for key in page.keys {
            if let Some((record, rev)) = load_with_rev::<Record>(store, &key)? {
                if record.expires > cutoff {
                    active.push((key, record, rev));
                    if active.len() > MAX_LOCKS as usize {
                        return Err(Error::Corruption("DAV lock count exceeds bounds".into()));
                    }
                } else if expired.len() < MAX_PRUNE_PER_SCAN {
                    expired.push((key, rev));
                }
            }
        }
        after = page.next_cursor;
        if after.is_none() {
            break;
        }
    }
    Ok(ScannedLocks { active, expired })
}

pub(super) fn encode(v: &impl Serialize) -> Result<Vec<u8>> {
    let b = serde_json::to_vec(v).map_err(Error::backend)?;
    if b.len() > 48 * 1024 {
        return Err(Error::InvalidArgument(
            "DAV lock record exceeds bound".into(),
        ));
    }
    Ok(b)
}

pub(super) fn decode<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > 48 * 1024 {
        return Err(Error::Corruption("oversized DAV lock".into()));
    }
    serde_json::from_slice(bytes).map_err(|_| Error::Corruption("invalid DAV lock record".into()))
}

pub(super) fn load_with_rev<T: serde::de::DeserializeOwned>(
    store: &dyn StateStore,
    key: &str,
) -> Result<Option<(T, model::ChunkId)>> {
    store
        .load(key)?
        .map(|b| Ok((decode(&b)?, model::ChunkId::from_bytes(&b))))
        .transpose()
}

#[cfg(test)]
pub(super) fn load<T: serde::de::DeserializeOwned>(
    store: &dyn StateStore,
    key: &str,
) -> Result<Option<T>> {
    load_with_rev(store, key).map(|opt| opt.map(|(value, _)| value))
}

pub(super) fn prune_expired(store: &dyn StateStore, keys: &[String]) -> Result<()> {
    if keys.is_empty() {
        return Ok(());
    }
    let cutoff = now();
    let mut changes = Vec::with_capacity(keys.len() + 1);
    for key in keys {
        let Some((record, rev)) = load_with_rev::<Record>(store, key)? else {
            continue;
        };
        if record.expires > cutoff {
            continue;
        }
        changes.push(contracts::StateMutation {
            key: key.clone(),
            condition: contracts::StateCondition::Revision(rev),
            value: None,
        });
    }
    if changes.is_empty() {
        return Ok(());
    }
    if let Some((mut control, control_rev)) = load_with_rev::<Control>(store, "control")? {
        let pruned = changes.len() as u64;
        control.count = control
            .count
            .checked_sub(pruned)
            .ok_or(Error::Corruption("DAV lock count underflow".into()))?;
        changes.push(contracts::StateMutation {
            key: "control".into(),
            condition: contracts::StateCondition::Revision(control_rev),
            value: Some(encode(&control)?),
        });
    }
    store.apply(&changes)
}

impl Locks {
    pub(super) fn key(&self, token: &str) -> Result<String> {
        let id = token
            .strip_prefix("urn:uuid:")
            .ok_or(Error::InvalidArgument("invalid DAV lock token".into()))?;
        if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return Err(Error::InvalidArgument("invalid DAV lock token".into()));
        }
        Ok(format!("{}{id}", self.prefix()))
    }

    pub(super) async fn scan(&self) -> Result<Vec<Record>> {
        let state = self.scope.state().clone();
        let prefix = self.prefix.clone();
        let (result, expired) = self
            .scope
            .state()
            .work(move || {
                let scanned = scan_prefix_with_revs(state.records.as_ref(), &prefix)?;
                let result = scanned.active.into_iter().map(|(_, rec, _)| rec).collect();
                let expired_keys = scanned
                    .expired
                    .into_iter()
                    .map(|(k, _)| k)
                    .collect::<Vec<_>>();
                Ok((result, expired_keys))
            })
            .await?;
        if !expired.is_empty()
            && let Ok(serial) = self.scope.state().lock_mutation.clone().try_lock_owned()
        {
            let state = self.scope.state().clone();
            let _ = self
                .scope
                .state()
                .work(move || {
                    let _serial = serial;
                    prune_expired(state.records.as_ref(), &expired)
                })
                .await;
        }
        Ok(result)
    }
}
