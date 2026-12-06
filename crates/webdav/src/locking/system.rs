use super::{
    Locks,
    store::{
        Control, MAX_CAS_RETRIES, MAX_LOCKS, MAX_PRUNE_PER_SCAN, Record, control_mutation, encode,
        load_control, load_with_rev, now, revision_mutation, scan_prefix_with_revs,
    },
};
use crate::{Error, Result};
use contracts::{StateCondition, StateMutation, StateStore};
use dav_server::{davpath::DavPath, ls::*};
use std::{
    sync::Arc,
    time::{Duration, UNIX_EPOCH},
};
use xmltree::Element;

fn relative(p: &DavPath) -> String {
    String::from_utf8_lossy(p.as_bytes())
        .trim_matches('/')
        .into()
}

pub(super) fn covers(root: &str, path: &str, deep: bool) -> bool {
    root == path
        || (deep
            && (root.is_empty() || path.strip_prefix(root).is_some_and(|r| r.starts_with('/'))))
}

fn sentinel_lock(
    path: &DavPath,
    principal: String,
    expires: u64,
    shared: bool,
    deep: bool,
) -> DavLock {
    DavLock {
        token: String::new(),
        path: Box::new(path.clone()),
        principal: Some(principal),
        owner: None,
        timeout_at: Some(UNIX_EPOCH + Duration::from_secs(expires)),
        timeout: Some(Duration::from_secs(expires.saturating_sub(now()))),
        shared,
        deep,
    }
}

fn lazy_prune_global(
    store: &dyn StateStore,
    control: &mut Control,
    control_rev: Option<model::ChunkId>,
) -> Result<bool> {
    let page = store.list("l/", control.after.as_deref(), 16)?;
    let cutoff = now();
    let mut changes = Vec::new();
    let mut pruned = 0u64;
    for key in &page.keys {
        if changes.len() >= MAX_PRUNE_PER_SCAN {
            break;
        }
        if let Some((old, rev)) = load_with_rev::<Record>(store, key)?
            && old.expires <= cutoff
        {
            changes.push(revision_mutation(key.clone(), rev, None));
            pruned += 1;
        }
    }
    control.after = page.next_cursor;
    if pruned == 0 {
        return Ok(false);
    }
    control.count = control
        .count
        .checked_sub(pruned)
        .ok_or(Error::Corruption("DAV lock count underflow".into()))?;
    changes.push(control_mutation(control, control_rev)?);
    store.apply(&changes)?;
    Ok(true)
}

fn new_lock_token() -> Result<(String, String)> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(Error::backend)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let h = model::hex::encode(&bytes);
    let id = format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    );
    let token = format!("urn:uuid:{id}");
    Ok((id, token))
}

impl DavLockSystem for Locks {
    fn lock(
        &self,
        path: &DavPath,
        _principal: Option<&str>,
        owner: Option<&Element>,
        timeout: Option<Duration>,
        shared: bool,
        deep: bool,
    ) -> LsFuture<'_, std::result::Result<DavLock, DavLock>> {
        let dav_path = path.clone();
        let path = relative(path);
        let timeout = timeout
            .unwrap_or(Duration::from_secs(600))
            .as_secs()
            .clamp(1, 600);
        let locks = self.clone();
        let mut owner_bytes = Vec::new();
        if let Some(owner) = owner {
            let _ = owner.write(&mut owner_bytes);
        }
        let owner = String::from_utf8(owner_bytes)
            .ok()
            .filter(|s| !s.is_empty());
        Box::pin(async move {
            let sentinel = sentinel_lock(
                &dav_path,
                locks.scope.auth().owner.clone(),
                now() + timeout,
                shared,
                deep,
            );
            if owner.as_ref().is_some_and(|s| s.len() > 2048) {
                return Err(sentinel);
            }
            let serial = Arc::new(locks.scope.state().lock_mutation.clone().lock_owned().await);
            let state = locks.scope.state().clone();
            let owner_id = locks.scope.auth().owner.clone();
            let prefix = locks.prefix.clone();
            let held = locks.scope.clone();
            let err_sentinel = sentinel.clone();
            locks
                .scope
                .state()
                .work(move || {
                    let _serial = serial;
                    let _held = held;
                    for _ in 0..MAX_CAS_RETRIES {
                        let (mut control, mut control_rev) = load_control(state.records.as_ref())?;
                        match lazy_prune_global(state.records.as_ref(), &mut control, control_rev) {
                            Ok(true) => {
                                (control, control_rev) = load_control(state.records.as_ref())?;
                            }
                            Ok(false) => {}
                            Err(Error::Conflict(_)) => continue,
                            Err(err) => return Err(err),
                        }
                        let scanned = scan_prefix_with_revs(state.records.as_ref(), &prefix)?;
                        let active = scanned.active;
                        let expired_prefix = scanned.expired;
                        if !expired_prefix.is_empty() {
                            let mut prune_changes: Vec<StateMutation> = expired_prefix
                                .into_iter()
                                .map(|(k, rev)| revision_mutation(k, rev, None))
                                .collect();
                            control.count =
                                control
                                    .count
                                    .checked_sub(prune_changes.len() as u64)
                                    .ok_or(Error::Corruption("DAV lock count underflow".into()))?;
                            prune_changes.push(control_mutation(&control, control_rev)?);
                            match state.records.apply(&prune_changes) {
                                Ok(()) => {
                                    (control, control_rev) = load_control(state.records.as_ref())?;
                                }
                                Err(Error::Conflict(_)) => continue,
                                Err(err) => return Err(err),
                            }
                        }
                        let mut covering = 0;
                        for (_, old, _) in &active {
                            if covers(&old.path, &path, old.deep) || covers(&path, &old.path, deep)
                            {
                                covering += 1;
                                if !shared || !old.shared || covering >= 32 {
                                    return Ok(Err(old.dav().unwrap_or_else(|_| sentinel.clone())));
                                }
                            }
                        }
                        if control.count >= MAX_LOCKS {
                            return Err(Error::ResourceExhausted("DAV lock limit reached".into()));
                        }
                        let (id, token) = new_lock_token()?;
                        let record = Record {
                            path: path.clone(),
                            token,
                            principal: owner_id.clone(),
                            owner: owner.clone(),
                            expires: now() + timeout,
                            shared,
                            deep,
                        };
                        control.count += 1;
                        match state.records.apply(&[
                            StateMutation {
                                key: format!("{prefix}{id}"),
                                condition: StateCondition::Missing,
                                value: Some(encode(&record)?),
                            },
                            control_mutation(&control, control_rev)?,
                        ]) {
                            Ok(()) => return record.dav().map(Ok),
                            Err(Error::Conflict(_)) => continue,
                            Err(err) => return Err(err),
                        }
                    }
                    Err(Error::Conflict("DAV lock CAS retries exhausted".into()))
                })
                .await
                .map_err(|_| err_sentinel)?
        })
    }

    fn unlock(&self, path: &DavPath, token: &str) -> LsFuture<'_, std::result::Result<(), ()>> {
        let locks = self.clone();
        let key = locks.key(token);
        let path = relative(path);
        Box::pin(async move {
            let key = key.map_err(|_| ())?;
            let serial = Arc::new(locks.scope.state().lock_mutation.clone().lock_owned().await);
            let state = locks.scope.state().clone();
            let owner = locks.scope.auth().owner.clone();
            let held = locks.scope.clone();
            locks
                .scope
                .state()
                .work(move || {
                    let _serial = serial;
                    let _held = held;
                    for _ in 0..MAX_CAS_RETRIES {
                        let Some((old, old_rev)) =
                            load_with_rev::<Record>(state.records.as_ref(), &key)?
                        else {
                            return Err(Error::NotFound);
                        };
                        if old.path != path || old.principal != owner || old.expires <= now() {
                            return Err(Error::Unauthorized);
                        }
                        let (mut control, control_rev) = load_control(state.records.as_ref())?;
                        control.count = control
                            .count
                            .checked_sub(1)
                            .ok_or(Error::Corruption("DAV lock count underflow".into()))?;
                        match state.records.apply(&[
                            revision_mutation(key.clone(), old_rev, None),
                            control_mutation(&control, control_rev)?,
                        ]) {
                            Ok(()) => return Ok(()),
                            Err(Error::Conflict(_)) => continue,
                            Err(err) => return Err(err),
                        }
                    }
                    Err(Error::Conflict("DAV unlock CAS retries exhausted".into()))
                })
                .await
                .map_err(|_| ())
        })
    }

    fn refresh(
        &self,
        path: &DavPath,
        token: &str,
        timeout: Option<Duration>,
    ) -> LsFuture<'_, std::result::Result<DavLock, ()>> {
        let locks = self.clone();
        let key = locks.key(token);
        let path = relative(path);
        let timeout = timeout
            .unwrap_or(Duration::from_secs(600))
            .as_secs()
            .clamp(1, 600);
        Box::pin(async move {
            let key = key.map_err(|_| ())?;
            let serial = Arc::new(locks.scope.state().lock_mutation.clone().lock_owned().await);
            let state = locks.scope.state().clone();
            let owner = locks.scope.auth().owner.clone();
            let held = locks.scope.clone();
            locks
                .scope
                .state()
                .work(move || {
                    let _serial = serial;
                    let _held = held;
                    for _ in 0..MAX_CAS_RETRIES {
                        let Some((mut old, old_rev)) =
                            load_with_rev::<Record>(state.records.as_ref(), &key)?
                        else {
                            return Err(Error::NotFound);
                        };
                        if old.path != path || old.principal != owner || old.expires <= now() {
                            return Err(Error::Unauthorized);
                        }
                        old.expires = now() + timeout;
                        match state.records.apply(&[revision_mutation(
                            key.clone(),
                            old_rev,
                            Some(encode(&old)?),
                        )]) {
                            Ok(()) => return old.dav(),
                            Err(Error::Conflict(_)) => continue,
                            Err(err) => return Err(err),
                        }
                    }
                    Err(Error::Conflict("DAV refresh CAS retries exhausted".into()))
                })
                .await
                .map_err(|_| ())
        })
    }

    fn check(
        &self,
        path: &DavPath,
        _principal: Option<&str>,
        _ignore: bool,
        deep: bool,
        tokens: &[String],
    ) -> LsFuture<'_, std::result::Result<(), DavLock>> {
        let locks = self.clone();
        let dav_path = path.clone();
        let path = relative(path);
        let tokens = tokens.to_vec();
        Box::pin(async move {
            let sentinel = sentinel_lock(&dav_path, String::new(), now(), false, deep);
            let rows = locks.scan().await.map_err(|_| sentinel.clone())?;
            let applicable = rows
                .into_iter()
                .filter(|r| covers(&r.path, &path, r.deep) || covers(&path, &r.path, deep))
                .collect::<Vec<_>>();
            for lock in &applicable {
                let valid = |r: &Record| {
                    r.principal == locks.scope.auth().owner && tokens.iter().any(|t| t == &r.token)
                };
                if !lock.shared && !valid(lock) {
                    return Err(lock.dav().unwrap_or_else(|_| sentinel.clone()));
                }
                if lock.shared
                    && !applicable
                        .iter()
                        .any(|r| r.path == lock.path && r.shared && valid(r))
                {
                    return Err(lock.dav().unwrap_or_else(|_| sentinel.clone()));
                }
            }
            Ok(())
        })
    }

    fn discover(&self, path: &DavPath) -> LsFuture<'_, Vec<DavLock>> {
        let path = relative(path);
        Box::pin(async move {
            self.scan()
                .await
                .unwrap_or_default()
                .into_iter()
                .filter(|r| covers(&r.path, &path, r.deep))
                .take(32)
                .filter_map(|r| r.dav().ok())
                .collect()
        })
    }

    fn delete(&self, path: &DavPath) -> LsFuture<'_, std::result::Result<(), ()>> {
        let locks = self.clone();
        let path = relative(path);
        Box::pin(async move {
            if locks.scope.is_deferred_lock_destination(&path) {
                return Ok(());
            }
            let serial = Arc::new(locks.scope.state().lock_mutation.clone().lock_owned().await);
            let state = locks.scope.state().clone();
            let prefix = locks.prefix.clone();
            let held = locks.scope.clone();
            locks
                .scope
                .state()
                .work(move || {
                    let _serial = serial;
                    let _held = held;
                    let mut retries = 0usize;
                    loop {
                        let scanned = scan_prefix_with_revs(state.records.as_ref(), &prefix)?;
                        let matching: Vec<_> = scanned
                            .active
                            .into_iter()
                            .filter(|(_, r, _)| covers(&path, &r.path, true))
                            .take(MAX_PRUNE_PER_SCAN)
                            .collect();
                        if matching.is_empty() {
                            return Ok(());
                        }
                        let (mut control, control_rev) = load_control(state.records.as_ref())?;
                        control.count = control
                            .count
                            .checked_sub(matching.len() as u64)
                            .ok_or(Error::Corruption("DAV lock count underflow".into()))?;
                        let mut changes: Vec<StateMutation> = matching
                            .into_iter()
                            .map(|(k, _, rev)| revision_mutation(k, rev, None))
                            .collect();
                        changes.push(control_mutation(&control, control_rev)?);
                        match state.records.apply(&changes) {
                            Ok(()) => retries = 0,
                            Err(Error::Conflict(_)) => {
                                retries += 1;
                                if retries >= MAX_CAS_RETRIES {
                                    return Err(Error::Conflict(
                                        "DAV delete CAS retries exhausted".into(),
                                    ));
                                }
                            }
                            Err(err) => return Err(err),
                        }
                    }
                })
                .await
                .map_err(|_| ())
        })
    }
}
