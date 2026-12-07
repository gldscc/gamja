use super::{
    Locks,
    store::{
        MAX_CAS_RETRIES, MAX_LOCKS, MAX_PRUNE_PER_SCAN, Record, load_with_rev, lock_item, lock_key,
        meta_put_action, missing_condition, now, rev_condition, scan_scope_with_revs, table_id,
    },
};
use crate::{Error, Result};
use contracts::table::{TransactWriteAction, TransactWriteReq};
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
            let scope_key = locks.scope_key.to_string();
            let held = locks.scope.clone();
            let err_sentinel = sentinel.clone();
            locks
                .scope
                .state()
                .work(move || {
                    let _serial = serial;
                    let _held = held;
                    let tid = table_id(&state.tables)?;
                    for _ in 0..MAX_CAS_RETRIES {
                        let scanned = scan_scope_with_revs(&state.tables, &scope_key)?;
                        if !scanned.expired.is_empty() {
                            let prune_actions: Vec<TransactWriteAction> = scanned
                                .expired
                                .into_iter()
                                .map(|(tok_id, rev)| TransactWriteAction::Delete {
                                    table_id: tid,
                                    key: lock_key(&scope_key, &tok_id),
                                    condition: Some(rev_condition(rev)),
                                })
                                .collect();
                            match state.tables.tables().transact_write(&TransactWriteReq {
                                client_request_token: None,
                                items: prune_actions,
                            }) {
                                Ok(_) | Err(Error::Conflict(_)) => {}
                                Err(err) => return Err(err),
                            }
                            continue;
                        }
                        let mut covering = 0;
                        for (_, old, _) in &scanned.active {
                            if covers(&old.path, &path, old.deep) || covers(&path, &old.path, deep)
                            {
                                covering += 1;
                                if !shared || !old.shared || covering >= 32 {
                                    return Ok(Err(old.dav().unwrap_or_else(|_| sentinel.clone())));
                                }
                            }
                        }
                        if scanned.active.len() >= MAX_LOCKS as usize {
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
                        let actions = vec![
                            TransactWriteAction::Put {
                                table_id: tid,
                                item: lock_item(&scope_key, &id, &record)?,
                                condition: Some(missing_condition()),
                            },
                            meta_put_action(
                                tid,
                                &scope_key,
                                scanned.meta_epoch.wrapping_add(1),
                                scanned.meta_rev,
                            ),
                        ];
                        match state.tables.tables().transact_write(&TransactWriteReq {
                            client_request_token: None,
                            items: actions,
                        }) {
                            Ok(_) => return record.dav().map(Ok),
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
        let token_id = locks.token_id(token);
        let path = relative(path);
        Box::pin(async move {
            let token_id = token_id.map_err(|_| ())?;
            let serial = Arc::new(locks.scope.state().lock_mutation.clone().lock_owned().await);
            let state = locks.scope.state().clone();
            let owner = locks.scope.auth().owner.clone();
            let scope_key = locks.scope_key.to_string();
            let held = locks.scope.clone();
            locks
                .scope
                .state()
                .work(move || {
                    let _serial = serial;
                    let _held = held;
                    let tid = table_id(&state.tables)?;
                    for _ in 0..MAX_CAS_RETRIES {
                        let Some((old, old_rev)) =
                            load_with_rev(&state.tables, &scope_key, &token_id)?
                        else {
                            return Err(Error::NotFound);
                        };
                        if old.path != path || old.principal != owner || old.expires <= now() {
                            return Err(Error::Unauthorized);
                        }
                        match state.tables.tables().transact_write(&TransactWriteReq {
                            client_request_token: None,
                            items: vec![TransactWriteAction::Delete {
                                table_id: tid,
                                key: lock_key(&scope_key, &token_id),
                                condition: Some(rev_condition(old_rev)),
                            }],
                        }) {
                            Ok(_) => return Ok(()),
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
        let token_id = locks.token_id(token);
        let path = relative(path);
        let timeout = timeout
            .unwrap_or(Duration::from_secs(600))
            .as_secs()
            .clamp(1, 600);
        Box::pin(async move {
            let token_id = token_id.map_err(|_| ())?;
            let serial = Arc::new(locks.scope.state().lock_mutation.clone().lock_owned().await);
            let state = locks.scope.state().clone();
            let owner = locks.scope.auth().owner.clone();
            let scope_key = locks.scope_key.to_string();
            let held = locks.scope.clone();
            locks
                .scope
                .state()
                .work(move || {
                    let _serial = serial;
                    let _held = held;
                    let tid = table_id(&state.tables)?;
                    for _ in 0..MAX_CAS_RETRIES {
                        let Some((mut old, old_rev)) =
                            load_with_rev(&state.tables, &scope_key, &token_id)?
                        else {
                            return Err(Error::NotFound);
                        };
                        if old.path != path || old.principal != owner || old.expires <= now() {
                            return Err(Error::Unauthorized);
                        }
                        old.expires = now() + timeout;
                        match state.tables.tables().transact_write(&TransactWriteReq {
                            client_request_token: None,
                            items: vec![TransactWriteAction::Put {
                                table_id: tid,
                                item: lock_item(&scope_key, &token_id, &old)?,
                                condition: Some(rev_condition(old_rev)),
                            }],
                        }) {
                            Ok(_) => return old.dav(),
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
            let scope_key = locks.scope_key.to_string();
            let held = locks.scope.clone();
            locks
                .scope
                .state()
                .work(move || {
                    let _serial = serial;
                    let _held = held;
                    let tid = table_id(&state.tables)?;
                    let mut retries = 0usize;
                    loop {
                        let scanned = scan_scope_with_revs(&state.tables, &scope_key)?;
                        let matching: Vec<_> = scanned
                            .active
                            .into_iter()
                            .filter(|(_, r, _)| covers(&path, &r.path, true))
                            .take(MAX_PRUNE_PER_SCAN)
                            .collect();
                        if matching.is_empty() {
                            return Ok(());
                        }
                        let actions: Vec<TransactWriteAction> = matching
                            .into_iter()
                            .map(|(tok_id, _, rev)| TransactWriteAction::Delete {
                                table_id: tid,
                                key: lock_key(&scope_key, &tok_id),
                                condition: Some(rev_condition(rev)),
                            })
                            .collect();
                        match state.tables.tables().transact_write(&TransactWriteReq {
                            client_request_token: None,
                            items: actions,
                        }) {
                            Ok(_) => retries = 0,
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
