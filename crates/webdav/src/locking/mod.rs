//! Bounded persistent DAV locks. They govern DAV clients; NFS keeps its own locking protocol.
use super::*;
use dav_server::{davpath::DavPath, ls::*};
use request::Scope;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};
use xmltree::Element;
const MAX_LOCKS: u64 = 256;
#[derive(Serialize, Deserialize, Default)]
struct Control {
    count: u64,
    after: Option<String>,
}
#[derive(Clone, Serialize, Deserialize)]
struct Record {
    path: String,
    token: String,
    principal: String,
    owner: Option<String>,
    expires: u64,
    shared: bool,
    deep: bool,
}
#[derive(Clone)]
pub(crate) struct Locks(pub Arc<Scope>);
impl std::fmt::Debug for Locks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeDavLocks")
    }
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn relative(p: &DavPath) -> String {
    String::from_utf8_lossy(p.as_bytes())
        .trim_matches('/')
        .into()
}
fn covers(root: &str, path: &str, deep: bool) -> bool {
    root == path || (deep && (root.is_empty() || path.starts_with(&format!("{root}/"))))
}
fn mutation(key: String, value: Option<Vec<u8>>) -> contracts::StateMutation {
    contracts::StateMutation {
        key,
        condition: contracts::StateCondition::Any,
        value,
    }
}
fn encode(v: &impl Serialize) -> Result<Vec<u8>> {
    let b = serde_json::to_vec(v).map_err(|e| Error::Backend(Box::new(e)))?;
    if b.len() > 48 * 1024 {
        return Err(Error::InvalidArgument("DAV lock record exceeds bound"));
    }
    Ok(b)
}
fn load<T: serde::de::DeserializeOwned>(store: &dyn StateStore, key: &str) -> Result<Option<T>> {
    store
        .load(key)?
        .map(|b| {
            if b.len() > 48 * 1024 {
                return Err(Error::Corruption("oversized DAV lock".into()));
            }
            serde_json::from_slice(&b)
                .map_err(|_| Error::Corruption("invalid DAV lock record".into()))
        })
        .transpose()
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
impl Record {
    fn dav(&self) -> Result<DavLock> {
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
impl Locks {
    fn prefix(&self) -> String {
        format!(
            "l/{}/",
            percent_encoding::utf8_percent_encode(
                &self.0.binding.id,
                percent_encoding::NON_ALPHANUMERIC
            )
        )
    }
    fn key(&self, token: &str) -> Result<String> {
        let id = token
            .strip_prefix("urn:uuid:")
            .ok_or(Error::InvalidArgument("invalid DAV lock token"))?;
        if id.len() != 36 || !id.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-') {
            return Err(Error::InvalidArgument("invalid DAV lock token"));
        }
        Ok(format!("{}{id}", self.prefix()))
    }
    async fn scan(&self) -> Result<Vec<Record>> {
        let state = self.0.state.clone();
        let prefix = self.prefix();
        self.0
            .state
            .work(move || {
                let mut result = Vec::new();
                let mut after = None;
                loop {
                    let page = state.records.list(&prefix, after.as_deref(), 16)?;
                    for key in page.keys {
                        if let Some(record) = load::<Record>(state.records.as_ref(), &key)?
                            && record.expires > now()
                        {
                            result.push(record);
                            if result.len() > MAX_LOCKS as usize {
                                return Err(Error::Corruption(
                                    "DAV lock count exceeds bounds".into(),
                                ));
                            }
                        }
                    }
                    after = page.next_cursor;
                    if after.is_none() {
                        break;
                    }
                }
                Ok(result)
            })
            .await
    }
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
        let scope = self.clone();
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
                scope.0.auth.owner.clone(),
                now() + timeout,
                shared,
                deep,
            );
            if owner.as_ref().is_some_and(|s| s.len() > 2048) {
                return Err(sentinel);
            }
            let serial = Arc::new(scope.0.state.lock_mutation.clone().lock_owned().await);
            let existing = scope.scan().await.map_err(|_| sentinel.clone())?;
            let mut covering = 0;
            for old in &existing {
                if covers(&old.path, &path, old.deep) || covers(&path, &old.path, deep) {
                    covering += 1;
                    if !shared || !old.shared || covering >= 32 {
                        return Err(old.dav().unwrap_or_else(|_| sentinel.clone()));
                    }
                }
            }
            let state = scope.0.state.clone();
            let owner_id = scope.0.auth.owner.clone();
            let prefix = scope.prefix();
            let held = scope.0.clone();
            scope
                .0
                .state
                .work(move || {
                    let _serial = serial;
                    let _held = held;
                    let mut control =
                        load::<Control>(state.records.as_ref(), "control")?.unwrap_or_default();
                    let page = state.records.list("l/", control.after.as_deref(), 16)?;
                    let mut changes = Vec::new();
                    for key in &page.keys {
                        if let Some(old) = load::<Record>(state.records.as_ref(), key)?
                            && old.expires <= now()
                        {
                            changes.push(mutation(key.clone(), None));
                            control.count = control
                                .count
                                .checked_sub(1)
                                .ok_or(Error::Corruption("DAV lock count underflow".into()))?;
                        }
                    }
                    control.after = page.next_cursor;
                    if !changes.is_empty() {
                        changes.push(mutation("control".into(), Some(encode(&control)?)));
                        state.records.apply(&changes)?;
                    } else {
                        state.records.save("control", &encode(&control)?)?;
                    }
                    if control.count >= MAX_LOCKS {
                        return Err(Error::ResourceExhausted("DAV lock limit reached".into()));
                    }
                    let mut bytes = [0; 16];
                    getrandom::fill(&mut bytes).map_err(|e| Error::Backend(Box::new(e)))?;
                    bytes[6] = (bytes[6] & 0x0f) | 0x40;
                    bytes[8] = (bytes[8] & 0x3f) | 0x80;
                    let h = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
                    let id = format!(
                        "{}-{}-{}-{}-{}",
                        &h[..8],
                        &h[8..12],
                        &h[12..16],
                        &h[16..20],
                        &h[20..]
                    );
                    let token = format!("urn:uuid:{id}");
                    let record = Record {
                        path,
                        token,
                        principal: owner_id,
                        owner,
                        expires: now() + timeout,
                        shared,
                        deep,
                    };
                    control.count += 1;
                    state.records.apply(&[
                        contracts::StateMutation {
                            key: format!("{prefix}{id}"),
                            condition: contracts::StateCondition::Missing,
                            value: Some(encode(&record)?),
                        },
                        mutation("control".into(), Some(encode(&control)?)),
                    ])?;
                    record.dav()
                })
                .await
                .map_err(|_| sentinel)
        })
    }
    fn unlock(&self, path: &DavPath, token: &str) -> LsFuture<'_, std::result::Result<(), ()>> {
        let scope = self.clone();
        let key = scope.key(token);
        let path = relative(path);
        Box::pin(async move {
            let key = key.map_err(|_| ())?;
            let serial = Arc::new(scope.0.state.lock_mutation.clone().lock_owned().await);
            let state = scope.0.state.clone();
            let owner = scope.0.auth.owner.clone();
            let held = scope.0.clone();
            scope
                .0
                .state
                .work(move || {
                    let _serial = serial;
                    let _held = held;
                    let old =
                        load::<Record>(state.records.as_ref(), &key)?.ok_or(Error::NotFound)?;
                    if old.path != path || old.principal != owner || old.expires <= now() {
                        return Err(Error::Unauthorized);
                    }
                    let mut control =
                        load::<Control>(state.records.as_ref(), "control")?.unwrap_or_default();
                    control.count = control
                        .count
                        .checked_sub(1)
                        .ok_or(Error::Corruption("DAV lock count underflow".into()))?;
                    state.records.apply(&[
                        mutation(key, None),
                        mutation("control".into(), Some(encode(&control)?)),
                    ])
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
        let scope = self.clone();
        let key = scope.key(token);
        let path = relative(path);
        let timeout = timeout
            .unwrap_or(Duration::from_secs(600))
            .as_secs()
            .clamp(1, 600);
        Box::pin(async move {
            let key = key.map_err(|_| ())?;
            let serial = Arc::new(scope.0.state.lock_mutation.clone().lock_owned().await);
            let state = scope.0.state.clone();
            let owner = scope.0.auth.owner.clone();
            let held = scope.0.clone();
            scope
                .0
                .state
                .work(move || {
                    let _serial = serial;
                    let _held = held;
                    let mut old =
                        load::<Record>(state.records.as_ref(), &key)?.ok_or(Error::NotFound)?;
                    if old.path != path || old.principal != owner || old.expires <= now() {
                        return Err(Error::Unauthorized);
                    }
                    old.expires = now() + timeout;
                    state.records.save(&key, &encode(&old)?)?;
                    old.dav()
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
        let scope = self.clone();
        let dav_path = path.clone();
        let path = relative(path);
        let tokens = tokens.to_vec();
        Box::pin(async move {
            let sentinel = sentinel_lock(&dav_path, String::new(), now(), false, deep);
            let rows = scope.scan().await.map_err(|_| sentinel.clone())?;
            let applicable = rows
                .into_iter()
                .filter(|r| covers(&r.path, &path, r.deep) || covers(&path, &r.path, deep))
                .collect::<Vec<_>>();
            for lock in &applicable {
                let valid = |r: &Record| {
                    r.principal == scope.0.auth.owner && tokens.iter().any(|t| t == &r.token)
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
        let scope = self.clone();
        let path = relative(path);
        Box::pin(async move {
            if scope
                .0
                .destination
                .as_ref()
                .is_some_and(|(p, node)| *p == path && node.is_some())
            {
                return Ok(());
            }
            let serial = Arc::new(scope.0.state.lock_mutation.clone().lock_owned().await);
            let rows = scope.scan().await.map_err(|_| ())?;
            for record in rows.into_iter().filter(|r| covers(&path, &r.path, true)) {
                let key = scope.key(&record.token).map_err(|_| ())?;
                let state = scope.0.state.clone();
                let serial = serial.clone();
                let held = scope.0.clone();
                scope
                    .0
                    .state
                    .work(move || {
                        let _serial = serial;
                        let _held = held;
                        let mut c =
                            load::<Control>(state.records.as_ref(), "control")?.unwrap_or_default();
                        c.count = c
                            .count
                            .checked_sub(1)
                            .ok_or(Error::Corruption("DAV lock count underflow".into()))?;
                        state.records.apply(&[
                            mutation(key, None),
                            mutation("control".into(), Some(encode(&c)?)),
                        ])
                    })
                    .await
                    .map_err(|_| ())?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests;
