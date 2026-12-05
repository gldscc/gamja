//! Durable cleanup of private large-record bodies. Keys are never reused between publications.
//! An empty role uses a single-entry probe instead of materializing 32 unrelated successor rows.
//! The probe and Snapshot drop before nonempty cleanup; its existing page/batch bounds stay intact.
use super::*;
const MAX_PENDING: u64 = 128;

pub(super) struct PendingRetirements<'a> {
    entries: Vec<(Vec<u8>, &'a [u8])>,
    count_key: Option<Vec<u8>>,
    next_count: [u8; 8],
}

impl<'a> PendingRetirements<'a> {
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn op_count(&self) -> usize {
        self.entries.len() + usize::from(self.count_key.is_some())
    }

    pub(super) fn push_ops<'b>(&'b self, ops: &mut Vec<volume::KvOp<'b>>) {
        for (key, target) in &self.entries {
            ops.push(volume::KvOp::Put(key, target));
        }
        if let Some(count_key) = &self.count_key {
            ops.push(volume::KvOp::Put(count_key, &self.next_count));
        }
    }
}

impl Records {
    fn cleanup_prefix(&self) -> Vec<u8> {
        let mut prefix = self.prefix.clone();
        prefix[0] = 0x82;
        prefix
    }
    fn counter_key(&self) -> Vec<u8> {
        let mut key = self.prefix.clone();
        key[0] = 0x83;
        key
    }
    pub(super) fn cleanup_key(&self, body: &str) -> Vec<u8> {
        let mut key = self.cleanup_prefix();
        key.extend(body.as_bytes());
        key
    }
    fn count_key(&self) -> Vec<u8> {
        let mut key = self.prefix.clone();
        key[0] = 0x84;
        key
    }
    fn read_counter(snapshot: &volume::Snapshot, key: &[u8]) -> Result<u64> {
        snapshot
            .get_with(key, |value| {
                if value.len() == 8 {
                    model::binary::read_u64_be(value)
                } else {
                    Err(Error::Corruption("invalid protocol cleanup counter".into()))
                }
            })
            .map(Option::unwrap_or_default)
    }
    fn check_cleanup_target(
        snapshot: &volume::Snapshot,
        cleanup_key: &[u8],
        target: &[u8],
    ) -> Result<bool> {
        if let Some(matches_target) =
            snapshot.get_with(cleanup_key, |previous| Ok(previous == target))?
        {
            if !matches_target {
                return Err(Error::Corruption("protocol cleanup target changed".into()));
            }
            return Ok(true);
        }
        Ok(false)
    }
    pub(super) fn prepare_retirements<'a>(
        &self,
        snapshot: &volume::Snapshot,
        retired: Vec<(&'a [u8], String)>,
    ) -> Result<PendingRetirements<'a>> {
        if retired.is_empty() {
            return Ok(PendingRetirements {
                entries: Vec::new(),
                count_key: None,
                next_count: [0; 8],
            });
        }
        let mut entries: Vec<(Vec<u8>, &[u8])> = Vec::with_capacity(retired.len());
        for (target, body) in retired {
            let cleanup_key = self.cleanup_key(&body);
            if let Some((_, existing_target)) = entries.iter().find(|(k, _)| k == &cleanup_key) {
                if *existing_target != target {
                    return Err(Error::Corruption("protocol cleanup target changed".into()));
                }
                continue;
            }
            if Self::check_cleanup_target(snapshot, &cleanup_key, target)? {
                continue;
            }
            entries.push((cleanup_key, target));
        }
        if entries.is_empty() {
            return Ok(PendingRetirements {
                entries,
                count_key: None,
                next_count: [0; 8],
            });
        }
        let count_key = self.count_key();
        let count = Self::read_counter(snapshot, &count_key)?;
        let next = count
            .checked_add(entries.len() as u64)
            .filter(|&n| n <= MAX_PENDING)
            .ok_or_else(|| {
                Error::ResourceExhausted("protocol body cleanup backlog is full".into())
            })?;
        Ok(PendingRetirements {
            entries,
            count_key: Some(count_key),
            next_count: next.to_be_bytes(),
        })
    }
    pub(super) fn reserve_body(&self, target: &[u8]) -> Result<String> {
        let snapshot = self.store.snapshot()?;
        let counter_key = self.counter_key();
        let next = Self::read_counter(&snapshot, &counter_key)?
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("protocol body identities exhausted".into()))?;
        let body = format!(
            "records/{}/{next:016x}",
            ObjectVersion(ChunkId::from_bytes(target).0)
        );
        let cleanup_key = self.cleanup_key(&body);
        let already_enqueued = Self::check_cleanup_target(&snapshot, &cleanup_key, target)?;
        let count_key = self.count_key();
        let mut next_count_bytes = [0u8; 8];
        if !already_enqueued {
            let count = Self::read_counter(&snapshot, &count_key)?;
            if count >= MAX_PENDING {
                return Err(Error::ResourceExhausted(
                    "protocol body cleanup backlog is full".into(),
                ));
            }
            next_count_bytes = (count + 1).to_be_bytes();
        }
        drop(snapshot);
        let next_bytes = next.to_be_bytes();
        let mut ops = Vec::with_capacity(3);
        if !already_enqueued {
            ops.push(volume::KvOp::Put(&cleanup_key, target));
            ops.push(volume::KvOp::Put(&count_key, &next_count_bytes));
        }
        ops.push(volume::KvOp::Put(&counter_key, &next_bytes));
        self.store.commit_kv_ops(&ops, crate::blob::WRITER_WAIT)?;
        if !already_enqueued {
            self.has_pending_cleanup.store(true, Ordering::Release);
        }
        Ok(body)
    }
    pub(super) fn body_key(row: &[u8]) -> Result<Option<&str>> {
        if Records::root_receipt(row)?.is_none() {
            return Ok(None);
        }
        std::str::from_utf8(&row[116..])
            .map(Some)
            .map_err(|_| Error::Corruption("invalid protocol body key".into()))
    }
    fn validate_cleanup_entry<'a>(
        &self,
        prefix: &[u8],
        key: &'a [u8],
        target: &[u8],
    ) -> Result<&'a str> {
        if !target.starts_with(&self.prefix) || target.len() == self.prefix.len() {
            return Err(Error::Corruption("invalid protocol cleanup target".into()));
        }
        let body = std::str::from_utf8(&key[prefix.len()..])
            .map_err(|_| Error::Corruption("invalid protocol cleanup key".into()))?;
        let bound_prefix = format!("records/{}/", ObjectVersion(ChunkId::from_bytes(target).0));
        if body.len() > 512 || !body.starts_with(&bound_prefix) {
            return Err(Error::Corruption("invalid protocol cleanup body".into()));
        }
        Ok(body)
    }
    fn delete_stale_body(&self, body: &str) -> Result<()> {
        match self.backing.head_object(SYSTEM_DATASET, body) {
            Ok(object) => self.backing.delete_object(
                SYSTEM_DATASET,
                body,
                ObjectCondition::Version(object.version),
            ),
            Err(Error::NotFound) => Ok(()),
            Err(error) => Err(error),
        }
    }
    fn remove_cleanup_entry(&self, key: &[u8]) -> Result<()> {
        let count_key = self.count_key();
        let count_snap = self.store.snapshot()?;
        let count = Self::read_counter(&count_snap, &count_key)?;
        let Some(next) = count.checked_sub(1) else {
            return Err(Error::Corruption("protocol cleanup count underflow".into()));
        };
        drop(count_snap);
        let next_bytes = next.to_be_bytes();
        self.store.commit_kv_ops(
            &[
                volume::KvOp::Delete(key),
                volume::KvOp::Put(&count_key, &next_bytes),
            ],
            crate::blob::WRITER_WAIT,
        )
    }
    pub(super) fn clean_pending(&self) -> Result<()> {
        if !self.has_pending_cleanup.load(Ordering::Acquire) {
            return Ok(());
        }
        let prefix = self.cleanup_prefix();
        {
            let snapshot = self.store.snapshot()?;
            let probe = snapshot.scan(Some(&prefix), 1)?;
            if probe
                .entries
                .first()
                .is_none_or(|(key, _)| !key.starts_with(&prefix))
            {
                self.has_pending_cleanup.store(false, Ordering::Release);
                return Ok(());
            }
        }
        let mut after = prefix.clone();
        let mut scanned = 0u64;
        loop {
            let page = self.store.snapshot()?.scan(Some(&after), 32)?;
            if page.entries.is_empty() {
                break;
            }
            for (key, target) in &page.entries {
                if !key.starts_with(&prefix) {
                    self.has_pending_cleanup.store(false, Ordering::Release);
                    return Ok(());
                }
                scanned += 1;
                if scanned > MAX_PENDING {
                    return Err(Error::Corruption(
                        "protocol cleanup backlog exceeds capacity".into(),
                    ));
                }
                let body = self.validate_cleanup_entry(&prefix, key, target)?;
                let live = self
                    .store
                    .snapshot()?
                    .get_with(target, |row| Ok(Self::body_key(row)? == Some(body)))?
                    .unwrap_or(false);
                if !live {
                    self.delete_stale_body(body)?;
                }
                self.remove_cleanup_entry(key)?;
                after.clone_from(key);
            }
            if page.next_cursor.is_none() {
                break;
            }
        }
        self.has_pending_cleanup.store(false, Ordering::Release);
        Ok(())
    }
}
