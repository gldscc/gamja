//! Durable cleanup of private large-record bodies. Keys are never reused between publications.
//! An empty role uses a single-entry probe instead of materializing 32 unrelated successor rows.
//! The probe and Snapshot drop before nonempty cleanup; its existing page/batch bounds stay intact.
use super::*;
const MAX_PENDING: u64 = 128;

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
    fn counter(tx: &mut volume::Transaction<'_>, key: &[u8]) -> Result<u64> {
        match tx.get(key)? {
            None => Ok(0),
            Some(value) if value.len() == 8 => {
                Ok(u64::from_be_bytes(value.as_ref().try_into().unwrap()))
            }
            Some(_) => Err(Error::Corruption("invalid protocol cleanup counter".into())),
        }
    }
    fn enqueue(&self, tx: &mut volume::Transaction<'_>, target: &[u8], body: &str) -> Result<()> {
        let key = self.cleanup_key(body);
        if let Some(previous) = tx.get(&key)? {
            if previous.as_ref() != target {
                return Err(Error::Corruption("protocol cleanup target changed".into()));
            }
            return Ok(());
        }
        let count_key = self.count_key();
        let count = Self::counter(tx, &count_key)?;
        if count >= MAX_PENDING {
            return Err(Error::ResourceExhausted(
                "protocol body cleanup backlog is full".into(),
            ));
        }
        tx.put(&key, target)?;
        tx.put(&count_key, &(count + 1).to_be_bytes())
    }
    pub(super) fn reserve_body(&self, target: &[u8]) -> Result<String> {
        let mut tx = self
            .store
            .begin_write_wait(std::time::Duration::from_secs(2))?;
        let counter_key = self.counter_key();
        let next = Self::counter(&mut tx, &counter_key)?
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("protocol body identities exhausted".into()))?;
        let body = format!(
            "records/{}/{next:016x}",
            ObjectVersion(ChunkId::from_bytes(target).0)
        );
        self.enqueue(&mut tx, target, &body)?;
        tx.put(&counter_key, &next.to_be_bytes())?;
        tx.commit()?;
        Ok(body)
    }
    fn body_key(row: &[u8]) -> Result<Option<&str>> {
        if Records::root_receipt(row)?.is_none() {
            return Ok(None);
        }
        std::str::from_utf8(&row[116..])
            .map(Some)
            .map_err(|_| Error::Corruption("invalid protocol body key".into()))
    }
    pub(super) fn retire(
        &self,
        tx: &mut volume::Transaction<'_>,
        target: &[u8],
        row: &[u8],
    ) -> Result<()> {
        if let Some(body) = Self::body_key(row)? {
            self.enqueue(tx, target, body)?;
        }
        Ok(())
    }
    pub(super) fn clean_pending(&self) -> Result<()> {
        let prefix = self.cleanup_prefix();
        {
            let snapshot = self.store.snapshot()?;
            let probe = snapshot.scan(Some(&prefix), 1)?;
            if probe
                .entries
                .first()
                .is_none_or(|(key, _)| !key.starts_with(&prefix))
            {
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
                    return Ok(());
                }
                scanned += 1;
                if scanned > MAX_PENDING {
                    return Err(Error::Corruption(
                        "protocol cleanup backlog exceeds capacity".into(),
                    ));
                }
                if !target.starts_with(&self.prefix) || target.len() == self.prefix.len() {
                    return Err(Error::Corruption("invalid protocol cleanup target".into()));
                }
                let body = std::str::from_utf8(&key[prefix.len()..])
                    .map_err(|_| Error::Corruption("invalid protocol cleanup key".into()))?;
                let bound_prefix =
                    format!("records/{}/", ObjectVersion(ChunkId::from_bytes(target).0));
                if body.len() > 512 || !body.starts_with(&bound_prefix) {
                    return Err(Error::Corruption("invalid protocol cleanup body".into()));
                }
                let current = self.store.get(target)?;
                let live = current
                    .as_deref()
                    .map(Self::body_key)
                    .transpose()?
                    .flatten()
                    == Some(body);
                if !live {
                    match self.backing.head_object(SYSTEM_DATASET, body) {
                        Ok(object) => self.backing.delete_object(
                            SYSTEM_DATASET,
                            body,
                            ObjectCondition::Version(object.version),
                        )?,
                        Err(Error::NotFound) => {}
                        Err(error) => return Err(error),
                    }
                }
                self.store
                    .transaction_wait(crate::blob::WRITER_WAIT, |tx| {
                        let count_key = self.count_key();
                        let count = Self::counter(tx, &count_key)?;
                        if count == 0 {
                            return Err(Error::Corruption(
                                "protocol cleanup count underflow".into(),
                            ));
                        }
                        tx.delete(key)?;
                        tx.put(&count_key, &(count - 1).to_be_bytes())
                    })?;
                after.clone_from(key);
            }
            if page.next_cursor.is_none() {
                break;
            }
        }
        Ok(())
    }
}
