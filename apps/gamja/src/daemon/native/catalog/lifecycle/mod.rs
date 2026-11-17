//! Lifecycle transitions and empty-only retirement under admission.
use super::*;
use contracts::containers::Create;
impl Directory for Catalog {
    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        Ok(self
            .active
            .read()
            .unwrap()
            .values()
            .filter(|c| c.kind == kind)
            .cloned()
            .collect())
    }
    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.active
            .read()
            .unwrap()
            .get(&key(Kind::Bucket, name))
            .map(|c| DatasetId(c.dataset))
            .ok_or(Error::NotFound)
    }
    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        let lease = self.gates[dataset.0 as usize % 64].enter()?;
        if !self
            .active
            .read()
            .unwrap()
            .values()
            .any(|c| c.dataset == dataset.0)
        {
            return Err(Error::NotFound);
        }
        Ok(Box::new(lease))
    }
    fn create(&self, r: Create) -> Result<Container> {
        validate(&r)?;
        if (r.kind == Kind::Bucket && !self.buckets_enabled)
            || (r.kind == Kind::Share && !self.shares_enabled)
        {
            return Err(Error::InvalidArgument("protocol listener is not enabled"));
        }
        let _mutation = self.mutation.lock().unwrap();
        if self.containers(r.kind)?.len()
            >= if r.kind == Kind::Share {
                MAX_ACTIVE - 2
            } else {
                MAX_ACTIVE
            }
        {
            return Err(Error::ResourceExhausted(
                "active container limit reached".into(),
            ));
        }
        let k = key(r.kind, &r.name);
        if self.active.read().unwrap().contains_key(&k) {
            return Err(Error::Conflict("container already exists".into()));
        }
        if let Some(bytes) = self.records.load(&k)? {
            let mut pending: Record = decode(&bytes)?;
            if pending.phase == "creating" {
                if pending.container.read_only != r.read_only
                    || pending.uid != r.uid.unwrap_or(0)
                    || pending.gid != r.gid.unwrap_or(0)
                    || pending.mode != r.mode.unwrap_or(0o755)
                {
                    return Err(Error::Conflict(
                        "pending creation has different settings".into(),
                    ));
                }
                let _legacy = if r.kind == Kind::Share {
                    self.legacy
                        .map(|d| self.gates[d as usize % 64].close())
                        .transpose()?
                } else {
                    None
                };
                self.initialize(&pending)?;
                pending.phase = "active".into();
                self.records.save(&k, &encode(&pending)?)?;
                let mut control: Control =
                    decode(&self.records.load("control")?.ok_or(Error::NotFound)?)?;
                control.epoch = control
                    .epoch
                    .checked_add(1)
                    .ok_or(Error::ResourceExhausted(
                        "catalog revisions exhausted".into(),
                    ))?;
                self.records.save("control", &encode(&control)?)?;
                self.active
                    .write()
                    .unwrap()
                    .insert(k, pending.container.clone());
                self.epoch
                    .store(control.epoch, std::sync::atomic::Ordering::Release);
                return Ok(pending.container);
            }
        }
        let _legacy = if r.kind == Kind::Share {
            self.legacy
                .map(|d| self.gates[d as usize % 64].close())
                .transpose()?
        } else {
            None
        };
        if r.kind == Kind::Share
            && let Some(d) = self.legacy
        {
            let cache = self.files.lock().unwrap();
            let f = cache.get(&d).ok_or(Error::NotFound)?;
            match f.lookup(f.root(), &r.name) {
                Err(filesystem::model::Error::NotFound) => {}
                Ok(_) => {
                    return Err(Error::Conflict(
                        "share name conflicts with a legacy root entry".into(),
                    ));
                }
                Err(e) => return Err(map(e)),
            }
        }
        let mut control: Control = decode(&self.records.load("control")?.ok_or(Error::NotFound)?)?;
        let dataset = loop {
            let d = control.next;
            control.next =
                d.checked_add(1)
                    .filter(|n| *n < u64::MAX)
                    .ok_or(Error::ResourceExhausted(
                        "dataset identifiers exhausted".into(),
                    ))?;
            if self.active.read().unwrap().values().any(|c| c.dataset == d) {
                continue;
            }
            if !self
                .objects
                .list_objects(DatasetId(d), "", None, 1)?
                .objects
                .is_empty()
            {
                continue;
            }
            match self.pool.filesystem(DatasetId(d), false) {
                Ok(_) => continue,
                Err(Error::NotFound) => {}
                Err(e) => return Err(e),
            }
            break d;
        };
        let slot = if r.kind == Kind::Share {
            let s = control.slot;
            if s > 0xff_ffff {
                return Err(Error::ResourceExhausted(
                    "export identifiers exhausted".into(),
                ));
            }
            control.slot += 1;
            s
        } else {
            0
        };
        control.epoch = control
            .epoch
            .checked_add(1)
            .ok_or(Error::ResourceExhausted(
                "catalog revisions exhausted".into(),
            ))?;
        let c = Container {
            kind: r.kind,
            name: r.name.clone(),
            id: r.name,
            dataset,
            revision: control
                .epoch
                .checked_add(1)
                .ok_or(Error::ResourceExhausted(
                    "catalog revisions exhausted".into(),
                ))?,
            slot,
            read_only: r.read_only,
        };
        let mut record = Record {
            container: c.clone(),
            phase: "creating".into(),
            uid: r.uid.unwrap_or(0),
            gid: r.gid.unwrap_or(0),
            mode: r.mode.unwrap_or(0o755),
        };
        self.records.apply(&[
            put("control".into(), encode(&control)?),
            put(k.clone(), encode(&record)?),
            put(format!("active/{k}"), k.clone().into_bytes()),
        ])?;
        self.initialize(&record)?;
        record.phase = "active".into();
        self.records.save(&k, &encode(&record)?)?;
        let mut active = self.active.write().unwrap();
        active.insert(k, c.clone());
        self.epoch
            .store(control.epoch, std::sync::atomic::Ordering::Release);
        Ok(c)
    }
    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
        let _mutation = self.mutation.lock().unwrap();
        let k = key(kind, name);
        let c = self
            .active
            .read()
            .unwrap()
            .get(&k)
            .cloned()
            .ok_or(Error::NotFound)?;
        if c.revision != revision {
            return Err(Error::Conflict("container changed before deletion".into()));
        }
        let _closed = self.gates[c.dataset as usize % 64].close()?;
        if self.pending_uploads(c.dataset)? {
            return Err(Error::Conflict("container has unfinished uploads".into()));
        }
        if kind == Kind::Share {
            if self
                .containers(Kind::Bucket)?
                .iter()
                .any(|b| b.dataset == c.dataset)
            {
                return Err(Error::Conflict(
                    "filesystem is also bound to a bucket".into(),
                ));
            }
            let f = self.filesystem(&c)?;
            if f.has_active_references().map_err(map)?
                || !f.readdir(f.root(), 0, 1).map_err(map)?.entries.is_empty()
            {
                return Err(Error::Conflict(
                    "share is not empty or has open files".into(),
                ));
            }
        } else {
            if !self
                .objects
                .list_objects(DatasetId(c.dataset), "", None, 1)?
                .objects
                .is_empty()
            {
                return Err(Error::Conflict("bucket is not empty".into()));
            }
            if self.legacy == Some(c.dataset) {
                let f = self
                    .files
                    .lock()
                    .unwrap()
                    .get(&c.dataset)
                    .cloned()
                    .ok_or(Error::NotFound)?;
                if !f.readdir(f.root(), 0, 1).map_err(map)?.entries.is_empty() {
                    return Err(Error::Conflict("bucket is not empty".into()));
                }
            }
        }
        let bytes = self.records.load(&k)?.ok_or(Error::NotFound)?;
        let mut r: Record = decode(&bytes)?;
        r.phase = "deleted".into();
        let mut control: Control = decode(&self.records.load("control")?.ok_or(Error::NotFound)?)?;
        control.epoch = control
            .epoch
            .checked_add(1)
            .ok_or(Error::ResourceExhausted(
                "catalog revisions exhausted".into(),
            ))?;
        let mut changes = vec![
            put(k.clone(), encode(&r)?),
            put("control".into(), encode(&control)?),
            StateMutation {
                key: format!("active/{k}"),
                condition: StateCondition::Any,
                value: None,
            },
        ];
        if kind == Kind::Share && c.slot != 0 {
            changes.push(put(
                format!("retire/{}", c.dataset),
                encode(&Retired {
                    dataset: c.dataset,
                    after: None,
                })?,
            ));
        }
        self.records.apply(&changes)?;
        self.active.write().unwrap().remove(&k);
        self.epoch
            .store(control.epoch, std::sync::atomic::Ordering::Release);
        if kind == Kind::Share && c.slot != 0 {
            self.files.lock().unwrap().remove(&c.dataset);
        }
        Ok(())
    }
}
fn validate(r: &Create) -> Result<()> {
    let name = &r.name;
    if !(3..=63).contains(&name.len())
        || !name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || name.starts_with('-')
        || name.ends_with('-')
        || r.mode.is_some_and(|m| m > 0o777)
        || (r.kind == Kind::Bucket
            && (r.read_only || r.uid.is_some() || r.gid.is_some() || r.mode.is_some()))
    {
        return Err(Error::InvalidArgument("invalid container name or settings"));
    }
    Ok(())
}
