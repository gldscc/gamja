//! Lifecycle transitions and empty-only retirement under admission.
use super::super::config::object_routing::gateway::enrollment;
use super::*;
use contracts::containers::Create;
impl Directory for Catalog {
    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        Ok(self.active.read().unwrap().list(kind))
    }
    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.active
            .read()
            .unwrap()
            .get(Kind::Bucket, name)
            .map(|c| DatasetId(c.dataset))
            .ok_or(Error::NotFound)
    }
    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        let lease = self.gates[dataset.0 as usize % 64].enter()?;
        if !self
            .active
            .read()
            .unwrap()
            .datasets
            .contains_key(&dataset.0)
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
        super::super::object_gateway::probe(self.control_plane.as_deref())?;
        let _mutation = self.mutation.lock().unwrap();
        if self.active.read().unwrap().count(r.kind)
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
        if self.active.read().unwrap().get(r.kind, &r.name).is_some() {
            return Err(Error::Conflict("container already exists".into()));
        }
        if let Some(bytes) = self.records.load(&k)? {
            let mut pending: Record = decode(&bytes)?;
            if k != key(pending.container.kind, &pending.container.name) {
                return Err(Error::Corruption("container key and name disagree".into()));
            }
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
                let _root_nfs_gate = if r.kind == Kind::Share {
                    self.root_nfs_dataset
                        .map(|d| self.gates[d as usize % 64].close())
                        .transpose()?
                } else {
                    None
                };
                self.active
                    .read()
                    .unwrap()
                    .validate_insert(&pending.container)?;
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
                let route = self.cached_route(&pending.container)?;
                self.active
                    .write()
                    .unwrap()
                    .insert(pending.container.clone(), route)?;
                self.epoch
                    .store(control.epoch, std::sync::atomic::Ordering::Release);
                return Ok(pending.container);
            }
        }
        let _root_nfs_gate = if r.kind == Kind::Share {
            self.root_nfs_dataset
                .map(|d| self.gates[d as usize % 64].close())
                .transpose()?
        } else {
            None
        };
        if r.kind == Kind::Share
            && let Some(d) = self.root_nfs_dataset
        {
            let cache = self.files.lock().unwrap();
            let f = &cache.get(&d).ok_or(Error::NotFound)?.files;
            match f.lookup(f.root(), &r.name) {
                Err(filesystem::model::Error::NotFound) => {}
                Ok(_) => {
                    return Err(Error::Conflict(
                        "share name conflicts with a root NFS export entry".into(),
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
            if self.active.read().unwrap().datasets.contains_key(&d) {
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
        self.active.read().unwrap().validate_insert(&c)?;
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
        let route = self.cached_route(&c)?;
        let mut active = self.active.write().unwrap();
        active.insert(c.clone(), route)?;
        self.epoch
            .store(control.epoch, std::sync::atomic::Ordering::Release);
        Ok(c)
    }
    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
        super::super::object_gateway::probe(self.control_plane.as_deref())?;
        let _mutation = self.mutation.lock().unwrap();
        let k = key(kind, name);
        let c = self
            .active
            .read()
            .unwrap()
            .get(kind, name)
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
                .active
                .read()
                .unwrap()
                .datasets
                .get(&c.dataset)
                .is_some_and(|d| d.buckets > 0)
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
            let dataset = DatasetId(c.dataset);
            let explicit = {
                let active = self.active.read().unwrap();
                let entry = active.datasets.get(&c.dataset).ok_or(Error::NotFound)?;
                if entry.route.is_some() {
                    None
                } else {
                    self.explicit_object_range(&active, dataset)?
                        .cloned()
                        .map(|route| route as Arc<dyn ObjectService>)
                }
            };
            if !explicit
                .as_ref()
                .unwrap_or(&self.objects)
                .list_objects(dataset, "", None, 1)?
                .objects
                .is_empty()
            {
                return Err(Error::Conflict("bucket is not empty".into()));
            }
            if self.root_nfs_dataset == Some(c.dataset) {
                let f = self
                    .files
                    .lock()
                    .unwrap()
                    .get(&c.dataset)
                    .map(|entry| entry.files.clone())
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
        let detach = kind == Kind::Bucket
            && self
                .active
                .read()
                .unwrap()
                .datasets
                .get(&c.dataset)
                .is_some_and(|dataset| dataset.buckets == 1)
            && self
                .records
                .load(&enrollment::enrollment_key(c.dataset))?
                .is_some();
        if detach {
            changes.push(put(
                enrollment::detached_key(c.dataset),
                enrollment::DETACHED.to_vec(),
            ));
        }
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
        let mut active = self.active.write().unwrap();
        active.remove(kind, name);
        if detach {
            active.object_ranges.remove(&DatasetId(c.dataset));
        }
        self.epoch
            .store(control.epoch, std::sync::atomic::Ordering::Release);
        if kind == Kind::Share
            && c.slot != 0
            && !active
                .datasets
                .get(&c.dataset)
                .is_some_and(|d| d.share.is_some())
        {
            self.files.lock().unwrap().remove(&c.dataset);
        }
        Ok(())
    }
}
pub(super) fn validate(r: &Create) -> Result<()> {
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
