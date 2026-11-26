use super::{
    Catalog,
    state::{
        ContainerRecord, ControlRecord, MAX_ACTIVE, RetiredRecord, container_key, decode, encode,
        map_fs, map_port, put_state, validate_create,
    },
};
use contracts::{
    StateCondition, StateMutation,
    containers::{Container, Create, Directory, Kind},
    files::{FilesError, FilesPort},
};
use model::{DatasetId, Error, Result};
use std::sync::atomic::Ordering;

impl Directory for Catalog {
    fn containers(&self, kind: Kind) -> Result<Vec<Container>> {
        Ok(self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .list(kind))
    }

    fn bucket(&self, name: &str) -> Result<DatasetId> {
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(Kind::Bucket, name)
            .map(|c| DatasetId(c.dataset))
            .ok_or(Error::NotFound)
    }

    fn enter(&self, dataset: DatasetId) -> Result<Box<dyn Send + Sync>> {
        let lease = self.gates[dataset.0 as usize % 64].enter()?;
        let active = self.active.read().unwrap_or_else(|e| e.into_inner());
        if !active.datasets.contains_key(&dataset.0) && self.root_nfs_dataset != Some(dataset.0) {
            return Err(Error::NotFound);
        }
        Ok(Box::new(lease))
    }

    fn create(&self, r: Create) -> Result<Container> {
        validate_create(&r)?;
        if (r.kind == Kind::Bucket && !self.buckets_enabled)
            || (r.kind == Kind::Share && !self.shares_enabled)
        {
            return Err(Error::InvalidArgument("container kind is not enabled"));
        }
        let _mutation = self.mutation.lock().unwrap_or_else(|e| e.into_inner());
        let cap = if r.kind == Kind::Share {
            MAX_ACTIVE - 2
        } else {
            MAX_ACTIVE
        };
        if self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .count(r.kind)
            >= cap
        {
            return Err(Error::ResourceExhausted(
                "active container limit reached".into(),
            ));
        }
        let k = container_key(r.kind, &r.name);
        if self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(r.kind, &r.name)
            .is_some()
        {
            return Err(Error::Conflict("container already exists".into()));
        }
        if let Some(bytes) = self.records.load(&k)? {
            let mut pending: ContainerRecord = decode(&bytes)?;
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
                let _root_gate = if r.kind == Kind::Share {
                    self.root_nfs_dataset
                        .map(|d| self.gates[d as usize % 64].close())
                        .transpose()?
                } else {
                    None
                };
                self.active
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .validate_insert(&pending.container)?;
                self.initialize(&pending)?;
                pending.phase = "active".into();
                self.records.save(&k, &encode(&pending)?)?;
                let mut control: ControlRecord =
                    decode(&self.records.load("control")?.ok_or(Error::NotFound)?)?;
                control.epoch = control.epoch.checked_add(1).ok_or_else(|| {
                    Error::ResourceExhausted("catalog revisions exhausted".into())
                })?;
                self.records.save("control", &encode(&control)?)?;
                let route = self.cached_route(&pending.container)?;
                self.active
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .insert(pending.container.clone(), route)?;
                self.epoch.store(control.epoch, Ordering::Release);
                return Ok(pending.container);
            }
        }

        let _root_gate = if r.kind == Kind::Share {
            self.root_nfs_dataset
                .map(|d| self.gates[d as usize % 64].close())
                .transpose()?
        } else {
            None
        };
        if r.kind == Kind::Share
            && let Some(d) = self.root_nfs_dataset
        {
            let cache = self.files.lock().unwrap_or_else(|e| e.into_inner());
            let f = &cache.get(&d).ok_or(Error::NotFound)?.files;
            match f.lookup(f.root(), &r.name) {
                Err(FilesError::NotFound) => {}
                Ok(_) => {
                    return Err(Error::Conflict(
                        "share name conflicts with a root NFS export entry".into(),
                    ));
                }
                Err(e) => return Err(map_port(e)),
            }
        }
        let mut control: ControlRecord = match self.records.load("control")? {
            Some(raw) => decode(&raw)?,
            None => ControlRecord {
                root_dataset: self.root_nfs_dataset,
                next: 1 << 63,
                slot: 1,
                epoch: 0,
            },
        };
        let dataset = loop {
            let d = control.next;
            control.next = d
                .checked_add(1)
                .filter(|n| *n < u64::MAX)
                .ok_or_else(|| Error::ResourceExhausted("dataset identifiers exhausted".into()))?;
            if self
                .active
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .datasets
                .contains_key(&d)
            {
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
            .ok_or_else(|| Error::ResourceExhausted("catalog revisions exhausted".into()))?;
        let c = Container {
            kind: r.kind,
            name: r.name.clone(),
            id: r.name,
            dataset,
            revision: control
                .epoch
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("catalog revisions exhausted".into()))?,
            slot,
            read_only: r.read_only,
        };
        self.active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .validate_insert(&c)?;
        let mut record = ContainerRecord {
            container: c.clone(),
            phase: "creating".into(),
            uid: r.uid.unwrap_or(0),
            gid: r.gid.unwrap_or(0),
            mode: r.mode.unwrap_or(0o755),
        };
        self.records.apply(&[
            put_state("control".into(), encode(&control)?),
            put_state(k.clone(), encode(&record)?),
            put_state(format!("active/{k}"), k.clone().into_bytes()),
        ])?;
        self.initialize(&record)?;
        record.phase = "active".into();
        self.records.save(&k, &encode(&record)?)?;
        let route = self.cached_route(&c)?;
        self.active
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .insert(c.clone(), route)?;
        self.epoch.store(control.epoch, Ordering::Release);
        Ok(c)
    }

    fn delete(&self, kind: Kind, name: &str, revision: u64) -> Result<()> {
        let _mutation = self.mutation.lock().unwrap_or_else(|e| e.into_inner());
        let k = container_key(kind, name);
        let c = self
            .active
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(kind, name)
            .cloned()
            .ok_or(Error::NotFound)?;
        if c.revision != revision {
            return Err(Error::Conflict("container changed before deletion".into()));
        }
        let _closed = self.gates[c.dataset as usize % 64].close()?;
        if self.uploads.has_pending(DatasetId(c.dataset))? {
            return Err(Error::Conflict("container has unfinished uploads".into()));
        }
        if kind == Kind::Share {
            if self
                .active
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .datasets
                .get(&c.dataset)
                .is_some_and(|d| d.buckets > 0)
            {
                return Err(Error::Conflict(
                    "filesystem is also bound to a bucket".into(),
                ));
            }
            let f = self.filesystem(&c)?;
            if f.has_active_references().map_err(map_fs)?
                || !f
                    .readdir(f.root(), 0, 1)
                    .map_err(map_port)?
                    .entries
                    .is_empty()
            {
                return Err(Error::Conflict(
                    "share is not empty or has open files".into(),
                ));
            }
        } else {
            let dataset = DatasetId(c.dataset);
            if !self
                .objects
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
                    .unwrap_or_else(|e| e.into_inner())
                    .get(&c.dataset)
                    .map(|entry| entry.files.clone())
                    .ok_or(Error::NotFound)?;
                if !f
                    .readdir(f.root(), 0, 1)
                    .map_err(map_port)?
                    .entries
                    .is_empty()
                {
                    return Err(Error::Conflict("bucket is not empty".into()));
                }
            }
        }
        let bytes = self.records.load(&k)?.ok_or(Error::NotFound)?;
        let mut r: ContainerRecord = decode(&bytes)?;
        r.phase = "deleted".into();
        let mut control: ControlRecord = match self.records.load("control")? {
            Some(raw) => decode(&raw)?,
            None => ControlRecord {
                root_dataset: self.root_nfs_dataset,
                next: 1 << 63,
                slot: 1,
                epoch: 0,
            },
        };
        control.epoch = control
            .epoch
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("catalog revisions exhausted".into()))?;
        let mut changes = vec![
            put_state(k.clone(), encode(&r)?),
            put_state("control".into(), encode(&control)?),
            StateMutation {
                key: format!("active/{k}"),
                condition: StateCondition::Any,
                value: None,
            },
        ];
        if kind == Kind::Share && c.slot != 0 {
            changes.push(put_state(
                format!("retire/{}", c.dataset),
                encode(&RetiredRecord {
                    dataset: c.dataset,
                    after: None,
                })?,
            ));
        }
        self.records.apply(&changes)?;
        let mut active = self.active.write().unwrap_or_else(|e| e.into_inner());
        active.remove(kind, name);
        self.epoch.store(control.epoch, Ordering::Release);
        if kind == Kind::Share
            && c.slot != 0
            && !active
                .datasets
                .get(&c.dataset)
                .is_some_and(|d| d.share.is_some())
        {
            self.files
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&c.dataset);
        }
        Ok(())
    }
}
