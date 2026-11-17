use super::*;
use crate::telemetry::Stage;

impl Group {
    /// Pad all touched pages, flush every member, publish alternate root, then two witnesses.
    /// A returned generation is acknowledged only after all of these barriers succeed.
    pub fn commit(&mut self, app_root: Option<Address>) -> Result<u64> {
        self.commit_with_mode(app_root, false)
    }
    /// App data needs retrieval metadata, but no host image timestamp durability.
    pub(crate) fn commit_app_data(&mut self, app_root: Option<Address>) -> Result<u64> {
        self.commit_with_mode(app_root, true)
    }
    fn commit_with_mode(&mut self, app_root: Option<Address>, app_data: bool) -> Result<u64> {
        self.measure(Stage::DeviceCommit, |group| {
            group.commit_inner(app_root, app_data)
        })
    }
    fn commit_inner(&mut self, app_root: Option<Address>, app_data: bool) -> Result<u64> {
        self.healthy()?;
        let generation = self
            .committed
            .generation
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("root generations exhausted".into()))?;
        self.measure(Stage::PendingWrite, |group| {
            group.flush_pending()?;
            group.flush_metadata_pair()
        })?;
        if let Some(root) = app_root {
            let mut page = [0; PAGE_BYTES];
            self.read_at(root, &mut page)?;
        }
        let mut next = self.committed.clone();
        next.generation = generation;
        next.app_root = app_root;
        next.members = self
            .devices
            .iter()
            .map(|d| Member {
                id: d.header.id,
                uuid: d.header.uuid,
                capacity: d.capacity,
                tail: d.tail,
                bank: d.bank,
                bank_digest: d.bank_digest,
                free_cursor: d.free_cursor,
                data: d.data.clone(),
                metadata: d.metadata.clone(),
            })
            .collect();
        next.next_device = self.committed.next_device.max(
            next.members
                .last()
                .unwrap()
                .id
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("device IDs exhausted".into()))?,
        );
        let bytes = next.encode()?;
        self.measure(Stage::PayloadFlush, |group| {
            for index in 0..group.devices.len() {
                group.flush_with_mode(index, app_data)?;
            }
            Ok(())
        })?;
        let slot = 1 - self.root_slot;
        let published = (|| {
            self.measure(Stage::RootPublish, |group| {
                group.write_page(0, format::ROOT_OFFSETS[slot], &bytes)?;
                group.flush_with_mode(0, app_data)
            })?;
            self.witness_with_mode(&bytes, generation, app_data)
        })();
        if let Err(error) = published {
            self.poisoned = true;
            return Err(Error::OutcomeUnknown(format!(
                "root publication may have reached stable storage: {error}"
            )));
        }
        self.committed = next;
        self.root_slot = slot;
        *self
            .reader
            .lock()
            .map_err(|_| Error::Corruption("snapshot cache poisoned".into()))? = None;
        Ok(generation)
    }
    pub fn rollback_uncommitted(&mut self) -> Result<()> {
        self.healthy()?;
        let serial = self
            .scratch_serial
            .load(Ordering::Acquire)
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("scratch epoch exhausted".into()))?;
        self.scratch_serial.store(serial, Ordering::Release);
        if self.devices.len() != self.committed.members.len() {
            return Err(Error::Conflict(
                "cannot roll back a membership transition".into(),
            ));
        }
        self.pending = None;
        if let Some(pair) = &mut self.metadata_pair {
            pair.used = 0;
        }
        for (device, member) in self.devices.iter_mut().zip(&self.committed.members) {
            device.tail = member.tail;
            device.capacity = member.capacity;
            device.bank = member.bank;
            device.bank_digest = member.bank_digest;
            device.free_cursor = member.free_cursor;
            device.data = member.data.clone();
            device.metadata = member.metadata.clone();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_data_commit_keeps_seven_fault_events_and_recovers_only_intact_roots() {
        let faults = (1..=7)
            .flat_map(|event| {
                [FaultAction::FailBefore, FaultAction::FailAfter]
                    .map(|action| Some(FaultInjection { event, action }))
            })
            .chain([2, 4, 6].map(|event| {
                Some(FaultInjection {
                    event,
                    action: FaultAction::Tear { bytes: 777 },
                })
            }))
            .chain(std::iter::once(None));
        for fault in faults {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("app-data.img");
            let mut group = Group::create_image(&path, 1024 * 1024).unwrap();
            let old = group.append_page(&[1; PAGE_BYTES]).unwrap();
            group.commit(Some(old)).unwrap();
            let new = group.append_page(&[2; PAGE_BYTES]).unwrap();
            group.inject_fault(fault).unwrap();
            let result = group.commit_app_data(Some(new));
            if let Some(fault) = fault {
                assert!(result.is_err(), "{fault:?}");
                assert_eq!(group.io_events(), fault.event);
                assert!(group.is_fenced());
                assert!(group.rollback_uncommitted().is_err());
                assert!(group.snapshot_reader().is_err());
            } else {
                assert_eq!(result.unwrap(), 3);
                assert_eq!(group.io_events(), 7);
                assert!(!group.is_fenced());
            }
            drop(group);
            let group = Group::open(std::slice::from_ref(&path)).unwrap();
            assert_eq!(group.read_page(old).unwrap(), [1; PAGE_BYTES]);
            match group.root() {
                Some(root) if root == old => {
                    assert!(fault.is_some(), "an acknowledged commit cannot roll back");
                    assert_eq!(group.generation(), 2);
                }
                Some(root) if root == new => {
                    assert_eq!(group.generation(), 3);
                    assert_eq!(group.read_page(new).unwrap(), [2; PAGE_BYTES]);
                }
                root => panic!("unexpected recovered root {root:?} at {fault:?}"),
            }
        }
    }
}
