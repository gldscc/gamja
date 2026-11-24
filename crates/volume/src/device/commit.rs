use super::*;
use crate::telemetry::Stage;

#[derive(Clone, Copy)]
enum SyncMode {
    Full,
    AppData,
}

impl Group {
    /// Pad all touched pages, stage the alternate root, sync every member, then publish two witnesses.
    /// A returned generation is acknowledged only after all of these barriers succeed.
    pub fn commit(&mut self, app_root: Option<Address>) -> Result<u64> {
        self.commit_with_mode(app_root, SyncMode::Full)
    }
    /// App data needs retrieval metadata, but no host image timestamp durability.
    pub(crate) fn commit_app_data(&mut self, app_root: Option<Address>) -> Result<u64> {
        self.commit_with_mode(app_root, SyncMode::AppData)
    }
    fn commit_with_mode(&mut self, app_root: Option<Address>, mode: SyncMode) -> Result<u64> {
        self.measure(Stage::DeviceCommit, |group| {
            group.commit_inner(app_root, mode)
        })
    }
    fn commit_inner(&mut self, app_root: Option<Address>, mode: SyncMode) -> Result<u64> {
        let next = self.prepare_root(app_root)?;
        self.persist_root(next, mode)
    }

    fn prepare_root(&mut self, app_root: Option<Address>) -> Result<Root> {
        self.healthy()?;
        let generation = self
            .generation()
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
        let members: Vec<_> = self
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
        let next_device = self.committed.next_device.max(
            members
                .last()
                .unwrap()
                .id
                .checked_add(1)
                .ok_or_else(|| Error::ResourceExhausted("device IDs exhausted".into()))?,
        );
        Ok(Root {
            group: self.committed.group,
            control: self.committed.control,
            generation,
            next_device,
            app_root,
            members,
        })
    }

    fn persist_root(&mut self, next: Root, mode: SyncMode) -> Result<u64> {
        let generation = next.generation;
        let slot = 1 - self.root_slot;
        self.publish_commit(&next, slot, mode)?;
        self.committed = next;
        self.root_slot = slot;
        *self
            .reader
            .lock()
            .map_err(|_| Error::Corruption("snapshot cache poisoned".into()))? = None;
        Ok(generation)
    }

    fn publish_commit(&mut self, root: &Root, slot: usize, mode: SyncMode) -> Result<()> {
        let bytes = root.encode()?;
        let app_data = matches!(mode, SyncMode::AppData);
        // Keep errors before the recovery eligibility boundary out of OutcomeUnknown.
        // Recovery never selects a candidate root until a matching witness exists.
        self.measure(Stage::RootPublish, |group| {
            group.write_page(0, format::ROOT_OFFSETS[slot], &bytes)
        })?;
        self.measure(Stage::PayloadFlush, |group| {
            let mut dirty = [0usize; format::MAX_DEVICES];
            let mut dirty_len = 0usize;
            for index in 0..group.devices.len() {
                if !app_data || group.devices[index].needs_flush {
                    dirty[dirty_len] = index;
                    dirty_len += 1;
                }
            }
            if group.fault.is_none() && dirty_len > 1 {
                group.events += dirty_len;
                let mut ops: Vec<DirectOp<'_>> = Vec::with_capacity(dirty_len);
                let mut modes = [false; format::MAX_DEVICES];
                for (pos, &index) in dirty[..dirty_len].iter().enumerate() {
                    let physical = &group.devices[index].physical;
                    let data_only = cfg!(target_os = "linux") && physical.image && app_data;
                    modes[pos] = data_only;
                    ops.push(DirectOp::Fsync {
                        file: &physical.file,
                        datasync: data_only,
                        link: false,
                    });
                }
                let mut batch_res = None;
                let submit_err = group.devices[dirty[0]]
                    .physical
                    .file
                    .queued(IoOp::Flush, 0, || {
                        let res = direct_io::submit_batch(&mut ops)?;
                        let first_err = (0..res.len()).find_map(|i| res.result(i).err());
                        batch_res = Some(res);
                        if let Some(err) = first_err {
                            Err(err)
                        } else {
                            Ok(0)
                        }
                    })
                    .err();
                if let Some(res) = batch_res {
                    for (pos, &index) in dirty[..dirty_len].iter().enumerate() {
                        let failed = res.result(pos).is_err();
                        if let Some(metrics) = &group.commit_metrics {
                            metrics.flush(modes[pos], failed);
                        }
                        if !failed {
                            group.devices[index].needs_flush = false;
                        }
                    }
                } else if let Some(metrics) = &group.commit_metrics {
                    for &data_only in &modes[..dirty_len] {
                        metrics.flush(data_only, true);
                    }
                }
                if let Some(err) = submit_err {
                    group.poisoned = true;
                    return Err(Error::from(err));
                }
                return Ok(());
            }
            for &index in &dirty[..dirty_len] {
                group.flush_with_mode(index, app_data)?;
            }
            Ok(())
        })?;
        self.write_witness_pair(&Witness::for_root(root, &bytes), slot, app_data)
            .map_err(|error| {
                self.poisoned = true;
                Error::OutcomeUnknown(format!(
                    "root publication may have reached stable storage: {error}"
                ))
            })
    }

    pub fn rollback_uncommitted(&mut self) -> Result<()> {
        self.healthy()?;
        let serial = self
            .scratch_serial
            .load(Ordering::Acquire)
            .checked_add(1)
            .ok_or_else(|| Error::ResourceExhausted("scratch epoch exhausted".into()))?;
        self.scratch_serial.store(serial, Ordering::Release);
        let base = &self.committed;
        if self.devices.len() != base.members.len() {
            return Err(Error::Conflict(
                "cannot roll back a membership transition".into(),
            ));
        }
        self.pending = None;
        if let Some(pair) = &mut self.metadata_pair {
            pair.used = 0;
        }
        // Rollback discards reachability, while submitted writes still need a flush.
        for (device, member) in self.devices.iter_mut().zip(&base.members) {
            if device.free_cursor != member.free_cursor
                || (device.tail - format::DATA_START).div_ceil(SEGMENT_BYTES)
                    != (member.tail - format::DATA_START).div_ceil(SEGMENT_BYTES)
                || device.bank != member.bank
            {
                self.metadata_headroom = None;
            }
            device.restore_committed(member);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;

    fn assert_recovered_app_commit(
        path: PathBuf,
        old: Address,
        new: Address,
        fault: Option<FaultInjection>,
    ) {
        let group = Group::open(&[path]).unwrap();
        if fault.is_some_and(|fault| fault.event <= 2) {
            assert_eq!(group.root(), Some(old), "{fault:?}");
        }
        assert_eq!(group.read_page(old).unwrap(), [1; PAGE_BYTES], "{fault:?}");
        match group.root() {
            Some(root) if root == old => {
                assert!(fault.is_some(), "an acknowledged commit cannot roll back");
                assert_eq!(group.generation(), 2, "{fault:?}");
            }
            Some(root) if root == new => {
                assert_eq!(group.generation(), 3, "{fault:?}");
                assert_eq!(group.read_page(new).unwrap(), [2; PAGE_BYTES], "{fault:?}");
            }
            root => panic!("unexpected recovered root {root:?} at {fault:?}"),
        }
    }

    #[test]
    fn app_commit_flushes_written_members_and_recovers_if_a_member_barrier_fails() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = ["control", "payload", "idle"].map(|name| dir.path().join(name));
        let mut group = Group::create_image(&paths[0], format::minimum_capacity())?;
        group.join_image(&paths[1], 1 << 20)?;
        group.join_image(&paths[2], 1 << 20)?;

        let control = group.append_page(&[1; PAGE_BYTES])?;
        assert_eq!(control.device, 0);
        let before = group.io_events();
        group.commit_app_data(Some(control))?;
        // Root, control flush, and three logical witness events.
        assert_eq!(group.io_events() - before, 5);

        let payload = group.append_page(&[2; PAGE_BYTES])?;
        assert_eq!(payload.device, 1);
        let before = group.io_events();
        group.commit_app_data(Some(payload))?;
        assert_eq!(group.io_events() - before, 6);
        assert_eq!(group.read_page(payload)?, [2; PAGE_BYTES]);

        let appended = group.append_page(&[3; PAGE_BYTES])?;
        assert_eq!(appended.device, 1);
        group.rollback_uncommitted()?;
        let before = group.io_events();
        group.commit_app_data(Some(payload))?;
        assert_eq!(group.io_events() - before, 6);

        let appended = group.append_page(&[4; PAGE_BYTES])?;
        assert_eq!(appended.device, 1);
        group.inject_fault(Some(FaultInjection {
            event: 3,
            action: FaultAction::FailBefore,
        }))?;
        assert!(matches!(
            group.commit_app_data(Some(appended)),
            Err(Error::Io(_))
        ));
        assert!(group.is_fenced());
        assert!(!group.devices[0].needs_flush);
        assert!(group.devices[1].needs_flush);
        assert!(!group.devices[2].needs_flush);
        drop(group);

        let group = Group::open(&paths)?;
        assert_eq!(group.root(), Some(payload));
        assert_eq!(group.read_page(control)?, [1; PAGE_BYTES]);
        assert_eq!(group.read_page(payload)?, [2; PAGE_BYTES]);
        Ok(())
    }

    #[test]
    fn banked_commit_retains_previous_proof_during_every_publication_boundary() {
        // Root write, member flush, two witness writes, and one shared witness flush.
        let faults = (1..=5)
            .flat_map(|event| {
                [FaultAction::FailBefore, FaultAction::FailAfter]
                    .map(|action| Some(FaultInjection { event, action }))
            })
            .chain([1, 3, 4].map(|event| {
                Some(FaultInjection {
                    event,
                    action: FaultAction::Tear { bytes: 777 },
                })
            }))
            .chain(std::iter::once(None));
        for fault in faults {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("banked.img");
            let mut group = Group::create_image(&path, 1024 * 1024).unwrap();
            let old = group.append_page(&[1; PAGE_BYTES]).unwrap();
            group.commit_app_data(Some(old)).unwrap();
            let previous = format::WITNESS_BANKS[group.root_slot];
            let previous_proof =
                Witness::for_root(&group.committed, &group.committed.encode().unwrap());
            let new = group.append_page(&[2; PAGE_BYTES]).unwrap();
            group.inject_fault(fault).unwrap();
            let result = group.commit_app_data(Some(new));
            assert_eq!(result.is_err(), fault.is_some());
            assert_eq!(
                matches!(result, Err(Error::OutcomeUnknown(_))),
                fault.is_some_and(|f| f.event >= 3),
                "{fault:?}"
            );
            assert_eq!(group.io_events(), fault.map_or(5, |f| f.event), "{fault:?}");
            assert_eq!(group.is_fenced(), fault.is_some());
            if fault.is_some() {
                assert!(group.rollback_uncommitted().is_err());
                assert!(group.snapshot_reader().is_err());
            }
            drop(group);
            let file = std::fs::File::open(&path).unwrap();
            for offset in previous {
                let mut bytes = [0; PAGE_BYTES];
                file.read_exact_at(&mut bytes, offset).unwrap();
                assert_eq!(
                    Witness::decode(&bytes).unwrap(),
                    previous_proof,
                    "{fault:?}"
                );
            }
            drop(file);
            assert_recovered_app_commit(path, old, new, fault);
        }
    }

    #[test]
    fn banked_recovery_uses_previous_cut_when_both_new_pages_are_torn() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("banked.img");
        let mut group = Group::create_image(&path, 1024 * 1024).unwrap();
        let old = group.append_page(&[1; PAGE_BYTES]).unwrap();
        group.commit_app_data(Some(old)).unwrap();
        let next_bank = format::WITNESS_BANKS[1 - group.root_slot];
        let new = group.append_page(&[2; PAGE_BYTES]).unwrap();
        group
            .inject_fault(Some(FaultInjection {
                event: 3,
                action: FaultAction::FailBefore,
            }))
            .unwrap();
        assert!(group.commit_app_data(Some(new)).is_err());
        drop(group);
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        for offset in next_bank {
            file.write_all_at(&[0xff; 777], offset).unwrap();
        }
        direct_io::sync_raw_file(&file).unwrap();
        let mut group = Group::open(std::slice::from_ref(&path)).unwrap();
        assert_eq!(group.root(), Some(old));
        let new = group.append_page(&[3; PAGE_BYTES]).unwrap();
        group.commit_app_data(Some(new)).unwrap();
        drop(group);
        assert_eq!(Group::open(&[path]).unwrap().root(), Some(new));
    }

    #[test]
    fn banked_reopen_repairs_only_the_invalid_copy() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("banked.img");
        let mut group = Group::create_image(&path, 1024 * 1024).unwrap();
        let root = group.append_page(&[7; PAGE_BYTES]).unwrap();
        group.commit_app_data(Some(root)).unwrap();
        let [first, second] = format::WITNESS_BANKS[group.root_slot];
        drop(group);
        let file = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.write_all_at(&[0; PAGE_BYTES], first).unwrap();
        direct_io::sync_raw_file(&file).unwrap();
        let group = Group::open(std::slice::from_ref(&path)).unwrap();
        assert_eq!(group.root(), Some(root));
        assert_eq!(group.io_events(), 2); // Repair the bad page and flush it.
        drop(group);
        file.write_all_at(&[0; PAGE_BYTES], second).unwrap();
        direct_io::sync_raw_file(&file).unwrap();
        let group = Group::open(&[path]).unwrap();
        assert_eq!(group.root(), Some(root));
        assert_eq!(group.io_events(), 2);
    }
}
