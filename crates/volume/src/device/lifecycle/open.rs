use super::{super::*, root::RootSelection};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Repair {
    Apply,
    Refuse,
    Inspect,
}

impl Repair {
    fn apply_required(self, write: impl FnOnce() -> Result<()>) -> Result<()> {
        match self {
            Self::Apply => write(),
            Self::Refuse => Err(Error::Conflict(
                "device group requires open-time recovery".into(),
            )),
            Self::Inspect => Ok(()),
        }
    }
}

impl Group {
    pub fn create_image(path: impl AsRef<Path>, capacity: u64) -> Result<Self> {
        Self::initialize(
            Physical::create_image(path.as_ref(), capacity)?,
            false,
            false,
        )
    }
    pub fn create_image_with_banked_witnesses(
        path: impl AsRef<Path>,
        capacity: u64,
    ) -> Result<Self> {
        Self::initialize(
            Physical::create_image(path.as_ref(), capacity)?,
            true,
            false,
        )
    }
    pub fn create_image_with_packed_tree_pages(
        path: impl AsRef<Path>,
        capacity: u64,
    ) -> Result<Self> {
        Self::initialize(Physical::create_image(path.as_ref(), capacity)?, true, true)
    }
    /// Destructive, explicit formatting of an existing Linux block device, never called by open.
    pub fn format_raw(path: impl AsRef<Path>) -> Result<Self> {
        let physical = Physical::open(path.as_ref())?;
        if physical.image {
            return Err(Error::InvalidArgument(
                "format_raw requires a Linux block device; use create_image for images",
            ));
        }
        Self::initialize(physical, true, true)
    }
    /// Deployment initialization guard, checked while exclusive ownership is held.
    pub fn format_raw_if_blank(path: impl AsRef<Path>) -> Result<Self> {
        let physical = Physical::open(path.as_ref())?;
        if physical.image {
            return Err(Error::InvalidArgument(
                "blank raw formatting requires a Linux block device",
            ));
        }
        Self::initialize_if_blank(physical)
    }
    fn initialize_if_blank(physical: Physical) -> Result<Self> {
        physical.require_blank()?;
        Self::initialize(physical, true, true)
    }
    fn initialize(
        physical: Physical,
        banked_witnesses: bool,
        packed_tree_pages: bool,
    ) -> Result<Self> {
        let group = uuid()?;
        let control = uuid()?;
        let header = DeviceHeader {
            group,
            uuid: control,
            id: 0,
            control: true,
            replacement: false,
            banked_witnesses,
            packed_tree_pages,
            initial_capacity: physical.capacity,
        };
        let capacity = physical.capacity;
        let member = Member {
            id: 0,
            uuid: control,
            capacity,
            tail: format::DATA_START,
            bank: 0,
            bank_digest: [1; 32],
            free_cursor: 0,
            data: None,
            metadata: None,
        };
        let committed = Root {
            group,
            control,
            generation: 1,
            next_device: 1,
            app_root: None,
            requires_witness: false,
            members: vec![member],
        };
        let mut result = Self {
            commit_metrics: None,
            devices: vec![Device {
                physical,
                header: header.clone(),
                capacity,
                tail: format::DATA_START,
                needs_flush: false,
                cache: Mutex::new(HeaderEntries::default()),
                bank: 0,
                bank_digest: [1; 32],
                free_cursor: 0,
                data: None,
                metadata: None,
                inventory: Arc::new(crate::space::BankCache::default()),
            }],
            committed,
            #[cfg(test)]
            derived: None,
            root_slot: 0,
            pending: None,
            metadata_pair: None,
            poisoned: false,
            fault: None,
            events: 0,
            reader: Mutex::new(None),
            pins: Arc::new(AtomicUsize::new(0)),
            maintenance: false,
            writer_revocation: false,
            metadata_headroom: None,
            excluded: None,
            scratch_serial: Arc::new(AtomicU64::new(1)),
        };
        result.write_page(0, 0, &header.encode())?;
        result.write_page(0, format::ACTIVATION_OFFSET, &[0; PAGE_BYTES])?;
        result.write_page(0, format::ROOT_OFFSETS[1], &[0; PAGE_BYTES])?;
        let digest = result.initialize_bank(0, 0, 1)?;
        result.devices[0].bank_digest = digest;
        result.committed.members[0].bank_digest = digest;
        let root = result.committed.encode()?;
        result.write_page(0, format::ROOT_OFFSETS[0], &root)?;
        result.flush(0)?;
        result.write_witness_pair(&Witness::for_root(&result.committed, &root), 0, false)?;
        result.write_page(0, format::ACTIVATION_OFFSET, &format::activation(&header))?;
        result.flush(0)?;
        if result.devices[0].physical.image {
            io::parent_sync(&result.devices[0].physical.path)?;
        }
        Ok(result)
    }

    /// Open only a previously formatted complete membership; never initializes unknown devices.
    /// Recovery reads a fixed number of reserved pages plus <=32 descriptors, not all segments.
    pub fn open(paths: &[PathBuf]) -> Result<Self> {
        Self::open_with_repair(paths, Repair::Apply)
    }

    /// Acquire the devices exclusively and fail if opening requires a durable repair.
    pub fn open_without_repair(paths: &[PathBuf]) -> Result<Self> {
        Self::open_with_repair(paths, Repair::Refuse)
    }

    pub(in crate::device) fn open_image_for_inspection(path: &Path) -> Result<Self> {
        Self::open_with_repair(&[path.to_path_buf()], Repair::Inspect)
    }

    /// Discover the recoverable membership from a control member before acquiring the group.
    /// A retired control uses the header recorded in its replacement proof.
    pub fn inspect_authoritative_root(path: &Path, header: &DeviceHeader) -> Result<Root> {
        let file = IoFile::new(std::fs::File::open(path)?);
        RootSelection::read(&file, header).map(|selection| selection.committed)
    }

    fn open_with_repair(paths: &[PathBuf], repair: Repair) -> Result<Self> {
        if paths.is_empty() || paths.len() > format::MAX_DEVICES {
            return Err(Error::InvalidArgument("open requires 1..=32 local devices"));
        }
        let mut devices = Vec::with_capacity(paths.len());
        let inventory = Arc::new(crate::space::BankCache::default());
        for path in paths {
            let physical = if repair == Repair::Inspect {
                Physical::open_image_for_inspection(path)?
            } else {
                Physical::open(path)?
            };
            let mut bytes = [0; PAGE_BYTES];
            io::read(&physical.file, 0, &mut bytes)?;
            let header = DeviceHeader::decode(&bytes)?;
            if physical.capacity < header.initial_capacity {
                return Err(Error::Corruption(
                    "device shrank below formatted capacity".into(),
                ));
            }
            if devices
                .iter()
                .any(|d: &Device| d.header.uuid == header.uuid || d.header.id == header.id)
            {
                return Err(Error::Conflict("duplicate device UUID or ID".into()));
            }
            devices.push(Device {
                capacity: physical.capacity,
                tail: format::DATA_START,
                needs_flush: false,
                physical,
                header,
                cache: Mutex::new(HeaderEntries::default()),
                bank: 0,
                bank_digest: [0; 32],
                free_cursor: 0,
                data: None,
                metadata: None,
                inventory: inventory.clone(),
            });
        }
        devices.sort_by_key(|d| d.header.id);
        if !devices[0].header.control
            || devices[0].header.id != 0
            || devices.iter().skip(1).any(|d| d.header.control)
        {
            return Err(Error::Corruption(
                "exactly one control device is required".into(),
            ));
        }
        let group = devices[0].header.group;
        if devices.iter().any(|d| d.header.group != group) {
            return Err(Error::Conflict("devices belong to different groups".into()));
        }
        let header = &devices[0].header;
        let RootSelection {
            root_slot,
            committed,
            witness,
            offsets,
            valid_witnesses: [a, b],
        } = RootSelection::read(&devices[0].physical.file, header)?;
        if committed.members.len() != devices.len() {
            return Err(Error::Conflict(
                "device set does not match authoritative membership; no implicit join".into(),
            ));
        }
        for (device, member) in devices.iter_mut().zip(&committed.members) {
            if device.header.id != member.id
                || device.header.uuid != member.uuid
                || device.physical.capacity < member.capacity
                || member.capacity < device.header.initial_capacity
            {
                return Err(Error::Corruption(
                    "member missing, shrunk, or identity mismatch".into(),
                ));
            }
            device.restore_committed(member);
        }
        let mut result = Self {
            commit_metrics: None,
            devices,
            committed,
            #[cfg(test)]
            derived: None,
            root_slot,
            pending: None,
            metadata_pair: None,
            poisoned: false,
            fault: None,
            events: 0,
            reader: Mutex::new(None),
            pins: Arc::new(AtomicUsize::new(0)),
            maintenance: false,
            writer_revocation: false,
            metadata_headroom: None,
            excluded: None,
            scratch_serial: Arc::new(AtomicU64::new(1)),
        };
        for i in 0..result.devices.len() {
            result.verify_bank(i)?;
        }
        if !a || !b {
            repair.apply_required(|| {
                if a != b {
                    // Leave the sole valid witness intact if repair is interrupted.
                    let page = witness.encode();
                    result.write_page(0, if a { offsets[1] } else { offsets[0] }, &page)?;
                    result.flush(0)
                } else {
                    result.write_witness_pair(&witness, root_slot, false)
                }
            })?;
        }
        for i in 0..result.devices.len() {
            let mut transition = [0; PAGE_BYTES];
            io::read(
                &result.devices[i].physical.file,
                format::transition::TARGET_OFFSET,
                &mut transition,
            )?;
            if let Ok(mut record) = format::transition::Record::decode(&transition)
                && result.devices[i].header.replacement
                && matches!(
                    record.phase,
                    format::transition::Phase::PendingTarget
                        | format::transition::Phase::ActivatedTarget
                )
            {
                if !record.matches_target(&result.devices[i].header, result.generation()) {
                    return Err(Error::Corruption(
                        "replacement activation identity mismatch".into(),
                    ));
                }
                if record.phase == format::transition::Phase::PendingTarget {
                    repair.apply_required(|| {
                        record.phase = format::transition::Phase::ActivatedTarget;
                        result.write_page(
                            i,
                            format::transition::TARGET_OFFSET,
                            &record.encode(),
                        )?;
                        result.flush(i)
                    })?;
                }
            }
            let mut activation = [0; PAGE_BYTES];
            io::read(
                &result.devices[i].physical.file,
                format::ACTIVATION_OFFSET,
                &mut activation,
            )?;
            if !format::activated(&activation, &result.devices[i].header) {
                repair.apply_required(|| {
                    let encoded = format::activation(&result.devices[i].header);
                    result.write_page(i, format::ACTIVATION_OFFSET, &encoded)?;
                    result.flush(i)
                })?;
            }
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::FileExt;

    #[test]
    fn pending_replacement_requires_the_exact_target_header_before_repair() -> Result<()> {
        use format::transition::{Phase, Record, TARGET_OFFSET};

        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source.img");
        let target = directory.path().join("target.img");
        let capacity = 64 << 20;
        let mut group = Group::create_image_with_banked_witnesses(&source, capacity)?;
        group.maintenance = true;
        group.replace_device(0, &target, Some(capacity), |_, _| Ok(()))?;
        drop(group);

        let paths = std::slice::from_ref(&target);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&target)?;
        let mut page = [0; PAGE_BYTES];
        file.read_exact_at(&mut page, TARGET_OFFSET)?;
        let activated = Record::decode(&page)?;
        assert_eq!(activated.phase, Phase::ActivatedTarget);
        let mut pending = activated.clone();
        pending.phase = Phase::PendingTarget;
        let matching = pending.encode();
        file.write_all_at(&matching, TARGET_OFFSET)?;
        file.sync_all()?;
        assert!(matches!(
            Group::open_without_repair(paths),
            Err(Error::Conflict(_))
        ));
        let inspected = Group::open_image_for_inspection(&target)?;
        assert_eq!(inspected.io_events(), 0);
        drop(inspected);
        file.read_exact_at(&mut page, TARGET_OFFSET)?;
        assert_eq!(page, matching);
        drop(Group::open(paths)?);
        file.read_exact_at(&mut page, TARGET_OFFSET)?;
        assert_eq!(page, activated.encode());

        pending.header.initial_capacity -= PAGE_BYTES as u64;
        let mismatched = pending.encode();
        assert_eq!(Record::decode(&mismatched)?, pending);
        file.write_all_at(&mismatched, TARGET_OFFSET)?;
        file.sync_all()?;
        for reopen in [Group::open, Group::open_without_repair] {
            assert!(matches!(
                reopen(paths),
                Err(Error::Corruption(message)) if message == "replacement activation identity mismatch"
            ));
            file.read_exact_at(&mut page, TARGET_OFFSET)?;
            assert_eq!(page, mismatched);
        }
        Ok(())
    }

    #[test]
    fn decoded_replacement_proof_must_match_the_member_and_recovered_generation() -> Result<()> {
        use format::transition::{Phase, Record, TARGET_OFFSET};

        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source.img");
        let target = directory.path().join("target.img");
        let capacity = 64 << 20;
        let mut group = Group::create_image_with_banked_witnesses(&source, capacity)?;
        group.maintenance = true;
        group.replace_device(0, &target, Some(capacity), |_, _| Ok(()))?;
        drop(group);

        let paths = std::slice::from_ref(&target);
        let mut group = Group::open_without_repair(paths)?;
        let newest = group.append_page(&[9; PAGE_BYTES])?;
        let generation = group.commit_app_data(Some(newest))?;
        drop(group);
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&target)?;
        let mut page = [0; PAGE_BYTES];
        file.read_exact_at(&mut page, TARGET_OFFSET)?;
        let activated = Record::decode(&page)?;
        assert_eq!(activated.phase, Phase::ActivatedTarget);
        assert!(activated.generation < generation);
        drop(Group::open_without_repair(paths)?);

        let mut wrong_header = activated.clone();
        wrong_header.header.initial_capacity -= PAGE_BYTES as u64;
        let mut future = activated.clone();
        future.generation = generation + 1;
        let mut pending_future = future.clone();
        pending_future.phase = Phase::PendingTarget;
        for invalid in [wrong_header, future, pending_future] {
            let encoded = invalid.encode();
            assert_eq!(Record::decode(&encoded)?, invalid);
            file.write_all_at(&encoded, TARGET_OFFSET)?;
            file.sync_all()?;
            for result in [
                Group::open(paths),
                Group::open_without_repair(paths),
                Group::open_image_for_inspection(&target),
            ] {
                assert!(matches!(
                    result,
                    Err(Error::Corruption(message)) if message == "replacement activation identity mismatch"
                ));
            }
            file.read_exact_at(&mut page, TARGET_OFFSET)?;
            assert_eq!(page, encoded);
        }

        file.write_all_at(&activated.encode(), TARGET_OFFSET)?;
        file.sync_all()?;
        let group = Group::open_without_repair(paths)?;
        assert_eq!(group.generation(), generation);
        group.read_at(newest, &mut page)?;
        assert_eq!(page, [9; PAGE_BYTES]);
        Ok(())
    }

    #[test]
    fn replaced_banked_control_repairs_only_the_missing_current_witness() -> Result<()> {
        let directory = tempfile::tempdir()?;
        let source = directory.path().join("source.img");
        let target = directory.path().join("target.img");
        let capacity = 64 << 20;
        let mut group = Group::create_image_with_banked_witnesses(&source, capacity)?;
        let original = group.append_page(&[3; PAGE_BYTES])?;
        group.commit_app_data(Some(original))?;
        group.maintenance = true;
        group.replace_device(0, &target, Some(capacity), |_, _| Ok(()))?;
        drop(group);

        let paths = std::slice::from_ref(&target);
        let mut group = Group::open_without_repair(paths)?;
        assert_eq!(group.root(), Some(original));
        let newest = group.append_page(&[7; PAGE_BYTES])?;
        group.commit_app_data(Some(newest))?;
        let expected_root = group.committed.clone();
        let header = group.devices[0].header.clone();
        let [damaged, surviving] = header.witness_offsets(group.root_slot);
        let previous = header.witness_offsets(1 - group.root_slot);
        drop(group);

        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&target)?;
        let read_page = |offset| -> Result<[u8; PAGE_BYTES]> {
            let mut bytes = [0; PAGE_BYTES];
            file.read_exact_at(&mut bytes, offset)?;
            Ok(bytes)
        };
        let untouched = [
            surviving,
            previous[0],
            previous[1],
            format::ACTIVATION_OFFSET,
            format::transition::TARGET_OFFSET,
        ];
        let original_pages = untouched
            .iter()
            .map(|&offset| read_page(offset))
            .collect::<Result<Vec<_>>>()?;
        let expected_page = read_page(damaged)?;
        file.write_all_at(&[0; 777], damaged)?;
        file.sync_all()?;
        let torn_page = read_page(damaged)?;

        assert_eq!(
            Group::inspect_authoritative_root(&target, &header)?,
            expected_root
        );
        assert!(matches!(
            Group::open_without_repair(paths),
            Err(Error::Conflict(_))
        ));
        assert_eq!(read_page(damaged)?, torn_page);
        for (&offset, original) in untouched.iter().zip(&original_pages) {
            assert_eq!(&read_page(offset)?, original);
        }

        let repaired = Group::open(paths)?;
        assert_eq!(repaired.io_events(), 2);
        assert_eq!(repaired.root(), Some(newest));
        drop(repaired);
        assert_eq!(read_page(damaged)?, expected_page);
        for (&offset, original) in untouched.iter().zip(&original_pages) {
            assert_eq!(&read_page(offset)?, original);
        }
        let strict = Group::open_without_repair(paths)?;
        let mut output = [0; PAGE_BYTES];
        strict.read_at(newest, &mut output)?;
        assert_eq!(output, [7; PAGE_BYTES]);
        Ok(())
    }

    #[test]
    fn latest_witness_in_both_banks_is_rejected_independent_of_root_slot() -> Result<()> {
        for commits in 1..=2 {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("banked.img");
            let mut group = Group::create_image_with_banked_witnesses(&path, 1 << 20)?;
            for value in 1..=commits {
                let root = group.append_page(&[value; PAGE_BYTES])?;
                group.commit_app_data(Some(root))?;
            }
            let slot = group.root_slot;
            assert_eq!(slot, usize::from(commits % 2));
            let generation = group.generation();
            let root = group.root().unwrap();
            let header = group.devices[0].header.clone();
            let [latest, _] = header.witness_offsets(slot);
            let [opposite, _] = header.witness_offsets(1 - slot);
            drop(group);

            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)?;
            let mut witness = [0; PAGE_BYTES];
            file.read_exact_at(&mut witness, latest)?;
            assert_eq!(Witness::decode(&witness)?.generation, generation);
            let mut saved = [0; PAGE_BYTES];
            file.read_exact_at(&mut saved, opposite)?;
            assert_ne!(saved, witness);
            file.write_all_at(&witness, opposite)?;
            file.sync_all()?;
            let read_reserved = || -> Result<Vec<u8>> {
                let mut bytes = vec![0; format::WITNESS_BANKS[1][1] as usize + PAGE_BYTES];
                file.read_exact_at(&mut bytes, 0)?;
                Ok(bytes)
            };
            let before = read_reserved()?;
            let assert_conflict = |result: Result<()>| {
                assert!(
                    matches!(result, Err(Error::Corruption(message)) if message == "conflicting commit witnesses"),
                    "latest root slot {slot}",
                );
            };
            let paths = std::slice::from_ref(&path);
            assert_conflict(Group::inspect_authoritative_root(&path, &header).map(drop));
            assert_conflict(Group::open_image_for_inspection(&path).map(drop));
            assert_conflict(Group::open_without_repair(paths).map(drop));
            assert_conflict(Group::open(paths).map(drop));
            assert_eq!(read_reserved()?, before);

            file.write_all_at(&saved, opposite)?;
            file.sync_all()?;
            let strict = Group::open_without_repair(paths)?;
            assert_eq!(strict.generation(), generation);
            assert_eq!(strict.root(), Some(root));
            let mut output = [0; PAGE_BYTES];
            strict.read_at(root, &mut output)?;
            assert_eq!(output, [commits; PAGE_BYTES]);
        }
        Ok(())
    }

    #[test]
    fn guarded_initialization_refuses_existing_and_nonblank_control_areas() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("blank.img");
        let physical = Physical::create_image(&path, 128 * 1024 * 1024).unwrap();
        let group = Group::initialize_if_blank(physical).unwrap();
        let identity = group.id();
        drop(group);
        let physical = Physical::open(&path).unwrap();
        assert!(matches!(
            Group::initialize_if_blank(physical),
            Err(Error::Conflict(_))
        ));
        let group = Group::open(std::slice::from_ref(&path)).unwrap();
        assert_eq!(group.id(), identity);
        drop(group);

        let path = directory.path().join("unknown.img");
        let physical = Physical::create_image(&path, 128 * 1024 * 1024).unwrap();
        let offset = format::DATA_START + 1;
        physical.file.write_at(&[9], offset).unwrap();
        drop(physical);
        assert!(matches!(
            Group::initialize_if_blank(Physical::open(&path).unwrap()),
            Err(Error::Conflict(_))
        ));
        let file = File::open(&path).unwrap();
        let mut byte = [0];
        file.read_at(&mut byte, 0).unwrap();
        assert_eq!(byte, [0]);
        file.read_at(&mut byte, offset).unwrap();
        assert_eq!(byte, [9]);
    }

    #[test]
    fn opening_without_repair_leaves_recoverable_device_pages_unchanged() -> Result<()> {
        for banked in [false, true] {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("pool.img");
            let mut group = if banked {
                Group::create_image_with_banked_witnesses(&path, 64 << 20)?
            } else {
                Group::create_image(&path, 64 << 20)?
            };
            let root = group.append_page(&[7; PAGE_BYTES])?;
            group.commit_app_data(Some(root))?;
            assert_eq!(group.root_slot, 1);
            drop(group);
            let paths = std::slice::from_ref(&path);
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)?;
            let zero = [0; PAGE_BYTES];
            let mut page = zero;
            let [first, second] = format::WITNESS_BANKS[usize::from(banked)];
            for offset in [first, second, format::ACTIVATION_OFFSET] {
                file.write_all_at(&zero, offset)?;
                file.sync_all()?;
                assert!(matches!(
                    Group::open_without_repair(paths),
                    Err(Error::Conflict(_))
                ));
                let inspected = Group::open_image_for_inspection(&path)?;
                assert_eq!(inspected.root(), Some(root));
                assert_eq!(inspected.io_events(), 0);
                drop(inspected);
                file.read_exact_at(&mut page, offset)?;
                assert!(page == zero);
                let repaired = Group::open(paths)?;
                assert_eq!(repaired.root(), Some(root));
                assert_eq!(repaired.events, 2, "repair must write and sync one page");
                file.read_exact_at(&mut page, offset)?;
                assert!(page != zero);
                drop(repaired);
                drop(Group::open_without_repair(paths)?);
            }
        }
        Ok(())
    }
}
