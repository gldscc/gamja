use super::super::*;

impl Group {
    pub fn create_image(path: impl AsRef<Path>, capacity: u64) -> Result<Self> {
        Self::initialize(Physical::create_image(path.as_ref(), capacity)?)
    }
    /// Destructive, explicit formatting of an existing Linux block device, never called by open.
    pub fn format_raw(path: impl AsRef<Path>) -> Result<Self> {
        let physical = Physical::open(path.as_ref())?;
        if physical.image {
            return Err(Error::InvalidArgument(
                "format_raw requires a Linux block device; use create_image for images",
            ));
        }
        Self::initialize(physical)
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
        let mut page = [0; PAGE_BYTES];
        for offset in (0..format::DATA_START).step_by(PAGE_BYTES) {
            io::read(&physical.file, offset, &mut page)?;
            if page.iter().any(|byte| *byte != 0) {
                return Err(Error::Conflict(
                    "device control area is not blank; initialization refused".into(),
                ));
            }
        }
        Self::initialize(physical)
    }
    fn initialize(physical: Physical) -> Result<Self> {
        let group = uuid()?;
        let control = uuid()?;
        let header = DeviceHeader {
            group,
            uuid: control,
            id: 0,
            control: true,
            replacement: false,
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
            members: vec![member],
        };
        let mut result = Self {
            commit_metrics: None,
            devices: vec![Device {
                physical,
                header: header.clone(),
                capacity,
                tail: format::DATA_START,
                cache: Mutex::new(HeaderEntries::default()),
                bank: 0,
                bank_digest: [1; 32],
                free_cursor: 0,
                data: None,
                metadata: None,
                inventory: Arc::new(crate::space::BankCache::default()),
            }],
            committed,
            root_slot: 0,
            pending: None,
            metadata_pair: None,
            poisoned: false,
            fault: None,
            events: 0,
            reader: Mutex::new(None),
            pins: Arc::new(AtomicUsize::new(0)),
            maintenance: false,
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
        result.witness(&root, 1)?;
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
        if paths.is_empty() || paths.len() > format::MAX_DEVICES {
            return Err(Error::InvalidArgument("open requires 1..=32 local devices"));
        }
        let mut devices = Vec::with_capacity(paths.len());
        let inventory = Arc::new(crate::space::BankCache::default());
        for path in paths {
            let physical = Physical::open(path)?;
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
        let control = devices[0].header.uuid;
        if devices.iter().any(|d| d.header.group != group) {
            return Err(Error::Conflict("devices belong to different groups".into()));
        }
        let mut roots = Vec::with_capacity(2);
        for (slot, offset) in format::ROOT_OFFSETS.iter().enumerate() {
            let mut bytes = [0; PAGE_BYTES];
            io::read(&devices[0].physical.file, *offset, &mut bytes)?;
            if let Ok(root) = Root::decode(&bytes)
                && root.group == group
                && root.control == control
            {
                roots.push((slot, root, bytes));
            }
        }
        let mut witnesses = Vec::with_capacity(2);
        for offset in format::WITNESS_OFFSETS {
            let mut bytes = [0; PAGE_BYTES];
            io::read(&devices[0].physical.file, offset, &mut bytes)?;
            if let Ok(witness) = Witness::decode(&bytes)
                && witness.group == group
            {
                witnesses.push(witness);
            }
        }
        let witness = witnesses
            .iter()
            .max_by_key(|w| w.generation)
            .ok_or_else(|| Error::Corruption("no valid commit witness".into()))?;
        if witnesses
            .iter()
            .any(|w| w.generation == witness.generation && w.digest != witness.digest)
        {
            return Err(Error::Corruption("conflicting commit witnesses".into()));
        }
        if !roots.iter().any(|(_, r, b)| {
            r.generation == witness.generation && blake3::hash(b).as_bytes() == &witness.digest
        }) {
            return Err(Error::Corruption(
                "witnessed root is missing or corrupt; refusing rollback".into(),
            ));
        }
        roots.sort_by_key(|(_, r, _)| r.generation);
        let (root_slot, committed, root_bytes) = roots
            .pop()
            .ok_or_else(|| Error::Corruption("no valid root".into()))?;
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
            device.capacity = member.capacity;
            device.tail = member.tail;
            device.bank = member.bank;
            device.bank_digest = member.bank_digest;
            device.free_cursor = member.free_cursor;
            device.data = member.data.clone();
            device.metadata = member.metadata.clone();
        }
        let mut result = Self {
            commit_metrics: None,
            devices,
            committed,
            root_slot,
            pending: None,
            metadata_pair: None,
            poisoned: false,
            fault: None,
            events: 0,
            reader: Mutex::new(None),
            pins: Arc::new(AtomicUsize::new(0)),
            maintenance: false,
            excluded: None,
            scratch_serial: Arc::new(AtomicU64::new(1)),
        };
        for i in 0..result.devices.len() {
            result.verify_bank(i)?;
        }
        // A complete higher root may have reached media before its reply. Checkpoint it;
        // invalid/torn higher roots cannot supersede the last witnessed generation.
        if witnesses.len() != 2
            || witnesses.iter().any(|w| {
                w.generation != result.committed.generation
                    || w.digest != *blake3::hash(&root_bytes).as_bytes()
            })
        {
            result.witness(&root_bytes, result.committed.generation)?;
        }
        for i in 0..result.devices.len() {
            let mut transition = [0; PAGE_BYTES];
            io::read(
                &result.devices[i].physical.file,
                format::transition::TARGET_OFFSET,
                &mut transition,
            )?;
            if let Ok(mut record) = format::transition::Record::decode(&transition)
                && record.phase == 1
                && result.devices[i].header.replacement
            {
                if record.header.uuid != result.devices[i].header.uuid
                    || record.header.group != result.id()
                {
                    return Err(Error::Corruption(
                        "replacement activation identity mismatch".into(),
                    ));
                }
                record.phase = 3;
                result.write_page(i, format::transition::TARGET_OFFSET, &record.encode())?;
                result.flush(i)?;
            }
            let mut activation = [0; PAGE_BYTES];
            io::read(
                &result.devices[i].physical.file,
                format::ACTIVATION_OFFSET,
                &mut activation,
            )?;
            if !format::activated(&activation, &result.devices[i].header) {
                let encoded = format::activation(&result.devices[i].header);
                result.write_page(i, format::ACTIVATION_OFFSET, &encoded)?;
                result.flush(i)?;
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
        let offset = format::DATA_START - 1;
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
}
