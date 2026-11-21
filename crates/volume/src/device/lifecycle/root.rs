//! Select a recoverable root from the control member's reserved pages.
use super::super::*;

pub(super) struct RootSelection {
    pub(super) root_slot: usize,
    pub(super) committed: Root,
    pub(super) witness: Witness,
    pub(super) offsets: [u64; 2],
    pub(super) valid_witnesses: [bool; 2],
}

impl RootSelection {
    pub(super) fn read(file: &IoFile, header: &DeviceHeader) -> Result<Self> {
        if !header.control || header.id != 0 {
            return Err(Error::Corruption("invalid control member identity".into()));
        }
        let group = header.group;
        let control = header.uuid;
        let mut roots = Vec::with_capacity(2);
        for (slot, offset) in format::ROOT_OFFSETS.iter().enumerate() {
            let mut bytes = [0; PAGE_BYTES];
            io::read(file, *offset, &mut bytes)?;
            if let Ok(root) = Root::decode(&bytes)
                && root.group == group
                && root.control == control
            {
                roots.push((slot, root, bytes));
            }
        }
        let banks = header.witness_banks();
        let mut witnesses = Vec::with_capacity(banks.len() * 2);
        for (bank, offsets) in banks.iter().enumerate() {
            for &offset in offsets {
                let mut bytes = [0; PAGE_BYTES];
                io::read(file, offset, &mut bytes)?;
                if let Ok(witness) = Witness::decode(&bytes)
                    && witness.group == group
                {
                    witnesses.push((bank, offset, witness));
                }
            }
        }
        let (witness_bank, _, witness) = witnesses
            .iter()
            .max_by_key(|(_, _, w)| w.generation)
            .ok_or_else(|| Error::Corruption("no valid commit witness".into()))?;
        // Copies of one generation can only belong to the bank of its root slot.
        if witnesses.iter().any(|(bank, _, w)| {
            w.generation == witness.generation
                && (bank != witness_bank || w.digest != witness.digest)
        }) {
            return Err(Error::Corruption("conflicting commit witnesses".into()));
        }
        let witnessed = roots
            .iter()
            .position(|(slot, root, bytes)| {
                header.witness_bank(*slot) == *witness_bank
                    && root.generation == witness.generation
                    && Witness::for_root(root, bytes) == *witness
            })
            .ok_or_else(|| {
                Error::Corruption("witnessed root is missing or corrupt; refusing rollback".into())
            })?;
        // Legacy and maintenance roots can become recoverable before their witness is written.
        let selected = roots
            .iter()
            .enumerate()
            .filter(|(_, (_, root, _))| {
                !root.requires_witness && root.generation > witness.generation
            })
            .max_by_key(|(_, (_, root, _))| root.generation)
            .map_or(witnessed, |(index, _)| index);
        let (root_slot, committed, root_bytes) = roots.swap_remove(selected);
        let offsets = header.witness_offsets(root_slot);
        let proof = if selected == witnessed {
            witness.clone()
        } else {
            Witness::for_root(&committed, &root_bytes)
        };
        let valid_witnesses = offsets.map(|offset| {
            witnesses
                .iter()
                .any(|(_, at, w)| *at == offset && *w == proof)
        });
        Ok(Self {
            root_slot,
            committed,
            witness: proof,
            offsets,
            valid_witnesses,
        })
    }
}
