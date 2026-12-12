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
    pub(super) fn read(
        header: &DeviceHeader,
        mut read_page: impl FnMut(u64, &mut [u8; PAGE_BYTES]) -> Result<()>,
    ) -> Result<Self> {
        if !header.control || header.id != 0 {
            return Err(Error::Corruption("invalid control member identity".into()));
        }
        let group = header.group;
        let control = header.uuid;
        let mut roots = Vec::with_capacity(2);
        for (slot, offset) in format::ROOT_OFFSETS.iter().enumerate() {
            let mut bytes = [0; PAGE_BYTES];
            read_page(*offset, &mut bytes)?;
            if let Ok(root) = Root::decode(&bytes)
                && root.group == group
                && root.control == control
            {
                roots.push((slot, root, bytes));
            }
        }
        let mut witnesses = Vec::with_capacity(format::WITNESS_BANKS.len() * 2);
        for (bank, offsets) in format::WITNESS_BANKS.iter().enumerate() {
            for &offset in offsets {
                let mut bytes = [0; PAGE_BYTES];
                read_page(offset, &mut bytes)?;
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
        // Recovery requires a matching witness for every root; a candidate root
        // written before payload barriers is never selectable without its witness.
        let witnessed = roots
            .iter()
            .position(|(slot, root, bytes)| {
                *slot == *witness_bank
                    && root.generation == witness.generation
                    && Witness::for_root(root, bytes) == *witness
            })
            .ok_or_else(|| {
                Error::Corruption("witnessed root is missing or corrupt; refusing rollback".into())
            })?;
        let (root_slot, committed, _) = roots.swap_remove(witnessed);
        let offsets = format::WITNESS_BANKS[root_slot];
        let proof = witness.clone();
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
