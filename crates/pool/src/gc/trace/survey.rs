use super::super::*;

pub(crate) const CURSOR: &[u8] = b"\x80pool/gc/relocation-cursor";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SurveyMode {
    StrictOffline,
    FastOnline,
}

#[derive(Default)]
pub(crate) struct Survey {
    pub rows: u64,
    pub stages: u64,
    pub shared_manifests: u64,
    pub locators: u64,
    pub block_references: u64,
    pub extent_refs: u64,
    pub branch_pins: u64,
    pub branch_extents: u64,
    pub estimate: BulkEstimate,
}

impl Survey {
    pub(crate) fn mark_bound(&self, slack: u64) -> Result<u64> {
        self.locators
            .checked_mul(4)
            .and_then(|c| c.checked_add(self.stages))
            .and_then(|c| c.checked_add(self.shared_manifests))
            .and_then(|c| c.checked_add(self.block_references))
            .and_then(|c| c.checked_add(self.extent_refs.saturating_mul(2)))
            .and_then(|c| c.checked_add(self.branch_pins))
            .and_then(|c| c.checked_add(self.branch_extents.saturating_mul(2)))
            .and_then(|c| c.checked_add(slack))
            .ok_or(Error::InvalidArgument("GC mark bound overflow".into()))
    }
}

/// Single authoritative snapshot survey shared by offline and online GC.
pub(crate) fn survey_snapshot(
    source: &Snapshot,
    mode: SurveyMode,
    check: &dyn Fn() -> Result<()>,
) -> Result<Survey> {
    let mut survey = Survey::default();
    let mut rows = source.try_clone()?.export(None)?;
    let strict = mode == SurveyMode::StrictOffline;
    while let Some(row) = rows.next_row()? {
        if survey.rows.is_multiple_of(256) {
            check()?;
        }
        add(&mut survey.rows, 1)?;
        if strict {
            survey.estimate.add(row.key().len(), row.value().len())?;
        }
        if crate::block::approval::checkpointed_reference(row.key(), row.value())?.is_some() {
            add(&mut survey.block_references, 1)?;
        }
        if row.key().starts_with(volume::extent::EXTENT_REF_PREFIX) {
            if strict {
                volume::extent::ExtentRef::decode(row.value())?;
            }
            add(&mut survey.extent_refs, 1)?;
        }
        if row.key().starts_with(branch::keys::PIN)
            || row.key().starts_with(crate::backup::WORM_PIN_PREFIX)
        {
            add(&mut survey.branch_pins, 1)?;
        }
        if (row.key().starts_with(branch::keys::OVERLAY)
            && branch::keys::decode_branch_overlay_key(row.key())
                .is_ok_and(|(_, uk)| uk.starts_with(volume::extent::EXTENT_REF_PREFIX)))
            || (row.key().starts_with(branch::keys::OHIST)
                && branch::keys::decode_branch_ohist_key(row.key())
                    .is_ok_and(|(_, uk, _)| uk.starts_with(volume::extent::EXTENT_REF_PREFIX)))
        {
            add(&mut survey.branch_extents, 1)?;
        }
        if let Some(kind) = row
            .key()
            .strip_prefix(native::PREFIX)
            .and_then(|key| key.first())
            .copied()
        {
            survey_native_row(source, strict, kind, row.key(), row.value(), &mut survey)?;
        } else if strict && row.key().starts_with(native::RETIRED) {
            verify_retired_row(source, row.key(), row.value())?;
        }
    }
    if strict && source.get(CURSOR)?.is_none() {
        survey
            .estimate
            .add(CURSOR.len(), volume::Address::ENCODED_BYTES)?;
    }
    Ok(survey)
}

fn survey_native_row(
    source: &Snapshot,
    strict: bool,
    kind: u8,
    key: &[u8],
    value: &[u8],
    survey: &mut Survey,
) -> Result<()> {
    match kind {
        native::SHARED_MANIFEST => {
            if strict {
                native::decode_shared_manifest_key(key)?;
                native::SharedManifest::decode(value)?;
            }
            add(&mut survey.shared_manifests, 1)?;
        }
        native::STAGE => {
            add(&mut survey.stages, 1)?;
            if strict {
                let (dataset, operation) = native::decode_stage(key)?;
                let stage = native::Stage::decode(value)?;
                if stage.kind == native::StageKind::Committed
                    && native::retired(source, dataset, operation)?.is_none()
                {
                    survey
                        .estimate
                        .add(native::retired_key(dataset, operation).len(), 41)?;
                }
            }
        }
        native::LOCATOR => {
            if strict {
                let (dataset, handle) = native::decode_locator(key)?;
                native::Locator::decode(dataset, handle, value)?;
            }
            add(&mut survey.locators, 1)?;
        }
        native::INDEX if strict => {
            native::decode_index_key(key)?;
            native::handle(value)?;
        }
        native::MANIFEST if strict => {
            native::decode_manifest_key(key)?;
            native::Block::decode(value)?;
        }
        b'v' if strict => {
            if key.len() != native::PREFIX.len() + 1 || value != native::SCHEMA {
                return Err(Error::corruption("invalid native Blob schema"));
            }
        }
        b'o' if strict => {
            if key.len() != native::PREFIX.len() + 1 || value.len() != 16 {
                return Err(Error::corruption("invalid native operation counter"));
            }
        }
        b'h' if strict => {
            if key.len() != native::PREFIX.len() + 9 {
                return Err(Error::corruption("invalid native handle counter key"));
            }
            native::handle(value)?;
        }
        _ if strict => {
            return Err(Error::corruption(
                "unknown native Blob physical-reference record",
            ));
        }
        _ => {}
    }
    Ok(())
}

fn verify_retired_row(source: &Snapshot, key: &[u8], value: &[u8]) -> Result<()> {
    let (dataset, operation) = native::decode_retired_key(key)?;
    let receipt = native::decode_retired(dataset, operation, value)?;
    let stage = source
        .get(&native::stage(dataset, operation))?
        .ok_or_else(|| Error::corruption("retired body has no immutable stage identity"))?;
    let stage = native::Stage::decode(&stage)?;
    if stage.kind != native::StageKind::Committed || stage.receipt(dataset, operation)? != receipt {
        return Err(Error::corruption(
            "retired body identity differs from committed stage",
        ));
    }
    Ok(())
}

/// Return the highest generation pinned by active COW branches or WORM locks.
pub(crate) fn max_pinned_generation(source: &Snapshot) -> Result<Option<u64>> {
    let branch_pin = crate::branch::max_active_pin_generation(source)?;
    let worm_pin = crate::backup::max_worm_pin_generation(source)?;
    Ok(match (branch_pin, worm_pin) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (a, b) => a.or(b),
    })
}
