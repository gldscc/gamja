use super::{
    prune::{
        LocatorAction, classify_locator, index_is_live, is_dead_committed_stage,
        manifest_block_is_live, retired_record, shared_manifest_is_live,
    },
    *,
};
use mark::MarkRead;
use volume::{
    Export,
    device::Group,
    tree::{BulkBuilder, Tree},
};

type Entry = (Vec<u8>, Vec<u8>);

pub(super) fn run(
    source: &Snapshot,
    marks: &mark::Marks,
    group: &mut Group,
    candidate: Option<volume::Address>,
    stats: &mut Stats,
) -> Result<Tree> {
    let mut marks = mark::ReadOnlyMarks(marks);
    let mut rows = source.try_clone()?.export(None)?;
    let stage_prefix = native::kind_prefix(native::STAGE);
    let mut stages = source.try_clone()?.export(Some(&stage_prefix))?;
    let mut left: Option<Entry> = None;
    let mut right: Option<Entry> = None;
    let mut left_done = false;
    let mut right_done = false;
    let mut cursor = if source.get(trace::CURSOR)?.is_none() {
        candidate.map(|address| (trace::CURSOR.to_vec(), address.encode().to_vec()))
    } else {
        None
    };
    let mut builder = BulkBuilder::new();
    loop {
        if left.is_none() && !left_done {
            left = next_kept(&mut rows, source, &mut marks, group, candidate, stats)?;
            left_done = left.is_none();
        }
        if right.is_none() && !right_done {
            right = next_retired(&mut stages, &stage_prefix, source, &mut marks, stats)?;
            right_done = right.is_none();
        }
        if cursor.as_ref().is_some_and(|entry| {
            left.as_ref().is_none_or(|left| entry.0 < left.0)
                && right.as_ref().is_none_or(|right| entry.0 < right.0)
        }) && let Some(row) = cursor.take()
        {
            builder.push(group, &row.0, &row.1)?;
            stats.record_output_row()?;
            continue;
        }
        let row = match (&left, &right) {
            (None, None) => break,
            (Some(_), None) => left.take(),
            (None, Some(_)) => right.take(),
            (Some(a), Some(b)) => match a.0.cmp(&b.0) {
                std::cmp::Ordering::Less => left.take(),
                std::cmp::Ordering::Greater => right.take(),
                std::cmp::Ordering::Equal => {
                    return Err(Error::corruption(
                        "new retired marker duplicates existing record",
                    ));
                }
            },
        };
        let Some(row) = row else {
            break;
        };
        builder.push(group, &row.0, &row.1)?;
        stats.record_output_row()?;
    }
    builder.finish(group)
}

fn next_retired(
    rows: &mut Export,
    prefix: &[u8],
    source: &Snapshot,
    marks: &mut impl MarkRead,
    stats: &mut Stats,
) -> Result<Option<Entry>> {
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(prefix) {
            return Ok(None);
        }
        let (dataset, operation) = native::decode_stage(row.key())?;
        let stage = native::Stage::decode(row.value())?;
        if !is_dead_committed_stage(source, marks, dataset, operation, &stage)? {
            continue;
        }
        let (key, value) = retired_record(dataset, operation, &stage)?;
        stats.record_retired_operation()?;
        return Ok(Some((key.to_vec(), value.to_vec())));
    }
    Ok(None)
}

fn next_kept(
    rows: &mut Export,
    source: &Snapshot,
    marks: &mut impl MarkRead,
    group: &mut Group,
    candidate: Option<volume::Address>,
    stats: &mut Stats,
) -> Result<Option<Entry>> {
    while let Some(row) = rows.next_row()? {
        if row.key() == trace::CURSOR
            && let Some(address) = candidate
        {
            return Ok(Some((row.key().to_vec(), address.encode().to_vec())));
        }
        let Some(kind) = row
            .key()
            .strip_prefix(native::PREFIX)
            .and_then(|key| key.first())
            .copied()
        else {
            return Ok(Some((row.key().to_vec(), row.value().to_vec())));
        };
        match kind {
            native::SHARED_MANIFEST => {
                let (dataset, body) = native::decode_shared_manifest_key(row.key())?;
                native::SharedManifest::decode(row.value())?;
                if !shared_manifest_is_live(marks, dataset, body)? {
                    stats.record_pruned_shared_manifest()?;
                    continue;
                }
            }
            native::MANIFEST => {
                let (dataset, operation, _) = native::decode_manifest_key(row.key())?;
                if !manifest_block_is_live(source, marks, dataset, operation)? {
                    stats.record_pruned_manifest_block()?;
                    continue;
                }
            }
            native::LOCATOR => {
                let (dataset, handle) = native::decode_locator(row.key())?;
                let mut location = native::Locator::decode(dataset, handle, row.value())?;
                let selected = candidate
                    .is_some_and(|candidate| trace::same_segment(location.address, candidate));
                match classify_locator(marks, dataset, handle, location, selected)? {
                    LocatorAction::Prune => {
                        stats.record_pruned_locator()?;
                        continue;
                    }
                    LocatorAction::Keep => {
                        return Ok(Some((row.key().to_vec(), row.value().to_vec())));
                    }
                    LocatorAction::Relocate => {
                        let encoded = native::encoded_chunk(source, location)?;
                        location.address = group.append_bytes(&encoded)?;
                        stats.record_copied_chunk(encoded.len() as u64)?;
                        return Ok(Some((row.key().to_vec(), location.encode().to_vec())));
                    }
                }
            }
            native::INDEX => {
                let (dataset, hash) = native::decode_index_key(row.key())?;
                let handle = native::handle(row.value())?;
                if !index_is_live(source, marks, dataset, hash, handle, true)? {
                    stats.record_pruned_hash_entry()?;
                    continue;
                }
            }
            native::STAGE => {
                let (dataset, operation) = native::decode_stage(row.key())?;
                let stage = native::Stage::decode(row.value())?;
                if matches!(
                    stage.kind,
                    native::StageKind::Pending | native::StageKind::Prepared
                ) && marks
                    .get_mark(&mark::operation(dataset, operation))?
                    .is_none()
                {
                    return Err(Error::corruption("pending/prepared stage not marked"));
                }
            }
            _ => {}
        }
        return Ok(Some((row.key().to_vec(), row.value().to_vec())));
    }
    Ok(None)
}
