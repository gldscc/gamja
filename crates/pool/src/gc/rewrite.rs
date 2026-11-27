use super::*;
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
            left = next_kept(&mut rows, source, marks, group, candidate, stats)?;
            left_done = left.is_none();
        }
        if right.is_none() && !right_done {
            right = next_retired(&mut stages, &stage_prefix, source, marks, stats)?;
            right_done = right.is_none();
        }
        if cursor.as_ref().is_some_and(|entry| {
            left.as_ref().is_none_or(|left| entry.0 < left.0)
                && right.as_ref().is_none_or(|right| entry.0 < right.0)
        }) && let Some(row) = cursor.take()
        {
            builder.push(group, &row.0, &row.1)?;
            add(&mut stats.output_rows, 1)?;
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
                    return Err(corrupt("new retired marker duplicates existing record"));
                }
            },
        };
        let Some(row) = row else {
            break;
        };
        builder.push(group, &row.0, &row.1)?;
        add(&mut stats.output_rows, 1)?;
    }
    builder.finish(group)
}
fn next_retired(
    rows: &mut Export,
    prefix: &[u8],
    source: &Snapshot,
    marks: &mark::Marks,
    stats: &mut Stats,
) -> Result<Option<Entry>> {
    while let Some(row) = rows.next_row()? {
        if !row.key().starts_with(prefix) {
            return Ok(None);
        }
        let (dataset, operation) = native::decode_stage(row.key())?;
        let stage = native::Stage::decode(row.value())?;
        if stage.kind != native::StageKind::Committed
            || marks.get(&mark::operation(dataset, operation))?.is_some()
            || native::retired(source, dataset, operation)?.is_some()
        {
            continue;
        }
        let receipt = stage.receipt(dataset, operation)?;
        add(&mut stats.retired_operations, 1)?;
        return Ok(Some((
            native::retired_key(dataset, operation).to_vec(),
            native::encode_retired(&receipt).to_vec(),
        )));
    }
    Ok(None)
}
fn next_kept(
    rows: &mut Export,
    source: &Snapshot,
    marks: &mark::Marks,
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
                if marks.get(&mark::manifest(dataset, body))?.is_none() {
                    add(&mut stats.pruned_shared_manifests, 1)?;
                    continue;
                }
            }
            native::MANIFEST => {
                let (dataset, operation, _) = native::decode_manifest_key(row.key())?;
                let body = native::ManifestId(operation.0);
                let keep =
                    if let Some(header) = source.get(&native::shared_manifest(dataset, body))? {
                        native::SharedManifest::decode(&header)?;
                        marks.get(&mark::manifest(dataset, body))?.is_some()
                    } else {
                        let stage = source
                            .get(&native::stage(dataset, operation))?
                            .ok_or_else(|| corrupt("native Manifest has no stage identity"))?;
                        if native::Stage::decode(&stage)?.shared.is_some() {
                            return Err(corrupt("canonical Manifest has no independent header"));
                        }
                        marks.get(&mark::operation(dataset, operation))?.is_some()
                    };
                if !keep {
                    add(&mut stats.pruned_manifest_blocks, 1)?;
                    continue;
                }
            }
            native::LOCATOR => {
                let (dataset, handle) = native::decode_locator(row.key())?;
                let mut location = native::Locator::decode(dataset, handle, row.value())?;
                let selected = candidate
                    .is_some_and(|candidate| trace::same_segment(location.address, candidate));
                if marks.get(&mark::chunk(dataset, handle))?.is_none() {
                    if selected
                        || volume::journal::is_segment_address(location.address)
                        || marks.get(&mark::segment(location.address))?.is_none()
                    {
                        add(&mut stats.pruned_locators, 1)?;
                        continue;
                    }
                    return Ok(Some((row.key().to_vec(), row.value().to_vec())));
                }
                if selected {
                    let encoded = native::encoded_chunk(source, location)?;
                    location.address = group.append_bytes(&encoded)?;
                    add(&mut stats.copied_chunks, 1)?;
                    add(&mut stats.copied_bytes, encoded.len() as u64)?;
                    return Ok(Some((row.key().to_vec(), location.encode().to_vec())));
                }
            }
            native::INDEX => {
                let (dataset, hash) = native::decode_index_key(row.key())?;
                let handle = native::handle(row.value())?;
                if marks.get(&mark::chunk(dataset, handle))?.is_none() {
                    add(&mut stats.pruned_hash_entries, 1)?;
                    continue;
                }
                if native::read_locator(source, dataset, handle)?.hash != hash {
                    return Err(corrupt("marked index hash differs from locator"));
                }
            }
            native::STAGE => {
                let (dataset, operation) = native::decode_stage(row.key())?;
                let stage = native::Stage::decode(row.value())?;
                if matches!(
                    stage.kind,
                    native::StageKind::Pending | native::StageKind::Prepared
                ) && marks.get(&mark::operation(dataset, operation))?.is_none()
                {
                    return Err(corrupt("pending/prepared stage not marked"));
                }
            }
            _ => {}
        }
        return Ok(Some((row.key().to_vec(), row.value().to_vec())));
    }
    Ok(None)
}
