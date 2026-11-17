use super::*;

fn range_error(bytes: u64) -> Error {
    let mut error = Error::new(
        416,
        "BLOB_UPLOAD_INVALID",
        "upload range does not match current offset",
    );
    error.range = Some(format!("0-{}", bytes.saturating_sub(1)));
    error
}

/// Run against a snapshot before receiving, and authoritative state before publishing.
/// Unknown lengths retain checks that can be decided from the range alone.
pub(crate) fn validate_append(
    value: &Upload,
    range: Option<&str>,
    length: Option<u64>,
    max_blob_bytes: u64,
) -> Result<()> {
    validate(value.bytes, value.parts, range, length, max_blob_bytes)
}
pub(crate) fn validate_start(
    range: Option<&str>,
    length: Option<u64>,
    max_blob_bytes: u64,
) -> Result<()> {
    validate(0, 0, range, length, max_blob_bytes)
}
fn validate(
    offset: u64,
    parts: u32,
    range: Option<&str>,
    length: Option<u64>,
    max_blob_bytes: u64,
) -> Result<()> {
    let range_length = if let Some(range) = range {
        let (start, end) = range.split_once('-').ok_or_else(|| range_error(offset))?;
        let start = start.parse::<u64>().map_err(|_| range_error(offset))?;
        let end = end.parse::<u64>().map_err(|_| range_error(offset))?;
        let bytes = end
            .checked_sub(start)
            .and_then(|bytes| bytes.checked_add(1))
            .ok_or_else(|| range_error(offset))?;
        if start != offset || length.is_some_and(|length| length != bytes) {
            return Err(range_error(offset));
        }
        Some(bytes)
    } else {
        None
    };
    if let Some(bytes) = length.or(range_length)
        && bytes > 0
        && (parts >= 4096
            || offset
                .checked_add(bytes)
                .is_none_or(|size| size > max_blob_bytes))
    {
        return Err(Error::new(
            413,
            "SIZE_INVALID",
            "upload exceeds configured blob/part limit",
        ));
    }
    Ok(())
}
