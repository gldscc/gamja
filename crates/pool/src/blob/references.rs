//! Physical reachability of native Blob records in a frozen Volume tree.
use super::{
    NativeBlob,
    format::{Block, SharedManifest},
    keys,
};
use model::{Error, Result};
use volume::{Address, page::PageRead, tree::Tree};

pub(crate) fn visit(
    reader: &impl PageRead,
    root: Option<Address>,
    emit: &mut dyn FnMut(Address, usize) -> Result<()>,
) -> Result<()> {
    visit_checked(reader, root, &|| Ok(()), emit)
}

pub(crate) fn visit_checked(
    reader: &impl PageRead,
    root: Option<Address>,
    check: &dyn Fn() -> Result<()>,
    emit: &mut dyn FnMut(Address, usize) -> Result<()>,
) -> Result<()> {
    let tree = Tree::new(root);
    for kind in [keys::SHARED_MANIFEST, keys::MANIFEST] {
        tree.visit_prefix_value_headers(reader, &keys::kind_prefix(kind), |key, _, inline| {
            check()?;
            if let Some((address, bytes)) = payload_reference_header(key, inline)? {
                emit(address, bytes)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

pub(crate) fn payload_reference_header(
    key: &[u8],
    inline: Option<&[u8]>,
) -> Result<Option<(Address, usize)>> {
    if let Some(value) = inline {
        return NativeBlob::payload_reference(key, value);
    }
    if key.starts_with(&keys::kind_prefix(keys::SHARED_MANIFEST)) {
        return Err(Error::corruption("external native Blob reference record"));
    }
    if key.starts_with(&keys::kind_prefix(keys::MANIFEST)) {
        super::gc::decode_manifest_key(key)?;
    }
    Ok(None)
}

impl NativeBlob {
    /// Validate a native reference record while streaming a raw metadata export.
    pub fn payload_reference(key: &[u8], value: &[u8]) -> Result<Option<(Address, usize)>> {
        if key.starts_with(&keys::kind_prefix(keys::SHARED_MANIFEST)) {
            keys::decode_shared_manifest_key(key)?;
            SharedManifest::decode(value)?;
            return Ok(None);
        }
        if key.starts_with(&keys::kind_prefix(keys::MANIFEST)) {
            super::gc::decode_manifest_key(key)?;
            Block::decode(value)?;
            return Ok(None);
        }
        Ok(None)
    }
}
