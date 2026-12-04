//! Physical reachability of native Blob records in a frozen Volume tree.
use super::{
    NativeBlob,
    format::{Locator, SharedManifest},
    keys,
};
use model::Error;
use model::Result;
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
    for kind in [keys::LOCATOR, keys::SHARED_MANIFEST] {
        tree.visit_prefix_value_headers(reader, &keys::kind_prefix(kind), |key, _, inline| {
            check()?;
            // Both reference-bearing record formats fit in an inline leaf value.
            let value =
                inline.ok_or_else(|| Error::corruption("external native Blob reference record"))?;
            if let Some((address, bytes)) = NativeBlob::payload_reference(key, value)? {
                emit(address, bytes)?;
            }
            Ok(())
        })?;
    }
    Ok(())
}

impl NativeBlob {
    /// Validate a physical-reference record while streaming a raw metadata export.
    pub fn payload_reference(key: &[u8], value: &[u8]) -> Result<Option<(Address, usize)>> {
        if key.starts_with(&keys::kind_prefix(keys::SHARED_MANIFEST)) {
            keys::decode_shared_manifest_key(key)?;
            SharedManifest::decode(value)?;
            return Ok(None);
        }
        if !key.starts_with(&keys::kind_prefix(keys::LOCATOR)) {
            return Ok(None);
        }
        let (dataset, handle) = keys::decode_locator(key)?;
        let location = Locator::decode(dataset, handle, value)?;
        Ok(Some((location.address, location.stored_bytes as usize)))
    }
}
