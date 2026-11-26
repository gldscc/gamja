//! 1-hop physical extent references stored inline in the Volume B+Tree under `b"\x82ext/"`.
#![forbid(unsafe_code)]

use crate::{Address, Error, Result, SEGMENT_BYTES, page::PageRead, tree::Tree};

/// Canonical key prefix for 1-hop external payload extent references.
pub const EXTENT_REF_PREFIX: &[u8] = b"\x82ext/";

/// 4-byte magic identifying an encoded [`ExtentRef`].
pub const EXTENT_REF_MAGIC: [u8; 4] = *b"GJEX";

/// Fixed wire size of an encoded [`ExtentRef`]:
/// `4B magic + 24B Address + 4B byte_len (BE) + 4B flags (BE)`.
pub const EXTENT_REF_ENCODED_BYTES: usize = 36;

/// Inline B+Tree reference pointing directly to a physical or journal extent payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtentRef {
    pub address: Address,
    pub byte_len: u32,
    pub flags: u32,
}

impl ExtentRef {
    pub fn encode(self) -> [u8; EXTENT_REF_ENCODED_BYTES] {
        let mut out = [0u8; EXTENT_REF_ENCODED_BYTES];
        out[..4].copy_from_slice(&EXTENT_REF_MAGIC);
        out[4..28].copy_from_slice(&self.address.encode());
        out[28..32].copy_from_slice(&self.byte_len.to_be_bytes());
        out[32..36].copy_from_slice(&self.flags.to_be_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != EXTENT_REF_ENCODED_BYTES {
            return Err(Error::Corruption("invalid ExtentRef length".into()));
        }
        if bytes[..4] != EXTENT_REF_MAGIC {
            return Err(Error::Corruption("invalid ExtentRef magic".into()));
        }
        let address = Address::decode(&bytes[4..28])?;
        let byte_len = u32::from_be_bytes(bytes[28..32].try_into().unwrap());
        if byte_len == 0 {
            return Err(Error::Corruption(
                "ExtentRef byte_len must be nonzero".into(),
            ));
        }
        if u64::from(address.offset)
            .checked_add(u64::from(byte_len))
            .is_none_or(|end| end > SEGMENT_BYTES)
        {
            return Err(Error::Corruption(
                "ExtentRef range exceeds segment capacity".into(),
            ));
        }
        let flags = u32::from_be_bytes(bytes[32..36].try_into().unwrap());
        Ok(Self {
            address,
            byte_len,
            flags,
        })
    }
}

/// Visit every physical extent reference under [`EXTENT_REF_PREFIX`] without loading
/// overflow values, invoking `emit` for non-journal physical device addresses.
pub fn visit_extent_refs_checked(
    reader: &impl PageRead,
    root: Option<Address>,
    check: &dyn Fn() -> Result<()>,
    emit: &mut dyn FnMut(Address, usize) -> Result<()>,
) -> Result<()> {
    Tree::new(root).visit_prefix_value_headers(reader, EXTENT_REF_PREFIX, |_, _, inline| {
        check()?;
        let bytes = inline.ok_or_else(|| {
            Error::Corruption("external extent reference record under \\x82ext/".into())
        })?;
        let ext = ExtentRef::decode(bytes)?;
        if !crate::journal::is_segment_address(ext.address) {
            emit(ext.address, ext.byte_len as usize)?;
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{PAGE_BYTES, device::Group};

    #[test]
    fn extent_ref_codec_roundtrip_and_validation() {
        let addr = Address {
            device: 1,
            segment: 3,
            generation: 7,
            offset: PAGE_BYTES as u32,
        };
        let ext = ExtentRef {
            address: addr,
            byte_len: 12345,
            flags: 0xABCD_0001,
        };
        let encoded = ext.encode();
        assert_eq!(encoded.len(), EXTENT_REF_ENCODED_BYTES);
        assert_eq!(ExtentRef::decode(&encoded).unwrap(), ext);

        // Wrong length
        assert!(matches!(
            ExtentRef::decode(&encoded[..35]),
            Err(Error::Corruption(_))
        ));
        // Wrong magic
        let mut bad_magic = encoded;
        bad_magic[0] = b'X';
        assert!(matches!(
            ExtentRef::decode(&bad_magic),
            Err(Error::Corruption(_))
        ));
        // Zero byte_len
        let zero_len = ExtentRef { byte_len: 0, ..ext }.encode();
        assert!(matches!(
            ExtentRef::decode(&zero_len),
            Err(Error::Corruption(_))
        ));
        // Invalid address (generation == 0)
        let bad_addr = ExtentRef {
            address: Address {
                generation: 0,
                ..addr
            },
            ..ext
        }
        .encode();
        assert!(matches!(
            ExtentRef::decode(&bad_addr),
            Err(Error::Corruption(_))
        ));
        // Out-of-segment extent
        let overflow = ExtentRef {
            address: Address {
                offset: (SEGMENT_BYTES as u32) - 16,
                ..addr
            },
            byte_len: 32,
            ..ext
        }
        .encode();
        assert!(matches!(
            ExtentRef::decode(&overflow),
            Err(Error::Corruption(_))
        ));
    }

    #[test]
    fn visit_extent_refs_checked_emits_only_physical_extents() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut group = Group::create_image(dir.path().join("ext.img"), 16 << 20)?;
        let phys_addr = group.append_bytes(b"physical-extent-payload")?;
        let phys_ext = ExtentRef {
            address: phys_addr,
            byte_len: 23,
            flags: 1,
        };
        let journal_addr = Address {
            device: u32::MAX,
            segment: 0,
            generation: 1,
            offset: PAGE_BYTES as u32,
        };
        let journal_ext = ExtentRef {
            address: journal_addr,
            byte_len: 64,
            flags: 2,
        };

        let mut tree = Tree::empty();
        tree = tree.insert(&mut group, b"\x82ext/a", &phys_ext.encode())?;
        tree = tree.insert(&mut group, b"\x82ext/b", &journal_ext.encode())?;
        tree = tree.insert(&mut group, b"other/key", b"ignored")?;
        group.commit(tree.root())?;

        let reader = group.snapshot_reader()?;
        let mut visited = Vec::new();
        visit_extent_refs_checked(&reader, reader.root(), &|| Ok(()), &mut |addr, len| {
            visited.push((addr, len));
            Ok(())
        })?;
        assert_eq!(visited, vec![(phys_addr, 23)]);
        Ok(())
    }
}
