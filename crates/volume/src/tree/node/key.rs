use super::{INLINE, InlineBytes};
use crate::Error;
use crate::{
    Address, Result,
    page::{PageRead, PageWrite},
    tree::{
        MAX_KEY_BYTES,
        codec::{self, Decoder},
        overflow,
    },
};
use std::cmp::Ordering;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyData<T> {
    Inline(T),
    External {
        length: usize,
        digest: [u8; 32],
        first: Address,
    },
}
pub(crate) type Key = KeyData<InlineBytes<62>>;
pub(crate) type KeyRef<'a> = KeyData<&'a [u8]>;
const _: () = assert!(std::mem::size_of::<Key>() <= 72);

impl Key {
    pub fn create<W: PageWrite + ?Sized>(writer: &mut W, bytes: &[u8]) -> Result<Self> {
        if bytes.len() <= INLINE {
            Ok(Self::Inline(InlineBytes::from_slice(bytes)))
        } else {
            Ok(Self::External {
                length: bytes.len(),
                digest: *blake3::hash(bytes).as_bytes(),
                first: overflow::write(writer, codec::KEY_BLOB, bytes)?,
            })
        }
    }
    pub(in crate::tree) fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        Ok(KeyRef::decode(d)?.owned())
    }
}
impl<'a> KeyRef<'a> {
    pub(in crate::tree) fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        let tag = d.u8()?;
        let length = d.u16()? as usize;
        if length > MAX_KEY_BYTES {
            return Err(Error::corruption("tree key exceeds limit"));
        }
        match tag {
            0 if length <= INLINE => Ok(Self::Inline(d.take(length)?)),
            1 if length > INLINE => Ok(Self::External {
                length,
                digest: model::binary::read_bytes(d.take(32)?)?,
                first: d.address()?,
            }),
            _ => Err(Error::corruption("invalid key storage tag or length")),
        }
    }
    pub fn owned(self) -> Key {
        match self {
            Self::Inline(bytes) => Key::Inline(InlineBytes::from_slice(bytes)),
            Self::External {
                length,
                digest,
                first,
            } => Key::External {
                length,
                digest,
                first,
            },
        }
    }
}
impl<T: AsRef<[u8]>> KeyData<T> {
    pub fn size(&self) -> usize {
        3 + match self {
            Self::Inline(b) => b.as_ref().len(),
            Self::External { .. } => 32 + Address::ENCODED_BYTES,
        }
    }
    pub fn tag(&self) -> u8 {
        match self {
            Self::Inline(bytes) => crate::tree::simd::inline_key_tag(bytes.as_ref()),
            Self::External { digest, .. } => digest[0],
        }
    }
    pub fn read<R: PageRead + ?Sized>(&self, reader: &R) -> Result<Vec<u8>> {
        match self {
            Self::Inline(bytes) => {
                #[cfg(test)]
                if !bytes.as_ref().is_empty() {
                    INLINE_READ_COPIES.with(|copies| copies.set(copies.get() + 1));
                }
                Ok(bytes.as_ref().to_vec())
            }
            Self::External {
                length,
                digest,
                first,
            } => {
                let bytes = overflow::read(reader, *first, *length, codec::KEY_BLOB)?;
                if blake3::hash(&bytes).as_bytes() != digest {
                    return Err(Error::corruption("external key digest mismatch"));
                }
                Ok(bytes)
            }
        }
    }
    #[cfg(test)]
    pub(crate) fn inline_read_copies() -> usize {
        INLINE_READ_COPIES.with(std::cell::Cell::get)
    }
    pub fn compare<R: PageRead + ?Sized>(&self, reader: &R, key: &[u8]) -> Result<Ordering> {
        match self {
            Self::Inline(bytes) => Ok(bytes.as_ref().cmp(key)),
            _ => Ok(self.read(reader)?.as_slice().cmp(key)),
        }
    }
    pub fn compare_prefix<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        prefix: &[u8],
    ) -> Result<(Ordering, bool)> {
        match self {
            Self::Inline(bytes) => {
                let slice = bytes.as_ref();
                Ok((slice.cmp(prefix), slice.starts_with(prefix)))
            }
            _ => {
                let bytes = self.read(reader)?;
                Ok((bytes.as_slice().cmp(prefix), bytes.starts_with(prefix)))
            }
        }
    }
    pub fn compare_key<R: PageRead + ?Sized, U: AsRef<[u8]>>(
        &self,
        reader: &R,
        other: &KeyData<U>,
    ) -> Result<Ordering> {
        match (self, other) {
            (Self::Inline(left), KeyData::Inline(right)) => Ok(left.as_ref().cmp(right.as_ref())),
            (
                Self::External {
                    length: l,
                    digest: d,
                    first: f,
                },
                KeyData::External {
                    length: r,
                    digest: e,
                    first: g,
                },
            ) if l == r && d == e && f == g => Ok(Ordering::Equal),
            _ => Ok(self.read(reader)?.cmp(&other.read(reader)?)),
        }
    }
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Inline(bytes) => {
                let len = model::binary::checked_u16_len(bytes.as_ref().len(), "tree_inline_key")?;
                out.push(0);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(bytes.as_ref());
            }
            Self::External {
                length,
                digest,
                first,
            } => {
                let len = model::binary::checked_u16_len(*length, "tree_external_key")?;
                out.push(1);
                out.extend_from_slice(&len.to_le_bytes());
                out.extend_from_slice(digest);
                out.extend_from_slice(&first.encode());
            }
        }
        Ok(())
    }
    pub fn visit<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        visitor: &mut impl FnMut(Address) -> Result<()>,
    ) -> Result<()> {
        if let Self::External {
            length,
            digest,
            first,
        } = self
        {
            overflow::visit(
                reader,
                *first,
                *length,
                codec::KEY_BLOB,
                Some(digest),
                visitor,
            )?;
        }
        Ok(())
    }
}
#[cfg(test)]
std::thread_local! {static INLINE_READ_COPIES: std::cell::Cell<usize> = const {std::cell::Cell::new(0)};}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_encode_fails_closed_on_u16_length_overflow() {
        let over_u16 = usize::from(u16::MAX) + 1;
        let ext = Key::External {
            length: over_u16,
            digest: [0x11; 32],
            first: Address {
                device: 0,
                segment: 0,
                offset: 4096,
                generation: 1,
            },
        };
        let mut out = Vec::new();
        assert!(matches!(
            ext.encode(&mut out),
            Err(crate::Error::InvalidArgument(_))
        ));

        let big = vec![b'k'; over_u16];
        let inline_ref = KeyRef::Inline(&big);
        assert!(matches!(
            inline_ref.encode(&mut out),
            Err(crate::Error::InvalidArgument(_))
        ));
    }
}
