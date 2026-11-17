use super::INLINE;
use crate::{
    Address, Result,
    page::{PageRead, PageWrite},
    tree::{
        MAX_VALUE_BYTES,
        codec::{self, Decoder, corrupt},
        overflow,
    },
};

#[derive(Clone, Copy, Debug)]
pub(crate) enum ValueData<T> {
    Inline(T),
    External { length: usize, first: Address },
}
pub(crate) type Value = ValueData<Vec<u8>>;
pub(crate) type ValueRef<'a> = ValueData<&'a [u8]>;
impl Value {
    pub fn create<W: PageWrite + ?Sized>(writer: &mut W, bytes: &[u8]) -> Result<Self> {
        if bytes.len() <= INLINE {
            Ok(Self::Inline(bytes.to_vec()))
        } else {
            Ok(Self::External {
                length: bytes.len(),
                first: overflow::write(writer, codec::VALUE_BLOB, bytes)?,
            })
        }
    }
    pub fn decode(d: &mut Decoder<'_>) -> Result<Self> {
        Ok(match ValueRef::decode(d)? {
            ValueRef::Inline(bytes) => Self::Inline(bytes.to_vec()),
            ValueRef::External { length, first } => Self::External { length, first },
        })
    }
}
impl<'a> ValueRef<'a> {
    pub fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        let tag = d.u8()?;
        let length = d.u32()? as usize;
        if length > MAX_VALUE_BYTES {
            return Err(corrupt("tree value exceeds limit"));
        }
        match tag {
            0 if length <= INLINE => Ok(Self::Inline(d.take(length)?)),
            1 if length > INLINE => Ok(Self::External {
                length,
                first: d.address()?,
            }),
            _ => Err(corrupt("invalid value storage tag or length")),
        }
    }
}
impl<T: AsRef<[u8]>> ValueData<T> {
    pub fn size(&self) -> usize {
        5 + match self {
            Self::Inline(bytes) => bytes.as_ref().len(),
            Self::External { .. } => Address::ENCODED_BYTES,
        }
    }
    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Inline(bytes) => {
                out.push(0);
                out.extend_from_slice(&(bytes.as_ref().len() as u32).to_le_bytes());
                out.extend_from_slice(bytes.as_ref());
            }
            Self::External { length, first } => {
                out.push(1);
                out.extend_from_slice(&(*length as u32).to_le_bytes());
                out.extend_from_slice(&first.encode());
            }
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
            Self::External { length, first } => {
                overflow::read(reader, *first, *length, codec::VALUE_BLOB)
            }
        }
    }
    pub fn equals<R: PageRead + ?Sized>(&self, reader: &R, bytes: &[u8]) -> Result<bool> {
        match self {
            Self::Inline(stored) => Ok(stored.as_ref() == bytes),
            // Preserve validation of the existing overflow chain even for different lengths.
            _ => Ok(self.read(reader)?.as_slice() == bytes),
        }
    }
    #[cfg(test)]
    pub(crate) fn inline_read_copies() -> usize {
        INLINE_READ_COPIES.with(std::cell::Cell::get)
    }
    pub fn visit<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        visitor: &mut impl FnMut(Address) -> Result<()>,
    ) -> Result<()> {
        if let Self::External { length, first } = self {
            overflow::visit(reader, *first, *length, codec::VALUE_BLOB, None, visitor)?;
        }
        Ok(())
    }
}
#[cfg(test)]
std::thread_local! {static INLINE_READ_COPIES: std::cell::Cell<usize> = const {std::cell::Cell::new(0)};}
