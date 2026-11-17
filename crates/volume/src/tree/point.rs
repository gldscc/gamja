//! Borrow inline fields from one validated page. Point reads never retain ancestor pages.
use super::{
    MAX_DEPTH,
    codec::{self, Decoder, Header, corrupt},
    node::{self, KeyRef, ValueRef},
    path::Bounds,
};
use crate::{
    Address, Result,
    page::{PageRead, VerifiedPage},
};
use std::cmp::Ordering;

// Even empty inline key/value descriptors occupy eight bytes on disk.
const MAX_FIELDS: usize = codec::BODY_BYTES / 8;
// Two external-key scratch buffers and overflow walks, old/new inline bounds and margin.
const _: () = assert!(
    2 * super::MAX_KEY_BYTES
        + 2 * super::overflow::MAX_PAGES * std::mem::size_of::<Address>()
        + 4 * node::INLINE
        + 4096
        <= super::POINT_WORKING_BYTES
);

struct Page<'a> {
    body: &'a [u8],
    header: Header,
    offsets: [u16; MAX_FIELDS],
}
const _: () = assert!(std::mem::size_of::<Page<'static>>() <= 2048);
impl<'a> Page<'a> {
    fn checked<R: PageRead + ?Sized>(
        reader: &R,
        bytes: &'a VerifiedPage,
        bounds: &Bounds,
    ) -> Result<Self> {
        let header = node::header(bytes)?;
        let body = &bytes.bytes()[codec::HEADER_BYTES..codec::HEADER_BYTES + header.used];
        let mut page = Self {
            body,
            header,
            offsets: [0; MAX_FIELDS],
        };
        let mut decoder = Decoder::new(body);
        let mut first = None;
        let mut previous = None;
        for index in 0..header.count {
            page.offsets[index] = decoder.position() as u16;
            let key = KeyRef::decode(&mut decoder)?;
            if let Some(previous) = previous
                && key.compare_key(reader, &previous)? != Ordering::Greater
            {
                return Err(corrupt("node keys are not strictly ordered"));
            }
            first.get_or_insert(key);
            previous = Some(key);
            if header.kind == codec::LEAF {
                ValueRef::decode(&mut decoder)?;
            } else {
                decoder.address()?;
            }
        }
        decoder.finish()?;
        bounds.validate_keys(reader, &first.unwrap(), &previous.unwrap())?;
        Ok(page)
    }
    fn at(&self, index: usize) -> Decoder<'a> {
        Decoder::new(&self.body[self.offsets[index] as usize..])
    }
    fn key(&self, index: usize) -> Result<KeyRef<'a>> {
        KeyRef::decode(&mut self.at(index))
    }
    // First key >= target for leaves; first key > target for branch child selection.
    fn position<R: PageRead + ?Sized>(&self, reader: &R, target: &[u8]) -> Result<usize> {
        let (mut low, mut high) = (0, self.header.count);
        while low < high {
            let middle = low + (high - low) / 2;
            let order = self.key(middle)?.compare(reader, target)?;
            if order == Ordering::Less
                || (order == Ordering::Equal && self.header.kind == codec::BRANCH)
            {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        Ok(low)
    }
}

pub(super) fn get<R: PageRead + ?Sized>(
    reader: &R,
    root: Address,
    target: &[u8],
    reserve_value: impl FnOnce(usize) -> Result<()>,
) -> Result<Option<Vec<u8>>> {
    let mut address = root;
    let mut bounds = Bounds::default();
    let mut expected = None;
    let mut ancestors = [None; MAX_DEPTH];
    for depth in 0..MAX_DEPTH {
        codec::address(address)?;
        if ancestors[..depth].contains(&Some(address)) {
            return Err(corrupt("tree depth limit or child-pointer cycle"));
        }
        ancestors[depth] = Some(address);
        let bytes = reader.read_verified_page(address)?;
        let page = Page::checked(reader, &bytes, &bounds)?;
        if expected.is_some_and(|level| level != page.header.level) {
            return Err(corrupt("child level does not follow parent"));
        }
        let index = page.position(reader, target)?;
        if page.header.kind == codec::LEAF {
            if index == page.header.count {
                return Ok(None);
            }
            let mut decoder = page.at(index);
            if KeyRef::decode(&mut decoder)?.compare(reader, target)? != Ordering::Equal {
                return Ok(None);
            }
            let value = ValueRef::decode(&mut decoder)?;
            let length = match value {
                ValueRef::Inline(bytes) => bytes.len(),
                ValueRef::External { length, .. } => length,
            };
            reserve_value(length)?;
            return Ok(Some(value.read(reader)?));
        }
        let index = index.saturating_sub(1);
        let mut decoder = page.at(index);
        let minimum = KeyRef::decode(&mut decoder)?.owned();
        address = decoder.address()?;
        let upper = if index + 1 < page.header.count {
            Some(page.key(index + 1)?.owned())
        } else {
            bounds.upper.take()
        };
        bounds = Bounds {
            minimum: Some(minimum),
            upper,
        };
        expected = Some(page.header.level - 1);
    }
    Err(corrupt("tree depth limit or child-pointer cycle"))
}
