use super::{
    BulkBuilder, BulkEstimate, Tree,
    node::{Entry, Key, Value},
    overflow,
};
use crate::{
    Address, PAGE_BYTES, Result,
    page::{PageRead, PageWrite},
};

struct CopyPages {
    key: usize,
    value: usize,
}

impl CopyPages {
    fn for_entry<R: PageRead + ?Sized>(reader: &R, entry: &Entry, extent: Address) -> Result<Self> {
        let within = |page: Address| {
            page.device == extent.device
                && page.segment == extent.segment
                && page.generation == extent.generation
        };
        let mut key = 0;
        if let Key::External { length, .. } = &entry.key {
            entry.key.visit(reader, &mut |page| {
                if within(page) {
                    key = length.div_ceil(overflow::DATA);
                }
                Ok(())
            })?;
        }
        let mut value = 0;
        match &entry.value {
            Value::Packed { page, .. } => value = usize::from(within(*page)),
            Value::External { length, .. } => entry.value.visit(reader, &mut |page| {
                if within(page) {
                    value = length.div_ceil(overflow::DATA);
                }
                Ok(())
            })?,
            Value::Inline(_) => {}
        }
        Ok(Self { key, value })
    }

    fn copy<R: PageRead + ?Sized, W: PageWrite + ?Sized>(
        self,
        reader: &R,
        writer: &mut W,
        mut entry: Entry,
    ) -> Result<Entry> {
        if self.key != 0 {
            entry.key = Key::create(writer, &entry.key.read(reader)?)?;
        }
        if self.value != 0 {
            entry.value = entry.value.copy_overflow(reader, writer)?;
        }
        Ok(entry)
    }
}

impl Tree {
    /// Bounds for a full rewrite and a rewrite relocating only the selected extent, respectively.
    pub fn rewrite_page_bounds<R: PageRead + ?Sized>(
        &self,
        reader: &R,
        extent: Address,
    ) -> Result<(u64, u64)> {
        let mut full = BulkEstimate::default();
        let mut partial = BulkEstimate::default();
        let mut entries = self.cursor(None)?;
        while let Some(entry) = entries.next_entry(reader)? {
            let key_len = match &entry.key {
                Key::Inline(bytes) => bytes.len(),
                Key::External { length, .. } => *length,
            };
            let value_len = match &entry.value {
                Value::Inline(bytes) => bytes.len(),
                Value::External { length, .. } => *length,
                Value::Packed { .. } => PAGE_BYTES,
            };
            full.add(key_len, value_len)?;
            let copies = CopyPages::for_entry(reader, &entry, extent)?;
            partial.add_encoded(entry.size(), copies.key + copies.value)?;
        }
        Ok((full.pages_upper_bound()?, partial.pages_upper_bound()?))
    }

    /// Rewrite all tree nodes, substituting only overflow chains touching the retiring extent.
    /// The existing graph must already be validated and both sides share an address space.
    /// Publish before retiring the old root.
    pub fn rewrite_extent<R: PageRead + ?Sized, W: PageWrite + ?Sized>(
        &self,
        reader: &R,
        writer: &mut W,
        extent: Address,
    ) -> Result<Self> {
        let mut entries = self.cursor(None)?;
        let mut builder = BulkBuilder::new();
        while let Some(entry) = entries.next_entry(reader)? {
            let copies = CopyPages::for_entry(reader, &entry, extent)?;
            let entry = copies.copy(reader, writer, entry)?;
            builder.push_entry(writer, entry)?;
        }
        builder.finish(writer)
    }
}
