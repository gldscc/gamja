use super::{
    MAX_DEPTH, MAX_VALUE_BYTES, Tree,
    codec::{self, Header},
    node::{Child, Entry, Key, Node, Value},
    validate_key,
};
use crate::{Error, Result, page::PageWrite};

#[derive(Default)]
struct Layer {
    payload: Vec<u8>,
    count: usize,
    min: Option<Key>,
}
/// Incremental sorted bulk construction. Retains only bounded leaf/height buffers.
/// Pages are uncommitted until the caller publishes the returned tree root.
pub struct BulkBuilder {
    leaf: Vec<Entry>,
    leaf_bytes: usize,
    layers: Vec<Layer>,
    previous: Option<Vec<u8>>,
    failed: bool,
}
impl BulkBuilder {
    pub fn new() -> Self {
        Self {
            leaf: Vec::new(),
            leaf_bytes: 0,
            layers: Vec::new(),
            previous: None,
            failed: false,
        }
    }
    pub fn push<W: PageWrite + ?Sized>(
        &mut self,
        writer: &mut W,
        key: &[u8],
        value: &[u8],
    ) -> Result<()> {
        if self.failed {
            return Err(crate::Error::Conflict(
                "failed bulk builder cannot continue".into(),
            ));
        }
        let result = self.push_checked(writer, key, value);
        self.failed |= result.is_err();
        result
    }
    fn push_checked<W: PageWrite + ?Sized>(
        &mut self,
        writer: &mut W,
        key: &[u8],
        value: &[u8],
    ) -> Result<()> {
        validate_key(key)?;
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::InvalidArgument(
                "tree value exceeds 65536 bytes".into(),
            ));
        }
        if self
            .previous
            .as_ref()
            .is_some_and(|last| last.as_slice() >= key)
        {
            return Err(Error::InvalidArgument(
                "bulk keys must be strictly increasing".into(),
            ));
        }
        let entry = Entry {
            key: Key::create(writer, key)?,
            value: Value::create(writer, value)?,
        };
        self.push_entry(writer, entry)?;
        let previous = self.previous.get_or_insert_with(Vec::new);
        previous.clear();
        previous.extend_from_slice(key);
        Ok(())
    }
    /// Entries from a checked forward cursor already have strictly increasing keys.
    pub(super) fn push_entry<W: PageWrite + ?Sized>(
        &mut self,
        writer: &mut W,
        entry: Entry,
    ) -> Result<()> {
        let size = entry.size();
        if !self.leaf.is_empty()
            && codec::leaf_encoded_bytes(self.leaf.len() + 1, self.leaf_bytes + size)
                > codec::BODY_BYTES
        {
            self.flush_leaf(writer)?;
        }
        self.leaf_bytes += size;
        self.leaf.push(entry);
        Ok(())
    }
    fn flush_leaf<W: PageWrite + ?Sized>(&mut self, writer: &mut W) -> Result<()> {
        if self.leaf.is_empty() {
            return Ok(());
        }
        let entries = std::mem::take(&mut self.leaf);
        self.leaf_bytes = 0;
        let child = Node::Leaf(entries).write(writer)?;
        self.push_child(writer, 0, child)
    }
    fn push_child<W: PageWrite + ?Sized>(
        &mut self,
        writer: &mut W,
        level: usize,
        child: Child,
    ) -> Result<()> {
        if level >= MAX_DEPTH {
            return Err(Error::ResourceExhausted(
                "bulk tree depth limit reached".into(),
            ));
        }
        if self.layers.len() <= level {
            self.layers.resize_with(level + 1, Layer::default)
        }
        if self.layers[level].payload.len() + child.size() > codec::BODY_BYTES
            && self.layers[level].count != 0
        {
            let parent = self.flush_layer(writer, level)?;
            self.push_child(writer, level + 1, parent)?;
        }
        let layer = &mut self.layers[level];
        if layer.count == 0 {
            layer.min = Some(child.min.clone());
        }
        child.min.encode(&mut layer.payload)?;
        layer.payload.extend_from_slice(&child.address.encode());
        layer.count += 1;
        Ok(())
    }
    fn flush_layer<W: PageWrite + ?Sized>(
        &mut self,
        writer: &mut W,
        level: usize,
    ) -> Result<Child> {
        let layer = &mut self.layers[level];
        let min = layer
            .min
            .take()
            .ok_or_else(|| Error::corruption("empty bulk layer"))?;
        let level = u8::try_from(level + 1)
            .ok()
            .filter(|n| usize::from(*n) < MAX_DEPTH)
            .ok_or_else(|| Error::ResourceExhausted("bulk tree depth limit reached".into()))?;
        let page = codec::encode(
            Header {
                kind: codec::BRANCH,
                level,
                count: layer.count,
                used: layer.payload.len(),
            },
            &layer.payload,
        )?;
        let address = writer.append_page(&page)?;
        codec::address(address)?;
        layer.payload.clear();
        layer.count = 0;
        Ok(Child {
            min,
            address,
            level,
        })
    }
    pub fn finish<W: PageWrite + ?Sized>(mut self, writer: &mut W) -> Result<Tree> {
        if self.failed {
            return Err(crate::Error::Conflict(
                "failed bulk builder cannot finish".into(),
            ));
        }
        self.flush_leaf(writer)?;
        loop {
            let Some(level) = self.layers.iter().position(|layer| layer.count != 0) else {
                return Ok(Tree::empty());
            };
            if self.layers[level].count == 1
                && self
                    .layers
                    .iter()
                    .skip(level + 1)
                    .all(|layer| layer.count == 0)
            {
                let layer = &self.layers[level];
                let mut d = codec::Decoder::new(&layer.payload);
                // One child descriptor is already encoded; use its trailing fixed-width address.
                let offset = layer.payload.len() - crate::Address::ENCODED_BYTES;
                d.take(offset)?;
                let address = d.address()?;
                d.finish()?;
                return Ok(Tree::new(Some(address)));
            }
            let child = self.flush_layer(writer, level)?;
            self.push_child(writer, level + 1, child)?;
        }
    }
}

impl Default for BulkBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl Tree {
    /// Strictly sorted input; bounded buffers per height, O(N) page writes, no complete iterator collect.
    pub fn bulk_load<W: PageWrite + ?Sized>(
        writer: &mut W,
        entries: impl IntoIterator<Item = Result<(Vec<u8>, Vec<u8>)>>,
    ) -> Result<Self> {
        let mut builder = BulkBuilder::new();
        for entry in entries {
            let (key, value) = entry?;
            builder.push(writer, &key, &value)?;
        }
        builder.finish(writer)
    }
    /// Compact a snapshot into newly appended pages without borrowing the reader across writes.
    pub fn rewrite<W: PageWrite + ?Sized>(&self, writer: &mut W) -> Result<Self> {
        let mut builder = BulkBuilder::new();
        let mut cursor = self.cursor(None)?;
        while let Some((key, value)) = cursor.next(writer)? {
            builder.push(writer, &key, &value)?;
        }
        builder.finish(writer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Address, PAGE_BYTES, page::PageRead};

    struct RejectAppends;

    impl PageRead for RejectAppends {
        fn read_page(&self, _: Address) -> Result<[u8; PAGE_BYTES]> {
            panic!("bulk push must not read pages");
        }
    }

    impl PageWrite for RejectAppends {
        fn append_page(&mut self, _: &[u8; PAGE_BYTES]) -> Result<Address> {
            Err(Error::Io(std::io::Error::other("test append failure")))
        }
    }

    #[test]
    fn sorted_pushes_reuse_previous_key_buffer() -> Result<()> {
        let mut builder = BulkBuilder::new();
        let mut writer = RejectAppends;
        builder.push(&mut writer, b"", b"")?;
        builder.push(&mut writer, b"a", b"")?;
        builder.push(&mut writer, b"before", b"")?;
        let previous = builder.previous.as_ref().unwrap();
        let pointer = previous.as_ptr();
        let capacity = previous.capacity();

        for key in [b"c".as_slice(), b"during", b"end"] {
            builder.push(&mut writer, key, b"")?;
            let previous = builder.previous.as_ref().unwrap();
            assert_eq!(previous, key);
            assert_eq!(previous.as_ptr(), pointer);
            assert_eq!(previous.capacity(), capacity);
        }
        Ok(())
    }

    #[test]
    fn order_rejection_preserves_previous_key_and_poisons_builder() -> Result<()> {
        for (previous, rejected) in [(b"".as_slice(), b"".as_slice()), (b"b", b"a")] {
            let mut builder = BulkBuilder::new();
            let mut writer = RejectAppends;
            builder.push(&mut writer, previous, b"")?;
            assert!(matches!(
                builder.push(&mut writer, rejected, b""),
                Err(Error::InvalidArgument(_))
            ));
            assert_eq!(builder.previous.as_deref(), Some(previous));
            assert!(matches!(
                builder.push(&mut writer, b"z", b""),
                Err(Error::Conflict(_))
            ));
            assert!(matches!(
                builder.finish(&mut writer),
                Err(Error::Conflict(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn leaf_append_failure_preserves_previous_key() -> Result<()> {
        let mut builder = BulkBuilder::new();
        let mut writer = RejectAppends;
        let value = [0; super::super::WISK_KEY_INLINE_MAX_BYTES];
        // Inline entries eventually fill a leaf, forcing a page append during push.
        builder.push(&mut writer, &[0], &value)?;
        for key in 1..=u8::MAX {
            match builder.push(&mut writer, &[key], &value) {
                Ok(()) => {}
                Err(Error::Io(_)) => {
                    assert_eq!(builder.previous.as_deref(), Some([key - 1].as_slice()));
                    assert!(matches!(
                        builder.finish(&mut writer),
                        Err(Error::Conflict(_))
                    ));
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        }
        panic!("inline entries did not fill the leaf");
    }
}
