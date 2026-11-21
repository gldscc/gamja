use crate::{Address, PAGE_BYTES, Result};

/// Immutable checksum/envelope-verified bytes, not a parsed node or an address authorization.
/// Node fields, ordering, parent bounds and physical read identity remain caller checks.
#[derive(Clone)]
pub struct VerifiedPage {
    bytes: [u8; PAGE_BYTES],
    header: crate::tree::codec::Header,
}
impl VerifiedPage {
    pub fn new(bytes: [u8; PAGE_BYTES]) -> Result<Self> {
        let header = crate::tree::codec::decode(&bytes)?;
        Ok(Self { bytes, header })
    }
    pub fn bytes(&self) -> &[u8; PAGE_BYTES] {
        &self.bytes
    }
    pub(crate) fn header(&self) -> crate::tree::codec::Header {
        self.header
    }
}

/// The proof cannot be detached from, or supplied for different, mutable page bytes.
pub(crate) struct MemoizedPage {
    bytes: [u8; PAGE_BYTES],
    header: std::sync::Mutex<Option<crate::tree::codec::Header>>,
}
impl MemoizedPage {
    pub(crate) fn new(bytes: [u8; PAGE_BYTES]) -> Self {
        Self {
            bytes,
            header: std::sync::Mutex::new(None),
        }
    }
    pub(crate) fn bytes(&self) -> &[u8; PAGE_BYTES] {
        &self.bytes
    }
    pub(crate) fn verified(&self) -> Result<VerifiedPage> {
        let mut proof = self
            .header
            .lock()
            .map_err(|_| crate::Error::Corruption("page proof lock poisoned".into()))?;
        let header = if let Some(header) = *proof {
            header
        } else {
            let header = crate::tree::codec::decode(&self.bytes)?;
            *proof = Some(header);
            header
        };
        Ok(VerifiedPage {
            bytes: self.bytes,
            header,
        })
    }
}

pub trait PageRead {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]>;
    fn read_verified_page(&self, address: Address) -> Result<VerifiedPage> {
        VerifiedPage::new(self.read_page(address)?)
    }
}
pub trait PageWrite: PageRead {
    /// Append a new immutable page; never overwrite a page reachable by a committed root.
    fn append_page(&mut self, page: &[u8; PAGE_BYTES]) -> Result<Address>;

    fn packed_tree_pages(&self) -> bool {
        false
    }
}
