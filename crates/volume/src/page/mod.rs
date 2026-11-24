use crate::{Address, PAGE_BYTES, Result};

/// Immutable checksum/envelope-verified bytes, plus cached leaf structural verification
/// when all leaf keys are inline. Parent bounds and physical read identity remain caller checks.
#[derive(Clone, Copy)]
struct PageProof {
    header: crate::tree::codec::Header,
    inline_leaf_verified: bool,
}

fn verify_proof(bytes: &[u8; PAGE_BYTES]) -> Result<PageProof> {
    let header = crate::tree::codec::decode(bytes)?;
    let inline_leaf_verified = if header.kind == crate::tree::codec::LEAF {
        crate::tree::node::verify_leaf_structure(bytes, header)?
    } else {
        false
    };
    Ok(PageProof {
        header,
        inline_leaf_verified,
    })
}

#[derive(Clone)]
pub struct VerifiedPage {
    bytes: [u8; PAGE_BYTES],
    proof: PageProof,
}
impl VerifiedPage {
    pub fn new(bytes: [u8; PAGE_BYTES]) -> Result<Self> {
        let proof = verify_proof(&bytes)?;
        Ok(Self { bytes, proof })
    }
    pub fn bytes(&self) -> &[u8; PAGE_BYTES] {
        &self.bytes
    }
    pub(crate) fn header(&self) -> crate::tree::codec::Header {
        self.proof.header
    }
    pub(crate) fn inline_leaf_verified(&self) -> bool {
        self.proof.inline_leaf_verified
    }
}

/// The proof cannot be detached from, or supplied for different, mutable page bytes.
/// Verified cache hits read `OnceLock` completely lock-free; failed checksums never populate it.
pub(crate) struct MemoizedPage {
    bytes: [u8; PAGE_BYTES],
    proof: std::sync::OnceLock<PageProof>,
    /// Serializes only the cold first-time verification race when a raw page is upgraded
    /// to a verified proof; verified hits never touch this mutex.
    verify_gate: std::sync::Mutex<()>,
}
impl MemoizedPage {
    pub(crate) fn new(bytes: [u8; PAGE_BYTES]) -> Self {
        Self {
            bytes,
            proof: std::sync::OnceLock::new(),
            verify_gate: std::sync::Mutex::new(()),
        }
    }
    pub(crate) fn bytes(&self) -> &[u8; PAGE_BYTES] {
        &self.bytes
    }
    /// Lock-free inspection of an already-verified page header, if present.
    pub(crate) fn cached_header(&self) -> Option<crate::tree::codec::Header> {
        self.proof.get().map(|proof| proof.header)
    }
    pub(crate) fn verified(&self) -> Result<VerifiedPage> {
        if let Some(&proof) = self.proof.get() {
            return Ok(VerifiedPage {
                bytes: self.bytes,
                proof,
            });
        }
        let _guard = self
            .verify_gate
            .lock()
            .map_err(|_| crate::Error::Corruption("page proof lock poisoned".into()))?;
        let proof = if let Some(&proof) = self.proof.get() {
            proof
        } else {
            let proof = verify_proof(&self.bytes)?;
            let _ = self.proof.set(proof);
            proof
        };
        Ok(VerifiedPage {
            bytes: self.bytes,
            proof,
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
}
