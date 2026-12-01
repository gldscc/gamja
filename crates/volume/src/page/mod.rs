use std::sync::Arc;

use crate::{Address, PAGE_BYTES, Result};

/// Immutable checksum/envelope-verified bytes, plus cached leaf/branch structural verification
/// when keys are inline. Parent bounds and physical read identity remain caller checks.
#[derive(Clone)]
struct PageProof {
    header: crate::tree::codec::Header,
    inline_leaf_verified: bool,
    branch: Option<Arc<crate::tree::node::BranchDirectory>>,
}

fn verify_proof(bytes: &[u8; PAGE_BYTES]) -> Result<PageProof> {
    let header = crate::tree::codec::decode(bytes)?;
    let (inline_leaf_verified, branch) = match header.kind {
        crate::tree::codec::LEAF => (
            crate::tree::node::verify_leaf_structure(bytes, header)?,
            None,
        ),
        crate::tree::codec::BRANCH => (
            false,
            Some(Arc::new(crate::tree::node::verify_branch_structure(
                bytes, header,
            )?)),
        ),
        _ => (false, None),
    };
    Ok(PageProof {
        header,
        inline_leaf_verified,
        branch,
    })
}

#[derive(Clone)]
enum VerifiedRepr {
    Owned {
        bytes: Box<[u8; PAGE_BYTES]>,
        proof: PageProof,
    },
    Shared {
        page: Arc<MemoizedPage>,
        proof: PageProof,
    },
}

#[derive(Clone)]
pub struct VerifiedPage {
    repr: VerifiedRepr,
}
impl VerifiedPage {
    pub fn new(bytes: [u8; PAGE_BYTES]) -> Result<Self> {
        let proof = verify_proof(&bytes)?;
        Ok(Self {
            repr: VerifiedRepr::Owned {
                bytes: Box::new(bytes),
                proof,
            },
        })
    }
    pub fn bytes(&self) -> &[u8; PAGE_BYTES] {
        match &self.repr {
            VerifiedRepr::Owned { bytes, .. } => bytes,
            VerifiedRepr::Shared { page, .. } => page.bytes(),
        }
    }
    fn proof(&self) -> &PageProof {
        match &self.repr {
            VerifiedRepr::Owned { proof, .. } | VerifiedRepr::Shared { proof, .. } => proof,
        }
    }
    pub(crate) fn header(&self) -> crate::tree::codec::Header {
        self.proof().header
    }
    pub(crate) fn inline_leaf_verified(&self) -> bool {
        self.proof().inline_leaf_verified
    }
    pub(crate) fn branch_directory(&self) -> Option<&crate::tree::node::BranchDirectory> {
        self.proof().branch.as_deref()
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
    fn ensure_proof(&self) -> Result<&PageProof> {
        if let Some(proof) = self.proof.get() {
            return Ok(proof);
        }
        let _guard = self
            .verify_gate
            .lock()
            .map_err(|_| crate::Error::Corruption("page proof lock poisoned".into()))?;
        if let Some(proof) = self.proof.get() {
            return Ok(proof);
        }
        let proof = verify_proof(&self.bytes)?;
        let _ = self.proof.set(proof);
        self.proof
            .get()
            .ok_or_else(|| crate::Error::Corruption("missing memoized page proof".into()))
    }
    pub(crate) fn verified_arc(this: &Arc<Self>) -> Result<VerifiedPage> {
        let proof = this.ensure_proof()?.clone();
        Ok(VerifiedPage {
            repr: VerifiedRepr::Shared {
                page: Arc::clone(this),
                proof,
            },
        })
    }
}

/// Read-only access to fixed-size (`PAGE_BYTES`) copy-on-write storage pages by [`Address`].
///
/// Implementations verify page integrity before returning a [`VerifiedPage`] and surface
/// checksum or framing mismatches as [`crate::Error::Corruption`].
pub trait PageRead {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]>;
    fn read_verified_page(&self, address: Address) -> Result<VerifiedPage> {
        VerifiedPage::new(self.read_page(address)?)
    }
}
/// Append-only copy-on-write page allocator extending [`PageRead`].
///
/// New pages are written to fresh [`Address`] slots without mutating any page reachable
/// from a committed root, preserving crash-safe snapshot isolation.
pub trait PageWrite: PageRead {
    /// Append a new immutable page; never overwrite a page reachable by a committed root.
    fn append_page(&mut self, page: &[u8; PAGE_BYTES]) -> Result<Address>;
}
