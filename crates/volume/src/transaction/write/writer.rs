use crate::{
    Address, Error, PAGE_BYTES, Result,
    device::{Group, SnapshotReader},
    page::{PageRead, PageWrite},
};
/// A local CoW transaction exceeded its page budget and was rolled back.
/// `pages_needed` is the first rejected page count, a lower bound on the
/// complete write's requirement.
#[derive(Debug)]
pub struct AppendedPageBudgetExceeded {
    pub pages_needed: usize,
    pub limit: usize,
}

impl std::fmt::Display for AppendedPageBudgetExceeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "raw write batch needs at least {} appended pages (limit {})",
            self.pages_needed, self.limit
        )
    }
}

impl std::error::Error for AppendedPageBudgetExceeded {}

const APPENDED_BUDGET_EXHAUSTED: &str = "raw write batch exceeds appended-page budget";

impl AppendedPageBudgetExceeded {
    /// Identifies the existing error returned to callers that may already hold
    /// an approval. Its outcome is not safe for an automatic retry.
    pub fn is_legacy_error(error: &Error) -> bool {
        matches!(error, Error::ResourceExhausted(message) if message == APPENDED_BUDGET_EXHAUSTED)
    }

    pub fn from_error(error: &Error) -> Option<&Self> {
        match error {
            Error::Backend(cause) => cause.downcast_ref(),
            _ => None,
        }
    }

    pub fn into_resource_exhausted(error: Error) -> Error {
        if Self::from_error(&error).is_some() {
            appended_budget_exhausted()
        } else {
            error
        }
    }
}

pub(super) fn appended_budget_exhausted() -> Error {
    Error::resource_exhausted(APPENDED_BUDGET_EXHAUSTED)
}

pub(super) struct Writer<'a> {
    pub group: &'a mut Group,
    pub committed: SnapshotReader,
    pub inner: &'a super::super::Inner,
    pub appended: &'a mut usize,
    pub limit: usize,
}
impl PageRead for Writer<'_> {
    fn read_page(&self, address: Address) -> Result<[u8; PAGE_BYTES]> {
        if self.committed.committed_page_candidate(address)? {
            self.inner
                .cache
                .read(&self.committed, &self.inner.budget, address)
        } else {
            // New pages can be read during root collapse/key comparison, but remain unACKed.
            self.group.read_page(address)
        }
    }
    fn read_verified_page(&self, address: Address) -> Result<crate::page::VerifiedPage> {
        if self.committed.committed_page_candidate(address)? {
            self.inner
                .cache
                .read_verified(&self.committed, &self.inner.budget, address)
        } else {
            self.group.read_verified_page(address)
        }
    }
}
impl PageWrite for Writer<'_> {
    fn append_page(&mut self, page: &[u8; PAGE_BYTES]) -> Result<Address> {
        let pages_needed = *self.appended / PAGE_BYTES + 1;
        count_append(self.appended, PAGE_BYTES, self.limit, || {
            Error::backend(AppendedPageBudgetExceeded {
                pages_needed,
                limit: self.limit / PAGE_BYTES,
            })
        })?;
        self.group.append_page(page)
    }
}
pub(super) fn count_append(
    current: &mut usize,
    bytes: usize,
    limit: usize,
    rejected: impl FnOnce() -> Error,
) -> Result<()> {
    let next = current
        .checked_add(bytes)
        .filter(|bytes| *bytes <= limit)
        .ok_or_else(rejected)?;
    *current = next;
    Ok(())
}
