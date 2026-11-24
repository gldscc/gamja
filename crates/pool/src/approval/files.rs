//! `Weak<Runtime>`-backed `FilesApproval` bridge attached automatically by `Pool::filesystem`.
use super::runtime::{Action, Outcome, Runtime};
use crate::files_approval;
use bytes::Bytes;
use filesystem::{
    ApprovedView, ApprovedWriteCheck, ApprovedWriteOutcome, CowBarrierScope, FilesApproval,
    model::Result as FsResult,
};
use model::{DatasetId, Error, Result};
use std::sync::{Arc, Weak};

pub(super) fn install_files_approval(runtime: &Arc<Runtime>) -> Result<()> {
    let weak = Arc::downgrade(runtime);
    runtime
        .bound
        .pool
        .set_files_approval_factory(Arc::new(move |dataset| {
            Arc::new(RuntimeFilesApproval {
                runtime: weak.clone(),
                dataset,
            })
        }))
}

struct RuntimeFilesApproval {
    runtime: Weak<Runtime>,
    dataset: DatasetId,
}

impl RuntimeFilesApproval {
    fn upgrade(&self) -> Result<Arc<Runtime>> {
        self.runtime.upgrade().ok_or_else(|| {
            Error::OutcomeUnknown("shared approval runtime is closed; reopen the Pool".into())
        })
    }
}

impl FilesApproval for RuntimeFilesApproval {
    fn require_healthy(&self) -> Result<()> {
        self.upgrade()?.require_healthy()
    }

    fn capture_inode(&self, inode: u64) -> Result<(kv::Snapshot, Option<ApprovedView>)> {
        let runtime = self.upgrade()?;
        runtime.require_healthy()?;
        runtime.bound.shared.files.capture(self.dataset, inode)
    }

    fn capture_dataset(&self) -> Result<(kv::Snapshot, Option<ApprovedView>)> {
        let runtime = self.upgrade()?;
        runtime.require_healthy()?;
        runtime.bound.shared.files.capture_dataset(self.dataset)
    }

    fn pending_dataset_count(&self) -> Result<(kv::Snapshot, u64)> {
        let runtime = self.upgrade()?;
        runtime.require_healthy()?;
        runtime
            .bound
            .shared
            .files
            .pending_dataset_count(self.dataset)
    }

    fn write_approved(
        &self,
        inode: u64,
        offset: u64,
        body: &[u8],
        check: ApprovedWriteCheck,
    ) -> FsResult<ApprovedWriteOutcome> {
        let runtime = self.upgrade().map_err(filesystem::model::Error::Storage)?;
        runtime
            .require_healthy()
            .map_err(filesystem::model::Error::Storage)?;
        let request = files_approval::Request::new(self.dataset, inode, offset, body.len())
            .map_err(files_approval::unbox_file_error)?;
        let pending = runtime
            .admit(request.footprint(), None, body.len())
            .map_err(files_approval::unbox_file_error)?;
        let files = runtime
            .bound
            .pool
            .filesystem(self.dataset, false)
            .map_err(files_approval::unbox_file_error)?;
        let mutation = request
            .prepare(Bytes::copy_from_slice(body))
            .map_err(files_approval::unbox_file_error)?;
        let completion = pending
            .submit(Action::Files(files, Box::new(mutation), check, true), 0)
            .map_err(files_approval::unbox_file_error)?;
        match completion.blocking_wait_raw() {
            Ok(Outcome::Complete) => Ok(ApprovedWriteOutcome::Written(body.len())),
            Ok(Outcome::Object(_)) => Err(filesystem::model::Error::Storage(Error::Corruption(
                "unexpected S3 response for Files write".into(),
            ))),
            Err(Error::Backend(inner)) if inner.is::<files_approval::ApprovedWriteFallback>() => {
                Ok(ApprovedWriteOutcome::FallbackCow)
            }
            Err(error) => Err(files_approval::unbox_file_error(error)),
        }
    }

    fn commit_approved(&self, inode: u64, offset: u64, count: u32) -> FsResult<()> {
        let runtime = self.upgrade().map_err(filesystem::model::Error::Storage)?;
        runtime
            .require_healthy()
            .map_err(filesystem::model::Error::Storage)?;
        runtime
            .commit_file(self.dataset, inode, offset, count)
            .map_err(files_approval::unbox_file_error)?
            .blocking_wait()
            .map_err(files_approval::unbox_file_error)
    }

    fn barrier_cow(
        &self,
        scope: CowBarrierScope,
        run: &mut dyn FnMut() -> FsResult<()>,
    ) -> FsResult<()> {
        let runtime = self.upgrade().map_err(filesystem::model::Error::Storage)?;
        runtime
            .require_healthy()
            .map_err(filesystem::model::Error::Storage)?;
        let footprint = match scope {
            CowBarrierScope::Inode(inode) => files_approval::inode_cow_barrier(self.dataset, inode)
                .map_err(filesystem::model::Error::Storage)?,
            CowBarrierScope::Dataset => files_approval::dataset_cow_barrier(self.dataset),
        };
        let _barrier = runtime
            .enter_barrier(footprint)
            .map_err(filesystem::model::Error::Storage)?;
        runtime
            .settle_pending(|| match scope {
                CowBarrierScope::Inode(inode) => runtime
                    .bound
                    .shared
                    .files
                    .has_pending_inode(self.dataset, inode),
                CowBarrierScope::Dataset => {
                    runtime.bound.shared.files.has_pending_dataset(self.dataset)
                }
            })
            .map_err(filesystem::model::Error::Storage)?;
        run()
    }
}
