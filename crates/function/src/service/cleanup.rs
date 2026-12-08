//! Bounded retries of durable code reclamation intents across gateway restarts.

use super::FunctionService;
use crate::{
    FunctionResult,
    ports::{CleanupIntent, CodeBundleStore, FunctionMetadataStore, FunctionRuntime},
};

const CLEANUP_PAGE_SIZE: usize = 16;

impl<M, C, R> FunctionService<M, C, R>
where
    M: FunctionMetadataStore,
    C: CodeBundleStore,
    R: FunctionRuntime,
{
    /// Process one bounded page. Failed entries stay eligible on the next full pass.
    pub async fn reconcile_pending_cleanups(&self) -> FunctionResult<()> {
        let mut cursor = self.cleanup_cursor.lock().await;
        let page = self
            .metadata
            .list_pending_cleanups(cursor.as_deref(), CLEANUP_PAGE_SIZE)
            .await?;
        *cursor = if page.has_more {
            page.items.last().map(|intent| intent.id.clone())
        } else {
            None
        };
        let mut result = Ok(());
        for intent in page.items {
            if let Err(error) = self.finish_cleanup(&intent).await {
                result = Err(error);
            }
        }
        result
    }

    pub(super) async fn try_cleanup(&self, intent: &CleanupIntent) {
        if let Err(error) = self.finish_cleanup(intent).await {
            model::log::warn(
                "function",
                "code cleanup deferred",
                &[model::log::Field::str("error", error.detail())],
            );
        }
    }

    async fn finish_cleanup(&self, intent: &CleanupIntent) -> FunctionResult<()> {
        // The coordinator can make the intent visible before the other participants.
        if !self.metadata.cleanup_ready(intent).await? {
            return Ok(());
        }
        self.bundles
            .delete_bundles(&intent.deleted_blob_keys)
            .await?;
        self.metadata.ack_cleanup(&intent.id).await
    }
}
