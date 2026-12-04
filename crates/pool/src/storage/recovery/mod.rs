use super::{Finalization, ReconcileBatch, Storage, validation::decision_cursor};
use contracts::{BlobPort, MAX_DECISION_BATCH, MetadataPort};
use model::{Error, OperationCursor, OperationDecision, Result};

impl<M: MetadataPort, B: BlobPort> Storage<M, B> {
    /// Replay one bounded page. Pending operations are preserved indefinitely.
    ///
    /// On a notification failure no progress is returned: retry the same cursor. Calls
    /// already applied earlier in that page are safe to repeat. A new scan from None is
    /// necessary to discover operations inserted before a previous scan's cursor.
    pub fn reconcile(
        &self,
        after: Option<OperationCursor>,
        limit: usize,
    ) -> Result<ReconcileBatch> {
        if limit == 0 || limit > MAX_DECISION_BATCH {
            return Err(Error::InvalidArgument(
                "decision batch must contain 1..=128 entries".into(),
            ));
        }
        let decisions = self.metadata.scan_decisions(after, limit)?;
        if decisions.len() > limit {
            return Err(Error::Corruption(
                "metadata exceeded decision batch limit".into(),
            ));
        }
        let mut batch = ReconcileBatch {
            next_cursor: None,
            scanned: decisions.len(),
            applied: 0,
            pending: 0,
        };
        let mut previous = after;
        for decision in decisions {
            let cursor = decision_cursor(&decision)?;
            if previous.is_some_and(|previous| cursor <= previous) {
                return Err(Error::Corruption(
                    "metadata returned unordered decision scan".into(),
                ));
            }
            match &decision {
                OperationDecision::Pending(_) => batch.pending += 1,
                OperationDecision::Committed(_) | OperationDecision::Aborted(_) => {
                    self.finalize_decision(&decision)?;
                    batch.applied += 1;
                }
            }
            previous = Some(cursor);
            batch.next_cursor = Some(cursor);
        }
        Ok(batch)
    }

    /// Deliver only the bounded pending notification queue; retained history is never scanned.
    /// Successfully delivered entries are acknowledged individually. Failure leaves remaining work.
    pub fn reconcile_outbox(&self, limit: usize) -> Result<ReconcileBatch> {
        if limit == 0 || limit > MAX_DECISION_BATCH {
            return Err(Error::InvalidArgument(
                "outbox batch must contain 1..=128 entries".into(),
            ));
        }
        let outbox = self
            .metadata
            .decision_outbox()
            .ok_or(Error::InvalidArgument(
                "durable decision outbox unavailable; offline migration required".into(),
            ))?;
        let decisions = outbox.scan_outbox(None, limit)?;
        if decisions.len() > limit {
            return Err(Error::Corruption(
                "metadata exceeded outbox batch limit".into(),
            ));
        }
        let mut batch = ReconcileBatch {
            next_cursor: None,
            scanned: decisions.len(),
            applied: 0,
            pending: 0,
        };
        for decision in decisions {
            let cursor = decision_cursor(&decision)?;
            if matches!(decision, OperationDecision::Pending(_))
                || batch.next_cursor.is_some_and(|previous| cursor <= previous)
            {
                return Err(Error::Corruption(
                    "invalid terminal outbox order or state".into(),
                ));
            }
            self.finalize_decision(&decision)?;
            batch.applied += 1;
            batch.next_cursor = Some(cursor);
        }
        Ok(batch)
    }
    fn finalize_decision(&self, decision: &OperationDecision) -> Result<()> {
        self.blob.apply_decision(decision)?;
        if let Some(outbox) = self.metadata.decision_outbox() {
            outbox.acknowledge(decision)?;
        }
        Ok(())
    }
    pub(crate) fn notify(&self, decision: &OperationDecision) -> Finalization {
        match self.finalize_decision(decision) {
            Ok(()) => Finalization::Applied,
            Err(error) => Finalization::Deferred(error),
        }
    }
}
