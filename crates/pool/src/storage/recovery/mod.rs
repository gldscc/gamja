use super::{Finalization, ReconcileBatch, Storage, validation::decision_cursor};
use contracts::{BlobPort, MAX_DECISION_BATCH, MetadataPort};
use model::{Error, OperationDecision, Result};

impl<M: MetadataPort, B: BlobPort> Storage<M, B> {
    /// Deliver only the bounded pending notification queue; retained history is never scanned.
    /// Successfully delivered entries are acknowledged individually. Failure leaves remaining work.
    pub fn reconcile_outbox(&self, limit: usize) -> Result<ReconcileBatch> {
        if limit == 0 || limit > MAX_DECISION_BATCH {
            return Err(Error::InvalidArgument(
                "outbox batch must contain 1..=128 entries".into(),
            ));
        }
        let decisions = self.metadata.decision_outbox().scan_outbox(None, limit)?;
        if decisions.len() > limit {
            return Err(Error::Corruption(
                "metadata exceeded outbox batch limit".into(),
            ));
        }
        let mut previous = None;
        for decision in &decisions {
            let cursor = decision_cursor(decision)?;
            if matches!(decision, OperationDecision::Pending(_))
                || previous.is_some_and(|prev| cursor <= prev)
            {
                return Err(Error::Corruption(
                    "invalid terminal outbox order or state".into(),
                ));
            }
            previous = Some(cursor);
        }
        let mut batch = ReconcileBatch {
            next_cursor: None,
            scanned: decisions.len(),
            applied: 0,
        };
        for decision in decisions {
            let cursor = decision_cursor(&decision)?;
            self.finalize_decision(&decision)?;
            batch.applied += 1;
            batch.next_cursor = Some(cursor);
        }
        Ok(batch)
    }

    /// Acknowledge only after the blob port fully applied the decision (an abort has released
    /// every upload reference); any failure keeps the outbox entry as the replay continuation.
    fn finalize_decision(&self, decision: &OperationDecision) -> Result<()> {
        self.blob.apply_decision(decision)?;
        self.metadata.decision_outbox().acknowledge(decision)?;
        Ok(())
    }

    pub(crate) fn notify(&self, decision: &OperationDecision) -> Finalization {
        match self.finalize_decision(decision) {
            Ok(()) => Finalization::Applied,
            Err(error) => Finalization::Deferred(error),
        }
    }
}
