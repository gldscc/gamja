//! Test-only two-cut projection with independent visible and certified frontiers.
use super::*;

#[derive(Clone, Copy)]
enum Projection {
    Derive,
    Certify,
}

impl Shard {
    pub(crate) fn derive_prefix(
        &self,
        first: ApprovedExtent,
        last: ApprovedExtent,
        materialize: impl FnOnce(&mut Transaction<'_>) -> Result<()>,
    ) -> Result<u64> {
        self.project_replayable_prefix(first, last, Projection::Derive, materialize)
    }

    pub(crate) fn certify_derived_prefix(
        &self,
        first: ApprovedExtent,
        last: ApprovedExtent,
        materialize: impl FnOnce(&mut Transaction<'_>) -> Result<()>,
    ) -> Result<u64> {
        self.project_replayable_prefix(first, last, Projection::Certify, materialize)
    }

    fn project_replayable_prefix(
        &self,
        first: ApprovedExtent,
        last: ApprovedExtent,
        projection: Projection,
        materialize: impl FnOnce(&mut Transaction<'_>) -> Result<()>,
    ) -> Result<u64> {
        let _checkpoint = self
            .checkpointer
            .lock()
            .map_err(|_| corrupt("checkpointer poisoned"))?;
        let (start, committed) = {
            let state = self.state()?;
            let start = match (projection, state.derived) {
                (Projection::Derive, None) => state.checkpointed,
                (Projection::Certify, Some(visible)) => visible,
                _ => {
                    return Err(Error::Conflict(
                        "unexpected derived checkpoint state".into(),
                    ));
                }
            };
            (start, state.committed)
        };
        let cursor = self.validate_prefix(start, committed, first, last)?;
        let mut tx = self.store.begin_replayable_write()?;
        materialize(&mut tx)?;
        self.stage_checkpoint_cursor(&mut tx, start, cursor)?;
        let generation = match projection {
            Projection::Derive => tx.derive_replayable(),
            Projection::Certify => tx.commit(),
        }
        .inspect_err(|error| {
            if self.store.is_fenced() || matches!(error, Error::OutcomeUnknown(_)) {
                self.fenced.store(true, Ordering::Release);
            }
        })?;
        let mut state = self.state()?;
        match projection {
            Projection::Derive => state.derived = Some(cursor),
            Projection::Certify => {
                state.checkpointed = cursor;
                state.derived = None;
            }
        }
        Ok(generation)
    }

    pub(crate) fn projection_frontiers(&self) -> Result<(u64, u64)> {
        let state = self.state()?;
        Ok((
            state.derived.unwrap_or(state.checkpointed).sequence,
            state.checkpointed.sequence,
        ))
    }
}
