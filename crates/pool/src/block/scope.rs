//! Cache a decoded block fence against the exact immutable Store root that supplied it.
use super::{Access, NativeBlockShard, Scope, State, VolumeId};
use model::{Error, Result};
use std::sync::Mutex;

#[derive(Default)]
pub(super) struct ScopeCache {
    entry: Mutex<Option<Entry>>,
}

#[derive(Clone, Copy)]
struct Entry {
    generation: u64,
    volume: VolumeId,
    state: State,
}

impl NativeBlockShard {
    /// Both journal adapters hold their request gate across this check and the I/O.
    pub(super) fn checked_journal_scope(&self, access: Access) -> Result<(Scope, u64)> {
        let scope = self.access_scope(access)?;
        let cached = *self.scope_cache.entry.lock().map_err(|_| poisoned())?;
        let read = match cached.filter(|entry| entry.volume == access.volume) {
            Some(entry) => self
                .store
                .get_if_published_generation_changed(scope.key(), entry.generation)?,
            None => {
                let view = self.store.snapshot()?;
                Some((view.generation(), view.get(scope.key())?))
            }
        };
        let state = match read {
            None => {
                cached
                    .ok_or_else(|| Error::Corruption("missing cached block scope".into()))?
                    .state
            }
            Some((generation, value)) => {
                let state = self.load_state(value)?;
                let mut cache = self.scope_cache.entry.lock().map_err(|_| poisoned())?;
                // A concurrent reader can still finish on an older immutable root.
                if cache.is_none_or(|entry| entry.generation <= generation) {
                    *cache = Some(Entry {
                        generation,
                        volume: access.volume,
                        state,
                    });
                }
                state
            }
        };
        state.check_access(access)?;
        Ok((scope, state.bytes))
    }
}

fn poisoned() -> Error {
    Error::Corruption("block journal scope cache poisoned".into())
}
