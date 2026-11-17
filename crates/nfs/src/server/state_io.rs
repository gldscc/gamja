//! Keep confirmed WRITE client states alive while only the state mutex is released.
//! The caller retains replay serialization and request admission through publication/replies.
use super::Shared;
use crate::{state::State, wire::StateId};

pub(super) struct Pin<'a> {
    shared: &'a Shared,
    active: bool,
}
impl<'a> Pin<'a> {
    pub fn begin(
        shared: &'a Shared,
        state: &mut State,
        ids: impl Iterator<Item = StateId>,
    ) -> Option<Self> {
        state.pin_write_clients(ids).then(|| Self {
            shared,
            active: true,
        })
    }
    pub fn finish(&mut self, state: &mut State) {
        state.unpin_write_clients(false);
        self.active = false;
    }
}
impl Drop for Pin<'_> {
    fn drop(&mut self) {
        if self.active {
            let (mut state, poisoned) = match self.shared.state.lock() {
                Ok(state) => (state, false),
                Err(error) => (error.into_inner(), true),
            };
            // Previously unwinding through the held state guard poisoned all future state I/O.
            state.unpin_write_clients(poisoned || std::thread::panicking());
        }
    }
}
