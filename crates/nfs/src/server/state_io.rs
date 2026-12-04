//! Keep confirmed WRITE clients alive while the state mutex is released for I/O.
use super::Shared;
use crate::{
    state::{State, WritePins},
    wire::StateId,
};

pub(super) struct Pin<'a> {
    shared: &'a Shared,
    pins: Option<WritePins>,
}
impl<'a> Pin<'a> {
    pub fn begin(
        shared: &'a Shared,
        state: &mut State,
        ids: impl Iterator<Item = StateId>,
    ) -> Option<Self> {
        state.pin_write_clients(ids).map(|pins| Self {
            shared,
            pins: Some(pins),
        })
    }
    pub fn finish(&mut self, state: &mut State) {
        if let Some(pins) = self.pins.take() {
            state.unpin_write_clients(pins, false);
        }
    }
}
impl Drop for Pin<'_> {
    fn drop(&mut self) {
        if let Some(pins) = self.pins.take() {
            let mut state = self.shared.state.lock();
            state.unpin_write_clients(pins, std::thread::panicking());
        }
    }
}
