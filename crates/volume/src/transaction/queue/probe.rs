use crate::device::journal_phase_probe_enabled;
use model::io::{self, Class, trace};

pub(in crate::transaction) fn now() -> Option<u64> {
    journal_phase_probe_enabled().then(trace::monotonic_ns)
}

pub(in crate::transaction) struct WriterProbe {
    class: Class,
    request: u64,
    pub queued_ns: u64,
    granted_ns: u64,
}

impl WriterProbe {
    pub fn admitted() -> Option<Box<Self>> {
        let clock = now()?;
        Some(Box::new(Self {
            class: io::current(),
            request: trace::current().map_or(0, |request| request.id()),
            queued_ns: clock,
            granted_ns: clock,
        }))
    }

    pub fn released(&self, store: [u8; 16], released_ns: u64) {
        eprintln!(
            "commit_writer pid={} store={:032x} class={} request={} queued_ns={} granted_ns={} released_ns={released_ns}",
            std::process::id(),
            u128::from_be_bytes(store),
            self.class.name(),
            self.request,
            self.queued_ns,
            self.granted_ns,
        );
    }
}
