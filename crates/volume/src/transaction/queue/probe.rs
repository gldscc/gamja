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
        let store_hex = format!("{:032x}", u128::from_be_bytes(store));
        model::log::info(
            "commit_writer",
            "released",
            &[
                model::log::Field::u64("pid", u64::from(std::process::id())),
                model::log::Field::str("store", &store_hex),
                model::log::Field::str("class", self.class.name()),
                model::log::Field::u64("request", self.request),
                model::log::Field::u64("queued_ns", self.queued_ns),
                model::log::Field::u64("granted_ns", self.granted_ns),
                model::log::Field::u64("released_ns", released_ns),
            ],
        );
    }
}
