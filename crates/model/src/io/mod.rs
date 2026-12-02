//! Shared synchronous I/O ownership tags and streaming adapters.
use std::cell::Cell;
pub mod hash_sink;
pub mod trace;

pub use hash_sink::Blake3Sink;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(usize)]
pub enum Class {
    Block,
    S3,
    Nfs,
    Background,
    Control,
    #[default]
    Other,
}

impl Class {
    pub const ALL: [Self; 6] = [
        Self::Block,
        Self::S3,
        Self::Nfs,
        Self::Background,
        Self::Control,
        Self::Other,
    ];

    pub fn name(self) -> &'static str {
        ["block", "s3", "nfs", "background", "control", "other"][self as usize]
    }
}

thread_local! {
    static CURRENT: Cell<Class> = const { Cell::new(Class::Other) };
}

pub fn current() -> Class {
    CURRENT.get()
}

/// The tag is scoped to this synchronous call, including unwind. Never hold it across await.
pub fn with_class<T>(class: Class, call: impl FnOnce() -> T) -> T {
    struct Restore(Class);
    impl Drop for Restore {
        fn drop(&mut self) {
            CURRENT.set(self.0);
        }
    }
    let _restore = Restore(CURRENT.replace(class));
    call()
}
