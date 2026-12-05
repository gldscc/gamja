#![forbid(unsafe_code)]
//! `ObjectService` wrapper and `__gamja_shield` `StateStore` adapter for `gamja-agent`.

mod object_service;
mod state;
mod worm;

#[cfg(test)]
mod tests;

pub use object_service::ShieldObjectService;
pub use state::ShieldStateHandler;
