#![forbid(unsafe_code)]
//! Embedded monochrome operations console. Rendering stays in the browser; telemetry is bounded.
mod assets;
mod history;
pub mod management;
pub mod model;
pub mod provider;
mod sampler;

pub use sampler::{Dashboard, Settings};
