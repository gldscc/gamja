//! Zero-overhead `main` fast-path and branch-isolated CRUD/Query/Scan on `TableEngine`.

mod read;
mod write;

pub use crate::engine::branch_view::{is_main_latest_context, selector_from_context};
pub use branch::is_main_latest_selector;
