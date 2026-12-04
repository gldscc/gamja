#![forbid(unsafe_code)]
//! Canonical `__gamja_projection` StateStore namespace, key schema, and unified projection re-exports.

pub use crate::unified_view::*;

/// State namespace registered on `gamja-agent` exposing the live `pool::projection::ProjectionStore`.
pub const PROJECTION_STATE_NS: &str = "__gamja_projection";

/// State key literals and prefixes used over [`PROJECTION_STATE_NS`].
pub const PROJECTION_KEY_LIST: &str = "list";
pub const PROJECTION_KEY_GET_PREFIX: &str = "get/";
pub const PROJECTION_KEY_CREATE: &str = "create";
pub const PROJECTION_KEY_DELETE: &str = "delete";
pub const PROJECTION_KEY_DELETE_ID_PREFIX: &str = "delete/";
