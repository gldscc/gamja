mod body;
mod handler;
pub(crate) mod path;
mod scope;

use super::*;
pub(crate) use handler::handle;
pub(crate) use scope::{ConflictKind, Destination, Scope, ScopeParams, WebdavOperation};
#[cfg(test)]
pub(crate) use scope::{test_scope, test_scope_with_binding, test_scope_with_op};
