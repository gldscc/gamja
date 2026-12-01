//! Bounded persistent DAV locks. They govern DAV clients; NFS keeps its own locking protocol.
mod store;
mod system;

use crate::request::Scope;
use std::sync::Arc;

#[derive(Clone)]
pub(crate) struct Locks {
    pub(super) scope: Arc<Scope>,
    pub(super) prefix: Arc<str>,
}

impl std::fmt::Debug for Locks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeDavLocks")
    }
}

impl Locks {
    pub(crate) fn new(scope: Arc<Scope>) -> Self {
        let prefix: Arc<str> = format!(
            "l/{}/",
            percent_encoding::utf8_percent_encode(
                &scope.binding().id,
                percent_encoding::NON_ALPHANUMERIC
            )
        )
        .into();
        Self { scope, prefix }
    }

    pub(crate) fn prefix(&self) -> &str {
        &self.prefix
    }
}

#[cfg(test)]
use super::*;
#[cfg(test)]
use dav_server::{davpath::DavPath, ls::*};
#[cfg(test)]
use store::{Control, MAX_LOCKS, MAX_PRUNE_PER_SCAN, Record, encode, load, now, prune_expired};
#[cfg(test)]
use system::covers;

#[cfg(test)]
mod tests;
