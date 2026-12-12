//! Tenant-scoped User Space operations for `gamja-console`.

mod autorag;
mod branches;
mod projections;
pub(crate) mod rdb;
#[cfg(test)]
mod rdb_tests;
pub(crate) mod storage_ops;
