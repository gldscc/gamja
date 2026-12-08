//! Single-image Store fixtures shared by the Volume unit and integration targets.

use super::{Group, Limits, Store};
use std::path::{Path, PathBuf};

pub(crate) fn create_store(path: &Path, capacity: u64, limits: Limits) -> Store {
    Store::new(Group::create_image(path, capacity).unwrap(), limits).unwrap()
}

pub(crate) fn open_store(path: impl Into<PathBuf>, limits: Limits) -> Store {
    Store::new(Group::open(&[path.into()]).unwrap(), limits).unwrap()
}
