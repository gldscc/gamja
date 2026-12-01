#![allow(dead_code, clippy::disallowed_methods, clippy::disallowed_types)]
use crate::{Limits, Store, device::Group};
use std::{path::Path, sync::Arc};

pub(crate) fn create_store(dir: &Path, name: &str, bytes: u64, limits: Limits) -> Arc<Store> {
    Arc::new(Store::new(Group::create_image(dir.join(name), bytes).unwrap(), limits).unwrap())
}

pub(crate) fn open_store(dir: &Path, name: &str, limits: Limits) -> Arc<Store> {
    Arc::new(Store::new(Group::open(&[dir.join(name)]).unwrap(), limits).unwrap())
}
