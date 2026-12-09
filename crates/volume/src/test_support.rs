#![allow(clippy::disallowed_methods, clippy::disallowed_types)]
pub(crate) mod allocation;
mod store_image;

use crate::{Limits, Store, device::Group};
use std::{path::Path, sync::Arc};

pub(crate) fn create_store(dir: &Path, name: &str, bytes: u64, limits: Limits) -> Arc<Store> {
    Arc::new(store_image::create_store(&dir.join(name), bytes, limits))
}

pub(crate) fn open_store(dir: &Path, name: &str, limits: Limits) -> Arc<Store> {
    Arc::new(store_image::open_store(dir.join(name), limits))
}
