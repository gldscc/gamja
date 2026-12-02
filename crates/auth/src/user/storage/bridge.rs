//! Blanket sub-trait implementations for [`Storage`] and [`ComposedStorage`] bridge.

use super::{
    Binding, CollectionStorage, Directory, MoveOutcome, Node, PropertyStorage, Reader, Share,
    ShareDiscoveryStorage, Storage, StorageReadPort, StorageTransferPort, StorageWritePort,
    UserStoragePort,
};
use model::Result;
use std::{
    io::{Read, Write},
    sync::atomic::AtomicBool,
};

impl<T: Storage + ?Sized> ShareDiscoveryStorage for T {
    fn as_collection(&self) -> Option<&dyn CollectionStorage> {
        Storage::as_collection(self)
    }
    fn as_properties(&self) -> Option<&dyn PropertyStorage> {
        Storage::as_properties(self)
    }
    fn shares(&self) -> Vec<Share> {
        Storage::shares(self)
    }
    fn bind(&self, share: &str) -> Result<Binding> {
        Storage::bind(self, share)
    }
    fn supports_mkdir(&self, share: &str) -> bool {
        Storage::supports_mkdir(self, share)
    }
}

impl<T: Storage + ?Sized> StorageReadPort for T {
    fn list(
        &self,
        share: &str,
        path: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Directory> {
        Storage::list(self, share, path, after, limit)
    }
    fn stat(&self, share: &str, path: &str) -> Result<Node> {
        Storage::stat(self, share, path)
    }
    fn open_read(&self, share: &str, path: &str, version: &str) -> Result<Box<dyn Reader>> {
        Storage::open_read(self, share, path, version)
    }
    fn download(
        &self,
        share: &str,
        path: &str,
        version: &str,
        output: &mut dyn Write,
    ) -> Result<()> {
        Storage::download(self, share, path, version, output)
    }
}

impl<T: Storage + ?Sized> StorageWritePort for T {
    fn upload(&self, share: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
        Storage::upload(self, share, path, input)
    }
    fn upload_typed(
        &self,
        share: &str,
        path: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        Storage::upload_typed(self, share, path, input, content_type)
    }
    fn replace(
        &self,
        share: &str,
        path: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        Storage::replace(self, share, path, version, input, content_type)
    }
    fn mkdir(&self, share: &str, path: &str) -> Result<()> {
        Storage::mkdir(self, share, path)
    }
    fn delete(&self, share: &str, path: &str, version: &str) -> Result<()> {
        Storage::delete(self, share, path, version)
    }
}

impl<T: Storage + ?Sized> StorageTransferPort for T {
    fn copy(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        Storage::copy(self, share, path, version, target_share, target, cancel)
    }
    fn copy_conditional(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        Storage::copy_conditional(self, s, p, v, to, target, cancel)
    }
    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        Storage::move_item(self, share, path, version, target_share, target, cancel)
    }
    fn move_conditional(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        Storage::move_conditional(self, s, p, v, to, target, cancel)
    }
}

/// Zero-cost adapter exposing any segregated [`UserStoragePort`] through [`Storage`].
#[repr(transparent)]
pub struct ComposedStorage<T>(pub T);

impl<T> ComposedStorage<T> {
    pub fn new(inner: T) -> Self {
        Self(inner)
    }

    pub fn inner(&self) -> &T {
        &self.0
    }

    pub fn into_inner(self) -> T {
        self.0
    }
}

impl<T: UserStoragePort> Storage for ComposedStorage<T> {
    fn as_collection(&self) -> Option<&dyn CollectionStorage> {
        ShareDiscoveryStorage::as_collection(&self.0)
    }
    fn as_properties(&self) -> Option<&dyn PropertyStorage> {
        ShareDiscoveryStorage::as_properties(&self.0)
    }
    fn bind(&self, share: &str) -> Result<Binding> {
        ShareDiscoveryStorage::bind(&self.0, share)
    }
    fn open_read(&self, share: &str, path: &str, version: &str) -> Result<Box<dyn Reader>> {
        StorageReadPort::open_read(&self.0, share, path, version)
    }
    fn copy_conditional(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        StorageTransferPort::copy_conditional(&self.0, s, p, v, to, target, cancel)
    }
    fn move_conditional(
        &self,
        s: &str,
        p: &str,
        v: &str,
        to: &str,
        target: Option<&str>,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        StorageTransferPort::move_conditional(&self.0, s, p, v, to, target, cancel)
    }
    fn shares(&self) -> Vec<Share> {
        ShareDiscoveryStorage::shares(&self.0)
    }
    fn supports_mkdir(&self, share: &str) -> bool {
        ShareDiscoveryStorage::supports_mkdir(&self.0, share)
    }
    fn list(
        &self,
        share: &str,
        path: &str,
        after: Option<&str>,
        limit: usize,
    ) -> Result<Directory> {
        StorageReadPort::list(&self.0, share, path, after, limit)
    }
    fn stat(&self, share: &str, path: &str) -> Result<Node> {
        StorageReadPort::stat(&self.0, share, path)
    }
    fn download(
        &self,
        share: &str,
        path: &str,
        version: &str,
        output: &mut dyn Write,
    ) -> Result<()> {
        StorageReadPort::download(&self.0, share, path, version, output)
    }
    fn upload(&self, share: &str, path: &str, input: &mut dyn Read) -> Result<Node> {
        StorageWritePort::upload(&self.0, share, path, input)
    }
    fn upload_typed(
        &self,
        share: &str,
        path: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        StorageWritePort::upload_typed(&self.0, share, path, input, content_type)
    }
    fn replace(
        &self,
        share: &str,
        path: &str,
        version: &str,
        input: &mut dyn Read,
        content_type: &str,
    ) -> Result<Node> {
        StorageWritePort::replace(&self.0, share, path, version, input, content_type)
    }
    fn mkdir(&self, share: &str, path: &str) -> Result<()> {
        StorageWritePort::mkdir(&self.0, share, path)
    }
    fn delete(&self, share: &str, path: &str, version: &str) -> Result<()> {
        StorageWritePort::delete(&self.0, share, path, version)
    }
    fn copy(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<Node> {
        StorageTransferPort::copy(&self.0, share, path, version, target_share, target, cancel)
    }
    fn move_item(
        &self,
        share: &str,
        path: &str,
        version: &str,
        target_share: &str,
        target: &str,
        cancel: &AtomicBool,
    ) -> Result<MoveOutcome> {
        StorageTransferPort::move_item(&self.0, share, path, version, target_share, target, cancel)
    }
}
