//! Lease-holding wrappers for prepared NFS reads and write batches.

use super::{InodeAddress, MountRouter, address::group_error};
use crate::{
    filesystem::{PreparedWriteBatch, WriteGroupResult},
    wire::Result,
};
use contracts::{
    files::{FileAttributes, WriteGroupError},
    shard::ReadBody,
};
use std::{io::Write, sync::Arc};

pub(super) struct RoutedPrepared<'a, R: MountRouter> {
    pub(super) prepared: Box<dyn PreparedWriteBatch + 'a>,
    pub(super) router: Arc<R>,
    pub(super) address: InodeAddress,
    pub(super) lease: R::Lease,
    pub(super) multiple: bool,
}

pub(super) struct RoutedRead<L> {
    pub(super) body: Box<dyn ReadBody>,
    pub(super) _lease: L,
}

impl<L: Send> ReadBody for RoutedRead<L> {
    fn copy(
        self: Box<Self>,
        offset: u64,
        length: u64,
        output: &mut dyn Write,
    ) -> model::Result<()> {
        let Self { body, _lease } = *self;
        body.copy(offset, length, output)
    }
}

impl<R: MountRouter> PreparedWriteBatch for RoutedPrepared<'_, R> {
    fn publish(
        self: Box<Self>,
        check: &dyn Fn(&FileAttributes) -> Result<()>,
    ) -> Result<Vec<usize>> {
        let Self {
            prepared,
            router,
            address,
            lease,
            ..
        } = *self;
        router.check_prepared_owner(address, &lease)?;
        prepared.publish(&|attributes| check(&address.attributes(attributes.clone())?))
    }

    fn publish_group(
        self: Box<Self>,
        check: &dyn Fn(&FileAttributes) -> Result<()>,
    ) -> WriteGroupResult {
        let Self {
            prepared,
            router,
            address,
            lease,
            multiple,
        } = *self;
        router
            .check_prepared_owner(address, &lease)
            .map_err(WriteGroupError::failed)?;
        prepared
            .publish_group(&|attrs| {
                let route = if multiple {
                    InodeAddress {
                        local: attrs.inode,
                        ..address
                    }
                } else {
                    address
                };
                check(&route.attributes(attrs.clone())?)
            })
            .map_err(|failure| group_error(address.shard, failure))
    }
}
