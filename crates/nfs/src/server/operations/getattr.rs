//! Requested-field encoding and one successful post-commit snapshot per atomic group.
use super::{Handle, attrs, handle};
use crate::{
    filesystem::FileSystem,
    server::Config,
    state::State,
    wire::{Encoder, NfsError, Result, SERVERFAULT, attributes},
};
use contracts::files::FileAttributes;

const FSID: u64 = 1 << 8;
const FILEHANDLE: u64 = 1 << 19;

pub(in crate::server) struct Snapshot {
    attrs: FileAttributes,
    fsid: Option<[u8; 16]>,
    handle: Option<Vec<u8>>,
}
impl Snapshot {
    fn new(attrs: FileAttributes) -> Self {
        Self {
            attrs,
            fsid: None,
            handle: None,
        }
    }
    fn matches(&self, current: Option<Handle>) -> bool {
        current == Some((self.attrs.inode, self.attrs.generation))
    }
    fn encode(
        &mut self,
        requested: u64,
        fs: &dyn FileSystem,
        state: &State,
        config: &Config,
    ) -> Result<Encoder> {
        // Unrequested fields use placeholders that attributes::encode never reads.
        let signed = if requested & FILEHANDLE != 0 {
            self.handle
                .get_or_insert_with(|| {
                    handle(
                        (self.attrs.inode, self.attrs.generation),
                        state,
                        fs.export_id(),
                    )
                })
                .as_slice()
        } else {
            &[]
        };
        let fsid = if requested & FSID != 0 {
            match self.fsid {
                Some(fsid) => fsid,
                None => *self.fsid.insert(fs.fsid(self.attrs.inode)?),
            }
        } else {
            [0; 16]
        };
        attributes::encode(
            requested,
            &self.attrs,
            signed,
            fsid,
            state.lease.as_secs().max(1) as u32,
            config.max_io_bytes,
        )
    }
}

pub(in crate::server) fn encode(
    requested: u64,
    current: Option<Handle>,
    fs: &dyn FileSystem,
    state: &State,
    config: &Config,
    cached: Option<&mut Option<Snapshot>>,
) -> Result<Encoder> {
    if let Some(cached) = cached {
        if !cached
            .as_ref()
            .is_some_and(|snapshot| snapshot.matches(current))
        {
            // A failed read leaves the cache unchanged; the next RPC gets its own attempt.
            *cached = Some(Snapshot::new(attrs(current, fs)?));
        }
        cached
            .as_mut()
            .ok_or(NfsError(SERVERFAULT))?
            .encode(requested, fs, state, config)
    } else {
        Snapshot::new(attrs(current, fs)?).encode(requested, fs, state, config)
    }
}

pub(super) fn encode_known(
    requested: u64,
    attrs: FileAttributes,
    fs: &dyn FileSystem,
    state: &State,
    config: &Config,
) -> Result<Encoder> {
    Snapshot::new(attrs).encode(requested, fs, state, config)
}

#[cfg(test)]
mod tests;
