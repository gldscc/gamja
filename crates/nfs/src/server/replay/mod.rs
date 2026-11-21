//! Shape-only preflight. Authorization and all state/filesystem checks remain in dispatch.
use crate::{
    rpc::{self, BorrowedCall},
    wire::{BADXDR, Decoder, NfsError, Result, StateId},
};
mod cache;
pub(super) use cache::Cache;

/// Only this exact v4.0 AUTH_SYS compound may bypass the mutation replay cache.
pub(super) struct Read<'a> {
    pub call: BorrowedCall<'a>,
    pub tag: &'a [u8],
    pub handle: &'a [u8],
    pub state: StateId,
    pub offset: u64,
    pub count: u32,
}

impl<'a> Read<'a> {
    pub fn decode(bytes: &'a [u8]) -> Result<Self> {
        let call = rpc::decode_borrowed(bytes).map_err(|_| NfsError(BADXDR))?;
        // The common decoder permits AUTH_NONE only for procedure zero.
        if call.procedure != 1 {
            return Err(NfsError(BADXDR));
        }
        let mut input = Decoder::new(call.body);
        let tag = input.opaque(1024)?;
        if input.u32() != Ok(0) || input.u32() != Ok(2) || input.u32() != Ok(22) {
            return Err(NfsError(BADXDR));
        }
        let handle = input.opaque(128)?;
        if handle.len() != 32 || input.u32() != Ok(25) {
            return Err(NfsError(BADXDR));
        }
        let state = StateId::decode(&mut input)?;
        let offset = input.u64()?;
        let count = input.u32()?;
        input.finish()?;
        Ok(Self {
            call,
            tag,
            handle,
            state,
            offset,
            count,
        })
    }
}

pub(super) fn uncached_read(bytes: &[u8]) -> bool {
    Read::decode(bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Encoder;
    fn call(minor: u32, ops: u32, last: u32, trailing: bool) -> Vec<u8> {
        call_for(501, minor, ops, last, trailing)
    }

    fn call_for(uid: u32, minor: u32, ops: u32, last: u32, trailing: bool) -> Vec<u8> {
        let mut auth = Encoder::default();
        auth.u32(1);
        auth.opaque(b"host");
        auth.u32(uid);
        auth.u32(1000);
        auth.u32(1);
        auth.u32(1000);
        let mut call = Encoder::default();
        for value in [7, 0, 2, 100003, 4, 1, 1] {
            call.u32(value);
        }
        call.opaque(&auth.bytes);
        call.u32(0);
        call.opaque(&[]);
        call.opaque(b"tag");
        call.u32(minor);
        call.u32(ops);
        call.u32(22);
        call.opaque(&[5; 32]);
        call.u32(last);
        call.fixed(&[0; 16]);
        call.u64(0);
        call.u32(65536);
        if trailing {
            call.u32(0);
        }
        call.bytes
    }

    #[test]
    fn uncached_read_and_replayed_rpc_use_the_same_principal() {
        for uid in [0, 501] {
            let bytes = call_for(uid, 0, 2, 25, false);
            let read = Read::decode(&bytes).unwrap();
            for root_squash in [false, true] {
                let ordinary = rpc::decode(&bytes, root_squash).unwrap();
                let principal = read.call.principal(root_squash);
                assert_eq!(read.call.xid, ordinary.xid);
                assert_eq!(read.call.body, ordinary.body);
                if uid == 0 && root_squash {
                    assert_eq!((principal.uid, principal.gid), (65534, 65534));
                    assert!(principal.groups.is_empty());
                } else {
                    assert_eq!((principal.uid, principal.gid), (uid, 1000));
                    assert_eq!(principal.groups, [1000]);
                }
                assert_eq!(
                    (principal.uid, principal.gid, principal.groups),
                    (
                        ordinary.principal.uid,
                        ordinary.principal.gid,
                        ordinary.principal.groups
                    )
                );
            }
        }
    }

    #[test]
    fn only_complete_exact_shape_is_uncached() {
        let valid = call(0, 2, 25, false);
        assert!(uncached_read(&valid));
        for length in 0..valid.len() {
            assert!(!uncached_read(&valid[..length]));
        }
        for invalid in [
            call(1, 2, 25, false),
            call(0, 3, 25, false),
            call(0, 2, 38, false),
            call(0, 2, 25, true),
        ] {
            assert!(!uncached_read(&invalid));
        }
        let mut auth_none = valid.clone();
        auth_none[24..28].copy_from_slice(&0u32.to_be_bytes());
        assert!(!uncached_read(&auth_none));
        let mut huge = valid;
        huge[28..32].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(!uncached_read(&huge));
    }
}
