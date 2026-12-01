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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Encoder;

    fn call(uid: u32, minor: u32, ops: u32, last: u32, trailing: bool) -> Vec<u8> {
        let mut auth = Encoder::default();
        auth.u32(1);
        auth.opaque(b"host");
        auth.u32(uid);
        auth.u32(1000);
        auth.u32(1);
        auth.u32(1000);
        let mut c = Encoder::default();
        for w in [7, 0, 2, 100003, 4, 1, 1] {
            c.u32(w);
        }
        c.opaque(&auth.bytes);
        c.u32(0);
        c.opaque(&[]);
        c.opaque(b"tag");
        c.u32(minor);
        c.u32(ops);
        c.u32(22);
        c.opaque(&[5; 32]);
        c.u32(last);
        c.fixed(&[0; 16]);
        c.u64(0);
        c.u32(65536);
        if trailing {
            c.u32(0);
        }
        c.bytes
    }

    #[test]
    fn only_complete_exact_read_shape_is_uncached_with_matching_principal() {
        for uid in [0, 501] {
            let bytes = call(uid, 0, 2, 25, false);
            let read = Read::decode(&bytes).unwrap();
            for squash in [false, true] {
                let ord = rpc::decode(&bytes, squash).unwrap();
                let p = read.call.principal(squash);
                assert_eq!((read.call.xid, read.call.body), (ord.xid, ord.body));
                assert_eq!(
                    (p.uid, p.gid, &p.groups),
                    (ord.principal.uid, ord.principal.gid, &ord.principal.groups)
                );
                if uid == 0 && squash {
                    assert!((p.uid, p.gid) == (65534, 65534) && p.groups.is_empty());
                } else {
                    assert!((p.uid, p.gid) == (uid, 1000) && p.groups == [1000]);
                }
            }
        }
        let valid = call(501, 0, 2, 25, false);
        assert!(Read::decode(&valid).is_ok());
        for len in 0..valid.len() {
            assert!(Read::decode(&valid[..len]).is_err());
        }
        for bad in [
            call(501, 1, 2, 25, false),
            call(501, 0, 3, 25, false),
            call(501, 0, 2, 38, false),
            call(501, 0, 2, 25, true),
        ] {
            assert!(Read::decode(&bad).is_err());
        }
        let (mut auth_none, mut huge) = (valid.clone(), valid);
        auth_none[24..28].copy_from_slice(&0u32.to_be_bytes());
        huge[28..32].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(Read::decode(&auth_none).is_err() && Read::decode(&huge).is_err());
    }
}
