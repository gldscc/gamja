//! Shape-only preflight. Authorization and all state/filesystem checks remain in dispatch.
use crate::wire::{BADXDR, Decoder, NfsError, Result};

/// An exact v4.0 AUTH_SYS COMPOUND(PUTFH, READ) has no mutation/owner sequence result to
/// preserve. Borrowed bounds/trailing checks make every other request use the legacy cache.
pub(super) fn uncached_read(bytes: &[u8]) -> bool {
    fn parse(bytes: &[u8]) -> Result<()> {
        let mut input = Decoder::new(bytes);
        input.u32()?; // XID
        for expected in [0, 2, 100003, 4, 1, 1] {
            if input.u32() != Ok(expected) {
                return Err(NfsError(BADXDR));
            }
        }
        let mut auth = Decoder::new(input.opaque(400)?);
        auth.u32()?;
        auth.opaque(255)?;
        auth.u32()?;
        auth.u32()?;
        let groups = auth.u32()?;
        if groups > 16 {
            return Err(NfsError(BADXDR));
        }
        auth.fixed(groups as usize * 4)?;
        auth.finish()?;
        if input.u32() != Ok(0) || !input.opaque(400)?.is_empty() {
            return Err(NfsError(BADXDR));
        }
        input.opaque(1024)?; // COMPOUND tag
        if input.u32() != Ok(0) || input.u32() != Ok(2) || input.u32() != Ok(22) {
            return Err(NfsError(BADXDR));
        }
        if input.opaque(128)?.len() != 32 || input.u32() != Ok(25) {
            return Err(NfsError(BADXDR));
        }
        input.fixed(16)?;
        input.u64()?;
        input.u32()?;
        input.finish()
    }
    parse(bytes).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Encoder;
    fn call(minor: u32, ops: u32, last: u32, trailing: bool) -> Vec<u8> {
        let mut auth = Encoder::default();
        auth.u32(1);
        auth.opaque(b"host");
        auth.u32(501);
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
