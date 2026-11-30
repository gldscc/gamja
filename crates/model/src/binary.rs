//! Zero-panic big-endian and little-endian byte-slice readers and sealed BLAKE3 frames.
#![forbid(unsafe_code)]

use crate::{Error, Result};

/// Byte length of the trailing BLAKE3 checksum in a sealed frame.
pub const BLAKE3_TRAILER_LEN: usize = 32;

fn corruption(message: &'static str) -> Error {
    Error::Corruption(message.into())
}

/// Seal `magic || body` with a trailing 32-byte BLAKE3 checksum over `magic || body`.
pub fn seal_blake3_frame(magic: &[u8], body: &[u8]) -> Vec<u8> {
    let Ok(frame) = seal_blake3_frame_with::<std::convert::Infallible>(magic, body.len(), |out| {
        out.extend_from_slice(body);
        Ok(())
    });
    frame
}

/// Build and seal a `magic || body || 32-byte BLAKE3` frame in a single allocation.
pub fn seal_blake3_frame_with<E>(
    magic: &[u8],
    body_len_hint: usize,
    write_body: impl FnOnce(&mut Vec<u8>) -> std::result::Result<(), E>,
) -> std::result::Result<Vec<u8>, E> {
    let mut out = Vec::with_capacity(
        magic
            .len()
            .saturating_add(body_len_hint)
            .saturating_add(BLAKE3_TRAILER_LEN),
    );
    out.extend_from_slice(magic);
    write_body(&mut out)?;
    let digest = blake3::hash(&out);
    out.extend_from_slice(digest.as_bytes());
    Ok(out)
}

/// Verify a `magic || body || 32-byte BLAKE3` frame and return the `body` slice after `magic`.
pub fn verify_blake3_frame<'a>(
    bytes: &'a [u8],
    magic: &[u8],
    min_body_len: usize,
) -> Result<&'a [u8]> {
    let min_len = magic
        .len()
        .checked_add(min_body_len)
        .and_then(|n| n.checked_add(BLAKE3_TRAILER_LEN))
        .ok_or_else(|| corruption("sealed frame minimum length overflow"))?;
    if bytes.len() < min_len {
        return Err(corruption("truncated sealed frame payload"));
    }
    if &bytes[..magic.len()] != magic {
        return Err(corruption("invalid sealed frame magic header"));
    }
    let split = bytes.len() - BLAKE3_TRAILER_LEN;
    let (payload, trailer) = bytes.split_at(split);
    if blake3::hash(payload).as_bytes() != trailer {
        return Err(corruption("sealed frame BLAKE3 checksum mismatch"));
    }
    Ok(&payload[magic.len()..])
}

/// Read an exact-length `[u8; N]` array from `bytes`, returning `Error::Corruption` on mismatch.
pub fn read_bytes<const N: usize>(bytes: &[u8]) -> Result<[u8; N]> {
    bytes
        .try_into()
        .map_err(|_| corruption("unexpected byte slice length"))
}

/// Read a big-endian `u16` from an exact 2-byte slice.
pub fn read_u16_be(bytes: &[u8]) -> Result<u16> {
    read_bytes::<2>(bytes).map(u16::from_be_bytes)
}

/// Read a little-endian `u16` from an exact 2-byte slice.
pub fn read_u16_le(bytes: &[u8]) -> Result<u16> {
    read_bytes::<2>(bytes).map(u16::from_le_bytes)
}

/// Read a big-endian `u32` from an exact 4-byte slice.
pub fn read_u32_be(bytes: &[u8]) -> Result<u32> {
    read_bytes::<4>(bytes).map(u32::from_be_bytes)
}

/// Read a little-endian `u32` from an exact 4-byte slice.
pub fn read_u32_le(bytes: &[u8]) -> Result<u32> {
    read_bytes::<4>(bytes).map(u32::from_le_bytes)
}

/// Read a big-endian `u64` from an exact 8-byte slice.
pub fn read_u64_be(bytes: &[u8]) -> Result<u64> {
    read_bytes::<8>(bytes).map(u64::from_be_bytes)
}

/// Read a little-endian `u64` from an exact 8-byte slice.
pub fn read_u64_le(bytes: &[u8]) -> Result<u64> {
    read_bytes::<8>(bytes).map(u64::from_le_bytes)
}

/// Read a big-endian `u128` from an exact 16-byte slice.
pub fn read_u128_be(bytes: &[u8]) -> Result<u128> {
    read_bytes::<16>(bytes).map(u128::from_be_bytes)
}

/// Read a little-endian `u128` from an exact 16-byte slice.
pub fn read_u128_le(bytes: &[u8]) -> Result<u128> {
    read_bytes::<16>(bytes).map(u128::from_le_bytes)
}

/// Sequential zero-panic cursor over an immutable byte slice.
#[derive(Clone, Copy, Debug)]
pub struct ByteCursor<'a> {
    bytes: &'a [u8],
}

impl<'a> ByteCursor<'a> {
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    pub const fn remaining(&self) -> &'a [u8] {
        self.bytes
    }

    pub const fn len(&self) -> usize {
        self.bytes.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Consume `len` bytes from the front of the cursor.
    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        let Some((head, rest)) = self.bytes.split_at_checked(len) else {
            return Err(corruption("truncated encoded payload"));
        };
        self.bytes = rest;
        Ok(head)
    }

    /// Consume an exact `N`-byte array from the front of the cursor.
    pub fn read_bytes<const N: usize>(&mut self) -> Result<[u8; N]> {
        read_bytes(self.read_slice(N)?)
    }

    pub fn read_u8(&mut self) -> Result<u8> {
        self.read_bytes::<1>().map(|[byte]| byte)
    }

    pub fn read_u16_be(&mut self) -> Result<u16> {
        self.read_bytes::<2>().map(u16::from_be_bytes)
    }

    pub fn read_u16_le(&mut self) -> Result<u16> {
        self.read_bytes::<2>().map(u16::from_le_bytes)
    }

    pub fn read_u32_be(&mut self) -> Result<u32> {
        self.read_bytes::<4>().map(u32::from_be_bytes)
    }

    pub fn read_u32_le(&mut self) -> Result<u32> {
        self.read_bytes::<4>().map(u32::from_le_bytes)
    }

    pub fn read_u64_be(&mut self) -> Result<u64> {
        self.read_bytes::<8>().map(u64::from_be_bytes)
    }

    pub fn read_u64_le(&mut self) -> Result<u64> {
        self.read_bytes::<8>().map(u64::from_le_bytes)
    }

    pub fn read_u128_be(&mut self) -> Result<u128> {
        self.read_bytes::<16>().map(u128::from_be_bytes)
    }

    pub fn read_u128_le(&mut self) -> Result<u128> {
        self.read_bytes::<16>().map(u128::from_le_bytes)
    }

    pub fn read_str(&mut self, len: usize) -> Result<&'a str> {
        std::str::from_utf8(self.read_slice(len)?).map_err(|_| corruption("invalid UTF-8 payload"))
    }

    /// Verify that no trailing bytes remain in the cursor.
    pub fn finish(self) -> Result<()> {
        if !self.bytes.is_empty() {
            return Err(corruption("trailing bytes in encoded payload"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_slice_readers_accept_exact_and_reject_short_or_long() {
        assert_eq!(read_bytes::<3>(b"abc").unwrap(), *b"abc");
        assert!(matches!(read_bytes::<3>(b"ab"), Err(Error::Corruption(_))));
        assert!(matches!(
            read_bytes::<3>(b"abcd"),
            Err(Error::Corruption(_))
        ));

        assert_eq!(read_u16_be(&0x1234u16.to_be_bytes()).unwrap(), 0x1234);
        assert_eq!(read_u16_le(&0x1234u16.to_le_bytes()).unwrap(), 0x1234);
        assert_eq!(
            read_u32_be(&0x1234_5678u32.to_be_bytes()).unwrap(),
            0x1234_5678
        );
        assert_eq!(
            read_u32_le(&0x1234_5678u32.to_le_bytes()).unwrap(),
            0x1234_5678
        );
        assert_eq!(
            read_u64_be(&0x0102_0304_0506_0708u64.to_be_bytes()).unwrap(),
            0x0102_0304_0506_0708
        );
        assert_eq!(
            read_u64_le(&0x0102_0304_0506_0708u64.to_le_bytes()).unwrap(),
            0x0102_0304_0506_0708
        );
        let wide = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10u128;
        assert_eq!(read_u128_be(&wide.to_be_bytes()).unwrap(), wide);
        assert_eq!(read_u128_le(&wide.to_le_bytes()).unwrap(), wide);

        assert!(matches!(read_u16_be(&[1]), Err(Error::Corruption(_))));
        assert!(matches!(read_u16_le(&[1, 2, 3]), Err(Error::Corruption(_))));
        assert!(matches!(read_u32_be(&[1; 3]), Err(Error::Corruption(_))));
        assert!(matches!(read_u32_le(&[1; 5]), Err(Error::Corruption(_))));
        assert!(matches!(read_u64_be(&[1; 7]), Err(Error::Corruption(_))));
        assert!(matches!(read_u64_le(&[1; 9]), Err(Error::Corruption(_))));
        assert!(matches!(read_u128_be(&[1; 15]), Err(Error::Corruption(_))));
        assert!(matches!(read_u128_le(&[1; 17]), Err(Error::Corruption(_))));
    }

    #[test]
    fn byte_cursor_decodes_sequential_values_and_checks_bounds() {
        let mut buf = Vec::new();
        buf.push(7);
        buf.extend_from_slice(&0x1122u16.to_be_bytes());
        buf.extend_from_slice(&0x3344u16.to_le_bytes());
        buf.extend_from_slice(&0x5566_7788u32.to_be_bytes());
        buf.extend_from_slice(&0x99aa_bbccu32.to_le_bytes());
        buf.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        buf.extend_from_slice(&0x1112_1314_1516_1718u64.to_le_bytes());
        let wide_be = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10u128;
        let wide_le = 0x100f_0e0d_0c0b_0a09_0807_0605_0403_0201u128;
        buf.extend_from_slice(&wide_be.to_be_bytes());
        buf.extend_from_slice(&wide_le.to_le_bytes());
        buf.extend_from_slice(b"gamja");

        let mut cursor = ByteCursor::new(&buf);
        assert_eq!(cursor.read_u8().unwrap(), 7);
        assert_eq!(cursor.read_u16_be().unwrap(), 0x1122);
        assert_eq!(cursor.read_u16_le().unwrap(), 0x3344);
        assert_eq!(cursor.read_u32_be().unwrap(), 0x5566_7788);
        assert_eq!(cursor.read_u32_le().unwrap(), 0x99aa_bbcc);
        assert_eq!(cursor.read_u64_be().unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(cursor.read_u64_le().unwrap(), 0x1112_1314_1516_1718);
        assert_eq!(cursor.read_u128_be().unwrap(), wide_be);
        assert_eq!(cursor.read_u128_le().unwrap(), wide_le);
        assert_eq!(cursor.read_str(5).unwrap(), "gamja");
        assert!(cursor.is_empty());
        cursor.finish().unwrap();

        let trailing = ByteCursor::new(b"xy");
        assert!(matches!(trailing.finish(), Err(Error::Corruption(_))));
        let mut short = ByteCursor::new(b"x");
        assert!(matches!(short.read_u16_be(), Err(Error::Corruption(_))));
    }

    #[test]
    fn sealed_blake3_frame_roundtrip_and_fail_closed_checks() {
        let magic = b"GJTEST01";
        let body = b"payload-bytes";
        let sealed = seal_blake3_frame(magic, body);
        let sealed_with = seal_blake3_frame_with(magic, body.len(), |out| {
            out.extend_from_slice(body);
            Ok::<(), Error>(())
        })
        .unwrap();
        assert_eq!(sealed, sealed_with);
        assert_eq!(sealed.len(), magic.len() + body.len() + BLAKE3_TRAILER_LEN);
        assert_eq!(
            verify_blake3_frame(&sealed, magic, body.len()).unwrap(),
            body
        );
        assert!(matches!(
            verify_blake3_frame(&sealed, magic, body.len() + 1),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            verify_blake3_frame(&sealed, b"BADMAGIC", 0),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            verify_blake3_frame(&sealed[..sealed.len() - 1], magic, 0),
            Err(Error::Corruption(_))
        ));

        let mut bad_body = sealed.clone();
        bad_body[magic.len()] ^= 0x01;
        assert!(matches!(
            verify_blake3_frame(&bad_body, magic, 0),
            Err(Error::Corruption(_))
        ));

        let mut bad_trailer = sealed;
        let last = bad_trailer.len() - 1;
        bad_trailer[last] ^= 0x80;
        assert!(matches!(
            verify_blake3_frame(&bad_trailer, magic, 0),
            Err(Error::Corruption(_))
        ));
    }
}
