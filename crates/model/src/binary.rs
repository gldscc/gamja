//! Zero-panic big-endian and little-endian byte-slice readers.
#![forbid(unsafe_code)]

use crate::{Error, Result};

fn corruption(message: &'static str) -> Error {
    Error::Corruption(message.into())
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
}
