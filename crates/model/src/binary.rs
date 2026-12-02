//! Zero-panic big-endian and little-endian byte-slice readers and sealed BLAKE3 frames.
#![forbid(unsafe_code)]

use crate::{Error, Result};

/// Byte length of the trailing BLAKE3 checksum in a sealed frame.
pub const BLAKE3_TRAILER_LEN: usize = 32;

fn corruption(message: &'static str) -> Error {
    Error::Corruption(message.into())
}

/// Convert a `usize` wire length to `u16`, failing closed with [`Error::InvalidInput`] on overflow.
#[inline]
pub fn checked_u16_len(len: usize, field: &'static str) -> Result<u16> {
    u16::try_from(len).map_err(|_| {
        Error::invalid_input(
            field,
            format!("length {len} exceeds u16::MAX ({})", u16::MAX),
        )
    })
}

/// Convert a `usize` wire length to `u32`, failing closed with [`Error::InvalidInput`] on overflow.
#[inline]
pub fn checked_u32_len(len: usize, field: &'static str) -> Result<u32> {
    u32::try_from(len).map_err(|_| {
        Error::invalid_input(
            field,
            format!("length {len} exceeds u32::MAX ({})", u32::MAX),
        )
    })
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

/// Explicit byte order for checked binary codecs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Endian {
    /// Network / big-endian byte order.
    Big,
    /// Little-endian byte order.
    Little,
}

/// Checked deterministic binary encoder.
pub trait Encode {
    /// Encode `self` into `writer`, failing closed on invalid or out-of-bounds fields.
    fn encode(&self, writer: &mut BinaryWriter) -> Result<()>;

    /// Encode `self` into a newly allocated byte buffer.
    fn encode_to_vec(&self) -> Result<Vec<u8>> {
        let mut writer = BinaryWriter::new();
        self.encode(&mut writer)?;
        Ok(writer.into_bytes())
    }
}

/// Checked deterministic binary decoder.
pub trait Decode: Sized {
    /// Decode one value from `reader`, failing closed with [`Error::Corruption`] on malformed input.
    fn decode(reader: &mut BinaryReader<'_>) -> Result<Self>;

    /// Decode one value from `bytes`, verifying no trailing bytes remain.
    fn decode_exact(bytes: &[u8], label: &'static str) -> Result<Self> {
        let mut reader = BinaryReader::new(bytes, label);
        let value = Self::decode(&mut reader)?;
        reader.finish()?;
        Ok(value)
    }
}

/// Checked sequential binary writer with explicit endianness and bounded length prefixes.
#[derive(Clone, Debug, Default)]
pub struct BinaryWriter {
    buf: Vec<u8>,
}

impl BinaryWriter {
    /// Create an empty writer.
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Create an empty writer preallocated for `capacity` bytes.
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: Vec::with_capacity(capacity),
        }
    }

    /// Wrap an existing buffer, appending subsequent writes to its tail.
    pub const fn from_vec(buf: Vec<u8>) -> Self {
        Self { buf }
    }

    /// Borrow the bytes written so far.
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Number of bytes written so far.
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Returns `true` when no bytes have been written.
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Consume the writer and return the underlying byte buffer.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Append raw bytes verbatim.
    pub fn write_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Write a magic prefix followed by a `u16` format version in `endian` byte order.
    pub fn write_header(&mut self, magic: &[u8], version: u16, endian: Endian) {
        self.write_bytes(magic);
        self.write_u16(version, endian);
    }

    /// Write a single byte.
    pub fn write_u8(&mut self, value: u8) {
        self.buf.push(value);
    }

    /// Write a strict boolean byte (`0` for `false`, `1` for `true`).
    pub fn write_bool(&mut self, value: bool) {
        self.write_u8(u8::from(value));
    }

    /// Write a `u16` using explicit `endian` byte order.
    pub fn write_u16(&mut self, value: u16, endian: Endian) {
        match endian {
            Endian::Big => self.write_u16_be(value),
            Endian::Little => self.write_u16_le(value),
        }
    }

    /// Write a big-endian `u16`.
    pub fn write_u16_be(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Write a little-endian `u16`.
    pub fn write_u16_le(&mut self, value: u16) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Write a `u32` using explicit `endian` byte order.
    pub fn write_u32(&mut self, value: u32, endian: Endian) {
        match endian {
            Endian::Big => self.write_u32_be(value),
            Endian::Little => self.write_u32_le(value),
        }
    }

    /// Write a big-endian `u32`.
    pub fn write_u32_be(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Write a little-endian `u32`.
    pub fn write_u32_le(&mut self, value: u32) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Write a `u64` using explicit `endian` byte order.
    pub fn write_u64(&mut self, value: u64, endian: Endian) {
        match endian {
            Endian::Big => self.write_u64_be(value),
            Endian::Little => self.write_u64_le(value),
        }
    }

    /// Write a big-endian `u64`.
    pub fn write_u64_be(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Write a little-endian `u64`.
    pub fn write_u64_le(&mut self, value: u64) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Write a `u128` using explicit `endian` byte order.
    pub fn write_u128(&mut self, value: u128, endian: Endian) {
        match endian {
            Endian::Big => self.write_u128_be(value),
            Endian::Little => self.write_u128_le(value),
        }
    }

    /// Write a big-endian `u128`.
    pub fn write_u128_be(&mut self, value: u128) {
        self.buf.extend_from_slice(&value.to_be_bytes());
    }

    /// Write a little-endian `u128`.
    pub fn write_u128_le(&mut self, value: u128) {
        self.buf.extend_from_slice(&value.to_le_bytes());
    }

    /// Write a bounded `u16` length after enforcing `len <= max_len` and [`checked_u16_len`].
    pub fn write_len_u16(
        &mut self,
        len: usize,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<u16> {
        if len > max_len {
            return Err(Error::invalid_input(
                field,
                format!("length {len} exceeds bound {max_len}"),
            ));
        }
        let wire = checked_u16_len(len, field)?;
        self.write_u16(wire, endian);
        Ok(wire)
    }

    /// Write a bounded `u32` length after enforcing `len <= max_len` and [`checked_u32_len`].
    pub fn write_len_u32(
        &mut self,
        len: usize,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<u32> {
        if len > max_len {
            return Err(Error::invalid_input(
                field,
                format!("length {len} exceeds bound {max_len}"),
            ));
        }
        let wire = checked_u32_len(len, field)?;
        self.write_u32(wire, endian);
        Ok(wire)
    }

    /// Write a `u16`-length-prefixed byte slice bounded by `max_len`.
    pub fn write_bytes_u16(
        &mut self,
        bytes: &[u8],
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<()> {
        self.write_len_u16(bytes.len(), max_len, field, endian)?;
        self.write_bytes(bytes);
        Ok(())
    }

    /// Write a `u32`-length-prefixed byte slice bounded by `max_len`.
    pub fn write_bytes_u32(
        &mut self,
        bytes: &[u8],
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<()> {
        self.write_len_u32(bytes.len(), max_len, field, endian)?;
        self.write_bytes(bytes);
        Ok(())
    }

    /// Write a `u16`-length-prefixed UTF-8 string bounded by `max_len` bytes.
    pub fn write_str_u16(
        &mut self,
        value: &str,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<()> {
        self.write_bytes_u16(value.as_bytes(), max_len, field, endian)
    }

    /// Write a `u32`-length-prefixed UTF-8 string bounded by `max_len` bytes.
    pub fn write_str_u32(
        &mut self,
        value: &str,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<()> {
        self.write_bytes_u32(value.as_bytes(), max_len, field, endian)
    }

    /// Write an optional `u16`-length-prefixed UTF-8 string (`0` for `None`, `1` + string for `Some`).
    pub fn write_opt_str_u16(
        &mut self,
        value: Option<&str>,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<()> {
        match value {
            None => {
                self.write_u8(0);
                Ok(())
            }
            Some(text) => {
                self.write_u8(1);
                self.write_str_u16(text, max_len, field, endian)
            }
        }
    }

    /// Encode any [`Encode`] value into this writer.
    pub fn write<T: Encode + ?Sized>(&mut self, value: &T) -> Result<()> {
        value.encode(self)
    }
}

/// Checked sequential binary reader built on [`ByteCursor`] with explicit endianness,
/// bounded lengths, string/bytes bounds, and contextual [`Error::Corruption`] messages.
#[derive(Clone, Copy, Debug)]
pub struct BinaryReader<'a> {
    cursor: ByteCursor<'a>,
    label: &'static str,
}

impl<'a> BinaryReader<'a> {
    /// Create a reader over `bytes` tagged with `label` for corruption diagnostics.
    pub const fn new(bytes: &'a [u8], label: &'static str) -> Self {
        Self {
            cursor: ByteCursor::new(bytes),
            label,
        }
    }

    /// Wrap an existing [`ByteCursor`] with contextual corruption diagnostics.
    pub const fn from_cursor(cursor: ByteCursor<'a>, label: &'static str) -> Self {
        Self { cursor, label }
    }

    /// Borrow the unread suffix.
    pub const fn remaining(&self) -> &'a [u8] {
        self.cursor.remaining()
    }

    /// Number of unread bytes remaining.
    pub const fn len(&self) -> usize {
        self.cursor.len()
    }

    /// Returns `true` when all bytes have been consumed.
    pub const fn is_empty(&self) -> bool {
        self.cursor.is_empty()
    }

    fn corrupt(&self, detail: &str) -> Error {
        Error::Corruption(format!("corrupt {}: {detail}", self.label))
    }

    /// Consume `len` raw bytes, failing closed with [`Error::Corruption`] on truncation.
    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8]> {
        self.cursor
            .read_slice(len)
            .map_err(|_| self.corrupt("truncated payload"))
    }

    /// Consume an exact `N`-byte array.
    pub fn read_bytes<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.cursor
            .read_bytes::<N>()
            .map_err(|_| self.corrupt("truncated fixed-width field"))
    }

    /// Read and validate an exact magic byte prefix.
    pub fn expect_magic(&mut self, magic: &[u8]) -> Result<()> {
        let actual = self
            .cursor
            .read_slice(magic.len())
            .map_err(|_| self.corrupt("truncated magic header"))?;
        if actual != magic {
            return Err(self.corrupt("invalid magic header"));
        }
        Ok(())
    }

    /// Read and validate `magic`, then decode the trailing `u16` version in `endian` byte order.
    pub fn read_header(&mut self, magic: &[u8], endian: Endian) -> Result<u16> {
        self.expect_magic(magic)?;
        self.read_u16(endian)
    }

    /// Read and validate both `magic` and an exact `expected_version`.
    pub fn expect_header(
        &mut self,
        magic: &[u8],
        expected_version: u16,
        endian: Endian,
    ) -> Result<()> {
        let version = self.read_header(magic, endian)?;
        if version != expected_version {
            return Err(Error::Corruption(format!(
                "corrupt {}: unsupported version {version} (expected {expected_version})",
                self.label
            )));
        }
        Ok(())
    }

    /// Read a single byte.
    pub fn read_u8(&mut self) -> Result<u8> {
        self.cursor
            .read_u8()
            .map_err(|_| self.corrupt("truncated u8"))
    }

    /// Read a strict boolean byte (`0` => `false`, `1` => `true`; all other values fail closed).
    pub fn read_bool(&mut self) -> Result<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(Error::Corruption(format!(
                "corrupt {}: invalid bool tag {other}",
                self.label
            ))),
        }
    }

    /// Read a `u16` in explicit `endian` byte order.
    pub fn read_u16(&mut self, endian: Endian) -> Result<u16> {
        match endian {
            Endian::Big => self.read_u16_be(),
            Endian::Little => self.read_u16_le(),
        }
    }

    /// Read a big-endian `u16`.
    pub fn read_u16_be(&mut self) -> Result<u16> {
        self.cursor
            .read_u16_be()
            .map_err(|_| self.corrupt("truncated u16"))
    }

    /// Read a little-endian `u16`.
    pub fn read_u16_le(&mut self) -> Result<u16> {
        self.cursor
            .read_u16_le()
            .map_err(|_| self.corrupt("truncated u16"))
    }

    /// Read a `u32` in explicit `endian` byte order.
    pub fn read_u32(&mut self, endian: Endian) -> Result<u32> {
        match endian {
            Endian::Big => self.read_u32_be(),
            Endian::Little => self.read_u32_le(),
        }
    }

    /// Read a big-endian `u32`.
    pub fn read_u32_be(&mut self) -> Result<u32> {
        self.cursor
            .read_u32_be()
            .map_err(|_| self.corrupt("truncated u32"))
    }

    /// Read a little-endian `u32`.
    pub fn read_u32_le(&mut self) -> Result<u32> {
        self.cursor
            .read_u32_le()
            .map_err(|_| self.corrupt("truncated u32"))
    }

    /// Read a `u64` in explicit `endian` byte order.
    pub fn read_u64(&mut self, endian: Endian) -> Result<u64> {
        match endian {
            Endian::Big => self.read_u64_be(),
            Endian::Little => self.read_u64_le(),
        }
    }

    /// Read a big-endian `u64`.
    pub fn read_u64_be(&mut self) -> Result<u64> {
        self.cursor
            .read_u64_be()
            .map_err(|_| self.corrupt("truncated u64"))
    }

    /// Read a little-endian `u64`.
    pub fn read_u64_le(&mut self) -> Result<u64> {
        self.cursor
            .read_u64_le()
            .map_err(|_| self.corrupt("truncated u64"))
    }

    /// Read a `u128` in explicit `endian` byte order.
    pub fn read_u128(&mut self, endian: Endian) -> Result<u128> {
        match endian {
            Endian::Big => self.read_u128_be(),
            Endian::Little => self.read_u128_le(),
        }
    }

    /// Read a big-endian `u128`.
    pub fn read_u128_be(&mut self) -> Result<u128> {
        self.cursor
            .read_u128_be()
            .map_err(|_| self.corrupt("truncated u128"))
    }

    /// Read a little-endian `u128`.
    pub fn read_u128_le(&mut self) -> Result<u128> {
        self.cursor
            .read_u128_le()
            .map_err(|_| self.corrupt("truncated u128"))
    }

    /// Read a `u16` length and verify it does not exceed `max_len`.
    pub fn read_len_u16(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<usize> {
        let len = usize::from(self.read_u16(endian)?);
        if len > max_len {
            return Err(Error::Corruption(format!(
                "corrupt {}: {field} length {len} exceeds bound {max_len}",
                self.label
            )));
        }
        Ok(len)
    }

    /// Read a `u32` length and verify it fits in `usize` and does not exceed `max_len`.
    pub fn read_len_u32(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<usize> {
        let raw = self.read_u32(endian)?;
        let len = usize::try_from(raw).map_err(|_| {
            Error::Corruption(format!(
                "corrupt {}: {field} length {raw} exceeds platform usize",
                self.label
            ))
        })?;
        if len > max_len {
            return Err(Error::Corruption(format!(
                "corrupt {}: {field} length {len} exceeds bound {max_len}",
                self.label
            )));
        }
        Ok(len)
    }

    /// Read a `u16`-length-prefixed byte slice bounded by `max_len`.
    pub fn read_bytes_u16(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<&'a [u8]> {
        let len = self.read_len_u16(max_len, field, endian)?;
        self.read_slice(len)
    }

    /// Read a `u32`-length-prefixed byte slice bounded by `max_len`.
    pub fn read_bytes_u32(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<&'a [u8]> {
        let len = self.read_len_u32(max_len, field, endian)?;
        self.read_slice(len)
    }

    /// Read a `u16`-length-prefixed UTF-8 string bounded by `max_len` bytes.
    pub fn read_str_u16(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<&'a str> {
        let bytes = self.read_bytes_u16(max_len, field, endian)?;
        std::str::from_utf8(bytes).map_err(|_| {
            Error::Corruption(format!("corrupt {}: invalid UTF-8 in {field}", self.label))
        })
    }

    /// Read a `u32`-length-prefixed UTF-8 string bounded by `max_len` bytes.
    pub fn read_str_u32(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<&'a str> {
        let bytes = self.read_bytes_u32(max_len, field, endian)?;
        std::str::from_utf8(bytes).map_err(|_| {
            Error::Corruption(format!("corrupt {}: invalid UTF-8 in {field}", self.label))
        })
    }

    /// Read an optional `u16`-length-prefixed UTF-8 string (`0` => `None`, `1` => `Some`).
    pub fn read_opt_str_u16(
        &mut self,
        max_len: usize,
        field: &'static str,
        endian: Endian,
    ) -> Result<Option<&'a str>> {
        match self.read_u8()? {
            0 => Ok(None),
            1 => self.read_str_u16(max_len, field, endian).map(Some),
            other => Err(Error::Corruption(format!(
                "corrupt {}: invalid optional tag {other} for {field}",
                self.label
            ))),
        }
    }

    /// Decode any [`Decode`] value from this reader.
    pub fn read<T: Decode>(&mut self) -> Result<T> {
        T::decode(self)
    }

    /// Verify that no unread trailing bytes remain.
    pub fn finish(self) -> Result<()> {
        self.cursor
            .finish()
            .map_err(|_| self.corrupt("trailing bytes"))
    }
}

/// Build and seal a `magic || version(u16) || body || 32-byte BLAKE3` frame in a single allocation
/// using [`seal_blake3_frame_with`].
pub fn seal_versioned_frame(
    magic: &[u8],
    version: u16,
    endian: Endian,
    body_len_hint: usize,
    write_body: impl FnOnce(&mut BinaryWriter) -> Result<()>,
) -> Result<Vec<u8>> {
    seal_blake3_frame_with(magic, 2usize.saturating_add(body_len_hint), |out| {
        let mut writer = BinaryWriter::from_vec(std::mem::take(out));
        writer.write_u16(version, endian);
        write_body(&mut writer)?;
        *out = writer.into_bytes();
        Ok(())
    })
}

/// Encode and seal an [`Encode`] value into a `magic || version(u16) || body || 32-byte BLAKE3` frame.
pub fn encode_sealed_frame<T: Encode + ?Sized>(
    magic: &[u8],
    version: u16,
    endian: Endian,
    body_len_hint: usize,
    value: &T,
) -> Result<Vec<u8>> {
    seal_versioned_frame(magic, version, endian, body_len_hint, |writer| {
        value.encode(writer)
    })
}

/// Verify a `magic || version(u16) || body || 32-byte BLAKE3` frame via [`verify_blake3_frame`]
/// and return a [`BinaryReader`] positioned at the start of `body`.
pub fn open_sealed_frame<'a>(
    bytes: &'a [u8],
    magic: &[u8],
    expected_version: u16,
    endian: Endian,
    label: &'static str,
) -> Result<BinaryReader<'a>> {
    let body_with_version = verify_blake3_frame(bytes, magic, 2).map_err(|err| match err {
        Error::Corruption(detail) => Error::Corruption(format!("corrupt {label}: {detail}")),
        other => other,
    })?;
    let mut reader = BinaryReader::new(body_with_version, label);
    let version = reader.read_u16(endian)?;
    if version != expected_version {
        return Err(Error::Corruption(format!(
            "corrupt {label}: unsupported version {version} (expected {expected_version})"
        )));
    }
    Ok(reader)
}

/// Verify a `magic || version(u16) || body || 32-byte BLAKE3` frame, decode `T`,
/// and fail closed if any trailing bytes remain.
pub fn decode_sealed_frame<T: Decode>(
    bytes: &[u8],
    magic: &[u8],
    expected_version: u16,
    endian: Endian,
    label: &'static str,
) -> Result<T> {
    let mut reader = open_sealed_frame(bytes, magic, expected_version, endian, label)?;
    let value = T::decode(&mut reader)?;
    reader.finish()?;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readers_cursor_and_sealed_blake3_frame_roundtrip_and_fail_closed() {
        assert_eq!(read_bytes::<3>(b"abc").unwrap(), *b"abc");
        assert!(matches!(read_bytes::<3>(b"ab"), Err(Error::Corruption(_))));
        assert!(matches!(
            read_bytes::<3>(b"abcd"),
            Err(Error::Corruption(_))
        ));
        let wide = 0x0102_0304_0506_0708_090a_0b0c_0d0e_0f10u128;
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
        assert_eq!(
            (
                read_u128_be(&wide.to_be_bytes()).unwrap(),
                read_u128_le(&wide.to_le_bytes()).unwrap()
            ),
            (wide, wide)
        );
        assert!(
            read_u16_be(&[1]).is_err()
                && read_u16_le(&[1; 3]).is_err()
                && read_u32_be(&[1; 3]).is_err()
                && read_u32_le(&[1; 5]).is_err()
        );
        assert!(
            read_u64_be(&[1; 7]).is_err()
                && read_u64_le(&[1; 9]).is_err()
                && read_u128_be(&[1; 15]).is_err()
                && read_u128_le(&[1; 17]).is_err()
        );

        let mut buf = vec![7u8];
        buf.extend_from_slice(&0x1122u16.to_be_bytes());
        buf.extend_from_slice(&0x3344u16.to_le_bytes());
        buf.extend_from_slice(&0x5566_7788u32.to_be_bytes());
        buf.extend_from_slice(&0x99aa_bbccu32.to_le_bytes());
        buf.extend_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
        buf.extend_from_slice(&0x1112_1314_1516_1718u64.to_le_bytes());
        let wide_le = 0x100f_0e0d_0c0b_0a09_0807_0605_0403_0201u128;
        buf.extend_from_slice(&wide.to_be_bytes());
        buf.extend_from_slice(&wide_le.to_le_bytes());
        buf.extend_from_slice(b"gamja");
        let mut c = ByteCursor::new(&buf);
        assert_eq!(
            (
                c.read_u8().unwrap(),
                c.read_u16_be().unwrap(),
                c.read_u16_le().unwrap()
            ),
            (7, 0x1122, 0x3344)
        );
        assert_eq!(
            (c.read_u32_be().unwrap(), c.read_u32_le().unwrap()),
            (0x5566_7788, 0x99aa_bbcc)
        );
        assert_eq!(
            (c.read_u64_be().unwrap(), c.read_u64_le().unwrap()),
            (0x0102_0304_0506_0708, 0x1112_1314_1516_1718)
        );
        assert_eq!(
            (
                c.read_u128_be().unwrap(),
                c.read_u128_le().unwrap(),
                c.read_str(5).unwrap()
            ),
            (wide, wide_le, "gamja")
        );
        assert!(c.is_empty() && c.finish().is_ok());
        assert!(matches!(
            ByteCursor::new(b"xy").finish(),
            Err(Error::Corruption(_))
        ));
        assert!(matches!(
            ByteCursor::new(b"x").read_u16_be(),
            Err(Error::Corruption(_))
        ));

        let (magic, body) = (b"GJTEST01", b"payload-bytes");
        let sealed = seal_blake3_frame(magic, body);
        let sw = seal_blake3_frame_with(magic, body.len(), |out| {
            out.extend_from_slice(body);
            Ok::<(), Error>(())
        })
        .unwrap();
        assert!(sealed == sw && sealed.len() == magic.len() + body.len() + BLAKE3_TRAILER_LEN);
        assert_eq!(
            verify_blake3_frame(&sealed, magic, body.len()).unwrap(),
            body
        );
        assert!(verify_blake3_frame(&sealed, magic, body.len() + 1).is_err());
        assert!(verify_blake3_frame(&sealed, b"BADMAGIC", 0).is_err());
        assert!(verify_blake3_frame(&sealed[..sealed.len() - 1], magic, 0).is_err());
        for off in [magic.len(), sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[off] ^= 0x81;
            assert!(matches!(
                verify_blake3_frame(&bad, magic, 0),
                Err(Error::Corruption(_))
            ));
        }
    }

    #[test]
    fn checked_wire_lengths_succeed_within_bounds_and_fail_closed_on_overflow() {
        assert_eq!(checked_u16_len(0, "entries").unwrap(), 0);
        assert_eq!(
            checked_u16_len(usize::from(u16::MAX), "entries").unwrap(),
            u16::MAX
        );
        let u16_err = checked_u16_len(usize::from(u16::MAX) + 1, "entries").unwrap_err();
        assert!(matches!(u16_err, Error::InvalidInput(_)));
        assert!(u16_err.to_string().contains("entries"));

        assert_eq!(checked_u32_len(0, "mutation").unwrap(), 0);
        assert_eq!(checked_u32_len(4096, "mutation").unwrap(), 4096);
        if usize::BITS > 32 {
            assert_eq!(
                checked_u32_len(u32::MAX as usize, "mutation").unwrap(),
                u32::MAX
            );
            let u32_err = checked_u32_len((u32::MAX as usize) + 1, "mutation").unwrap_err();
            assert!(matches!(u32_err, Error::InvalidInput(_)));
            assert!(u32_err.to_string().contains("mutation"));
        }
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    struct SampleRecord {
        flag: bool,
        tag: u8,
        port_be: u16,
        port_le: u16,
        count_be: u32,
        count_le: u32,
        ts_be: u64,
        ts_le: u64,
        id_be: u128,
        id_le: u128,
        name: String,
        note: Option<String>,
        blob: Vec<u8>,
        big_text: String,
    }

    impl Encode for SampleRecord {
        fn encode(&self, w: &mut BinaryWriter) -> Result<()> {
            w.write_bool(self.flag);
            w.write_u8(self.tag);
            w.write_u16(self.port_be, Endian::Big);
            w.write_u16(self.port_le, Endian::Little);
            w.write_u32(self.count_be, Endian::Big);
            w.write_u32(self.count_le, Endian::Little);
            w.write_u64(self.ts_be, Endian::Big);
            w.write_u64(self.ts_le, Endian::Little);
            w.write_u128(self.id_be, Endian::Big);
            w.write_u128(self.id_le, Endian::Little);
            w.write_str_u16(&self.name, 64, "name", Endian::Little)?;
            w.write_opt_str_u16(self.note.as_deref(), 64, "note", Endian::Big)?;
            w.write_bytes_u32(&self.blob, 128, "blob", Endian::Little)?;
            w.write_str_u32(&self.big_text, 128, "big_text", Endian::Big)?;
            Ok(())
        }
    }

    impl Decode for SampleRecord {
        fn decode(r: &mut BinaryReader<'_>) -> Result<Self> {
            Ok(Self {
                flag: r.read_bool()?,
                tag: r.read_u8()?,
                port_be: r.read_u16(Endian::Big)?,
                port_le: r.read_u16(Endian::Little)?,
                count_be: r.read_u32(Endian::Big)?,
                count_le: r.read_u32(Endian::Little)?,
                ts_be: r.read_u64(Endian::Big)?,
                ts_le: r.read_u64(Endian::Little)?,
                id_be: r.read_u128(Endian::Big)?,
                id_le: r.read_u128(Endian::Little)?,
                name: r.read_str_u16(64, "name", Endian::Little)?.to_owned(),
                note: r
                    .read_opt_str_u16(64, "note", Endian::Big)?
                    .map(str::to_owned),
                blob: r.read_bytes_u32(128, "blob", Endian::Little)?.to_vec(),
                big_text: r.read_str_u32(128, "big_text", Endian::Big)?.to_owned(),
            })
        }
    }

    #[test]
    fn encode_decode_traits_and_sealed_versioned_frames_roundtrip_and_reject_corruption() {
        let record = SampleRecord {
            flag: true,
            tag: 0x5A,
            port_be: 0x1234,
            port_le: 0x5678,
            count_be: 0x0102_0304,
            count_le: 0x0506_0708,
            ts_be: 0x1112_1314_1516_1718,
            ts_le: 0x2122_2324_2526_2728,
            id_be: 0x0011_2233_4455_6677_8899_aabb_ccdd_eeff,
            id_le: 0xff00_ee11_dd22_cc33_bb44_aa55_9966_8877,
            name: "alpha".into(),
            note: Some("optional-note".into()),
            blob: vec![0xDE, 0xAD, 0xBE, 0xEF],
            big_text: "gamja-binary".into(),
        };

        let raw = record.encode_to_vec().unwrap();
        assert_eq!(SampleRecord::decode_exact(&raw, "sample").unwrap(), record);

        // Truncated raw payload must fail closed at every cut point.
        for cut in 0..raw.len() {
            assert!(matches!(
                SampleRecord::decode_exact(&raw[..cut], "sample"),
                Err(Error::Corruption(_))
            ));
        }

        // Trailing bytes must fail closed.
        let mut trailing = raw.clone();
        trailing.push(0x00);
        assert!(matches!(
            SampleRecord::decode_exact(&trailing, "sample"),
            Err(Error::Corruption(_))
        ));

        // Sealed magic + version + BLAKE3 frame roundtrip (both endiannesses and None option).
        let mut none_record = record.clone();
        none_record.flag = false;
        none_record.note = None;
        for endian in [Endian::Big, Endian::Little] {
            let magic = b"GJSC";
            let sealed = encode_sealed_frame(magic, 3, endian, raw.len(), &none_record).unwrap();
            assert_eq!(
                decode_sealed_frame::<SampleRecord>(&sealed, magic, 3, endian, "sample").unwrap(),
                none_record
            );

            // Bad version (re-sealed with another version) must be rejected.
            let wrong_ver = encode_sealed_frame(magic, 4, endian, raw.len(), &none_record).unwrap();
            assert!(matches!(
                decode_sealed_frame::<SampleRecord>(&wrong_ver, magic, 3, endian, "sample"),
                Err(Error::Corruption(_))
            ));

            // Bad magic must be rejected.
            let mut bad_magic = sealed.clone();
            bad_magic[0] ^= 0xFF;
            assert!(matches!(
                decode_sealed_frame::<SampleRecord>(&bad_magic, magic, 3, endian, "sample"),
                Err(Error::Corruption(_))
            ));

            // Truncated frame must be rejected.
            assert!(matches!(
                decode_sealed_frame::<SampleRecord>(
                    &sealed[..sealed.len() - 1],
                    magic,
                    3,
                    endian,
                    "sample"
                ),
                Err(Error::Corruption(_))
            ));

            // Corrupted body or BLAKE3 trailer byte must be rejected.
            for flip_at in [magic.len() + 2, sealed.len() - 1] {
                let mut bad = sealed.clone();
                bad[flip_at] ^= 0x40;
                assert!(matches!(
                    decode_sealed_frame::<SampleRecord>(&bad, magic, 3, endian, "sample"),
                    Err(Error::Corruption(_))
                ));
            }
        }
    }

    #[test]
    fn binary_writer_and_reader_enforce_bounds_headers_utf8_and_strict_tags() {
        let mut w = BinaryWriter::with_capacity(32);
        w.write_header(b"HDR1", 7, Endian::Big);
        assert!(matches!(
            w.write_bytes_u16(&[0u8; 9], 8, "payload", Endian::Big),
            Err(Error::InvalidInput(_))
        ));
        assert!(matches!(
            w.write_bytes_u32(&[0u8; 9], 8, "payload", Endian::Little),
            Err(Error::InvalidInput(_))
        ));
        w.write_str_u16("ok", 8, "name", Endian::Big).unwrap();
        let bytes = w.into_bytes();

        let mut r = BinaryReader::new(&bytes, "hdr-test");
        r.expect_header(b"HDR1", 7, Endian::Big).unwrap();
        assert_eq!(r.read_str_u16(8, "name", Endian::Big).unwrap(), "ok");
        r.finish().unwrap();

        // Wrong header magic/version.
        let mut r_bad_magic = BinaryReader::new(&bytes, "hdr-test");
        assert!(matches!(
            r_bad_magic.expect_header(b"NOPE", 7, Endian::Big),
            Err(Error::Corruption(_))
        ));
        let mut r_bad_ver = BinaryReader::new(&bytes, "hdr-test");
        assert!(matches!(
            r_bad_ver.expect_header(b"HDR1", 8, Endian::Big),
            Err(Error::Corruption(_))
        ));

        // Reader bound rejection on u16 & u32 lengths.
        let over_u16_bytes = 16u16.to_le_bytes();
        let mut over_u16 = BinaryReader::new(&over_u16_bytes, "bound-test");
        assert!(matches!(
            over_u16.read_len_u16(8, "items", Endian::Little),
            Err(Error::Corruption(_))
        ));
        let over_u32_bytes = 16u32.to_be_bytes();
        let mut over_u32 = BinaryReader::new(&over_u32_bytes, "bound-test");
        assert!(matches!(
            over_u32.read_len_u32(8, "items", Endian::Big),
            Err(Error::Corruption(_))
        ));

        // Invalid UTF-8 rejection.
        let mut bad_utf8_w = BinaryWriter::new();
        bad_utf8_w
            .write_bytes_u16(&[0xFF, 0xFE], 8, "utf8", Endian::Little)
            .unwrap();
        let bad_utf8 = bad_utf8_w.into_bytes();
        let mut r_utf8 = BinaryReader::new(&bad_utf8, "utf8-test");
        assert!(matches!(
            r_utf8.read_str_u16(8, "utf8", Endian::Little),
            Err(Error::Corruption(_))
        ));

        // Invalid bool and Option tags must fail closed.
        let mut r_bool = BinaryReader::new(&[2u8], "bool-test");
        assert!(matches!(r_bool.read_bool(), Err(Error::Corruption(_))));
        let mut r_opt = BinaryReader::new(&[2u8], "opt-test");
        assert!(matches!(
            r_opt.read_opt_str_u16(8, "opt", Endian::Little),
            Err(Error::Corruption(_))
        ));
    }
}
