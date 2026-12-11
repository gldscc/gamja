//! Checked deterministic binary codec traits ([`Encode`] / [`Decode`])
//! and versioned BLAKE3-sealed frame helpers.

use super::{
    BinaryReader, BinaryWriter, Endian, primitives::seal_blake3_frame_with_prefix,
    verify_blake3_frame,
};
use crate::{Error, Result};

/// Checked deterministic binary encoder.
pub trait Encode {
    /// Encode `self` into `writer`, failing closed on invalid or out-of-bounds fields.
    fn encode(&self, writer: &mut BinaryWriter) -> Result<()>;
}

/// Checked deterministic binary decoder.
pub trait Decode: Sized {
    /// Decode one value from `reader`, failing closed with [`Error::Corruption`] on malformed input.
    fn decode(reader: &mut BinaryReader<'_>) -> Result<Self>;
}

/// Build and seal a `magic || version(u16) || body || 32-byte BLAKE3` frame in a single buffer.
pub fn seal_versioned_frame(
    magic: &[u8],
    version: u16,
    endian: Endian,
    body_len_hint: usize,
    write_body: impl FnOnce(&mut BinaryWriter) -> Result<()>,
) -> Result<Vec<u8>> {
    seal_versioned_frame_with_prefix(&[], magic, version, endian, body_len_hint, write_body)
}

/// Encode a prefix and a sealed frame in the same buffer, hashing only the frame.
/// The body encoder appends to the supplied writer.
pub fn seal_versioned_frame_with_prefix(
    prefix: &[u8],
    magic: &[u8],
    version: u16,
    endian: Endian,
    body_len_hint: usize,
    write_body: impl FnOnce(&mut BinaryWriter) -> Result<()>,
) -> Result<Vec<u8>> {
    seal_blake3_frame_with_prefix(prefix, magic, 2usize.saturating_add(body_len_hint), |out| {
        let mut writer = BinaryWriter::from_vec(std::mem::take(out));
        writer.write_u16(version, endian);
        write_body(&mut writer)?;
        if !writer.as_bytes().starts_with(prefix) {
            return Err(Error::InvalidArgument(
                "frame encoder changed the prefix".into(),
            ));
        }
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
        Error::Corruption(detail) => Error::Corruption(format!("corrupt {label}: {detail}").into()),
        other => other,
    })?;
    let mut reader = BinaryReader::new(body_with_version, label);
    let version = reader.read_u16(endian)?;
    if version != expected_version {
        return Err(Error::Corruption(
            format!("corrupt {label}: unsupported version {version} (expected {expected_version})")
                .into(),
        ));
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
