use model::{Error, Result};

pub const RAW: u8 = 0;
pub const ZSTD: u8 = 1;

pub struct Compressor {
    context: zstd::bulk::Compressor<'static>,
    output: Vec<u8>,
}

impl Compressor {
    pub fn new() -> Result<Self> {
        Ok(Self {
            context: zstd::bulk::Compressor::new(1)?,
            output: Vec::new(),
        })
    }

    pub fn encode<'a>(&'a mut self, source: &'a [u8]) -> Result<(u8, &'a [u8])> {
        if source.len() > super::chunking::MAX_BYTES {
            return Err(Error::InvalidArgument(
                "compression input exceeds maximum chunk size",
            ));
        }
        self.output.clear();
        // Zstd writes into capacity; do not initialize an output-length buffer first.
        // After clear, reserve's additional length is the full bound, not bound minus capacity.
        self.output
            .try_reserve_exact(zstd::zstd_safe::compress_bound(source.len()))
            .map_err(|_| Error::ResourceExhausted("compression output allocation failed".into()))?;
        self.context.compress_to_buffer(source, &mut self.output)?;
        if self.output.len() < source.len() {
            Ok((ZSTD, &self.output))
        } else {
            Ok((RAW, source))
        }
    }
}

fn validate(codec: u8, stored: usize, logical: usize) -> Result<()> {
    if logical == 0 || logical > super::chunking::MAX_BYTES || stored > super::chunking::MAX_BYTES {
        return Err(Error::Corruption(
            "chunk length exceeds configured bounds".into(),
        ));
    }
    if !matches!(codec, RAW | ZSTD) || codec == RAW && stored != logical {
        return Err(Error::Corruption(
            "unsupported chunk codec or raw length".into(),
        ));
    }
    Ok(())
}

/// Borrow RAW bytes; compressed bytes are decoded within the logical-size bound.
pub fn decode_borrowed(
    codec: u8,
    bytes: &[u8],
    logical: usize,
) -> Result<std::borrow::Cow<'_, [u8]>> {
    validate(codec, bytes.len(), logical)?;
    if codec == RAW {
        return Ok(std::borrow::Cow::Borrowed(bytes));
    }
    let decoded = zstd::bulk::decompress(bytes, logical)
        .map_err(|error| Error::Corruption(format!("invalid Zstd chunk: {error}")))?;
    if decoded.len() != logical {
        return Err(Error::Corruption("decoded length mismatch".into()));
    }
    Ok(std::borrow::Cow::Owned(decoded))
}

/// Transfer the existing RAW allocation instead of copying an already owned payload.
pub fn decode_owned(codec: u8, bytes: Vec<u8>, logical: usize) -> Result<Vec<u8>> {
    validate(codec, bytes.len(), logical)?;
    if codec == RAW {
        return Ok(bytes);
    }
    Ok(decode_borrowed(codec, &bytes, logical)?.into_owned())
}

pub fn decode(codec: u8, bytes: &[u8], logical: usize) -> Result<Vec<u8>> {
    Ok(decode_borrowed(codec, bytes, logical)?.into_owned())
}

/// One range-local context and decoded buffer. RAW initializes neither allocation.
#[derive(Default)]
pub struct Decoder {
    context: Option<zstd::bulk::Decompressor<'static>>,
    output: Vec<u8>,
}
impl Decoder {
    pub fn new() -> Self {
        Self::default()
    }
    /// Transfer verified output ownership while retaining the range-local codec context.
    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }
    pub fn replace_output(&mut self, output: Vec<u8>) -> Result<()> {
        if output.capacity() > super::chunking::MAX_BYTES {
            return Err(Error::InvalidArgument("decoded buffer exceeds chunk bound"));
        }
        self.output = output;
        Ok(())
    }
    pub fn decode<'a>(
        &'a mut self,
        codec: u8,
        bytes: &'a [u8],
        logical: usize,
    ) -> Result<&'a [u8]> {
        validate(codec, bytes.len(), logical)?;
        if codec == RAW {
            return Ok(bytes);
        }
        if self.context.is_none() {
            self.context = Some(zstd::bulk::Decompressor::new()?);
        }
        if logical > self.output.capacity() {
            let capacity = logical.next_power_of_two().min(super::chunking::MAX_BYTES);
            self.output.reserve_exact(capacity - self.output.len());
        }
        self.output.resize(logical, 0);
        let length = self
            .context
            .as_mut()
            .unwrap()
            .decompress_to_buffer(bytes, &mut self.output[..])
            .map_err(|error| Error::Corruption(format!("invalid Zstd chunk: {error}")))?;
        if length != logical {
            return Err(Error::Corruption("decoded length mismatch".into()));
        }
        Ok(&self.output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn owned_raw_moves_and_borrowed_raw_preserves_the_existing_allocation() {
        for size in [1, 200000, super::super::chunking::MAX_BYTES] {
            let raw = vec![7; size];
            let pointer = raw.as_ptr();
            let capacity = raw.capacity();
            let moved = decode_owned(RAW, raw, size).unwrap();
            assert_eq!(pointer, moved.as_ptr());
            assert_eq!(capacity, moved.capacity());
            let borrowed = decode_borrowed(RAW, &moved, size).unwrap();
            assert!(matches!(borrowed, std::borrow::Cow::Borrowed(_)));
            assert_eq!(borrowed.as_ptr(), moved.as_ptr());
        }
        assert!(decode_owned(RAW, vec![0; 3], 4).is_err());
        assert!(decode_borrowed(RAW, b"", 0).is_err());
        assert!(
            decode_owned(
                RAW,
                vec![0; super::super::chunking::MAX_BYTES + 1],
                super::super::chunking::MAX_BYTES + 1
            )
            .is_err()
        );
    }
    #[test]
    fn compressor_output_tracks_actual_chunk_bound_and_preserves_raw_borrowing() {
        let mut compressor = Compressor::new().unwrap();
        assert_eq!(
            compressor.output.capacity(),
            0,
            "no maximum-sized output at construction"
        );
        let mut raw = vec![0; 65536];
        blake3::Hasher::new()
            .update(b"bounded-codec-output-test")
            .finalize_xof()
            .fill(&mut raw);
        let (codec, encoded) = compressor.encode(&raw).unwrap();
        assert_eq!(codec, RAW);
        assert_eq!(
            encoded.as_ptr(),
            raw.as_ptr(),
            "RAW still borrows caller bytes"
        );
        assert_eq!(decode(codec, encoded, raw.len()).unwrap(), raw);
        let bound = zstd::zstd_safe::compress_bound(raw.len());
        assert_eq!(bound, 65824);
        assert_eq!(compressor.output.capacity(), bound);
        let pointer = compressor.output.as_ptr();
        for length in [32768, 65536, 1, 16384] {
            let source = vec![7; length];
            let (codec, encoded) = compressor.encode(&source).unwrap();
            assert_eq!(decode(codec, encoded, length).unwrap(), source);
            assert_eq!(compressor.output.capacity(), bound);
            assert_eq!(compressor.output.as_ptr(), pointer);
        }
        let source = vec![8; super::super::chunking::MAX_BYTES];
        let (codec, encoded) = compressor.encode(&source).unwrap();
        assert_eq!(decode(codec, encoded, source.len()).unwrap(), source);
        let maximum = zstd::zstd_safe::compress_bound(source.len());
        assert_eq!(maximum, 263168);
        assert_eq!(compressor.output.capacity(), maximum);
        let pointer = compressor.output.as_ptr();
        let length = compressor.output.len();
        assert!(matches!(
            compressor.encode(&vec![0; source.len() + 1]),
            Err(Error::InvalidArgument(_))
        ));
        assert_eq!(
            compressor.output.len(),
            length,
            "oversized input rejected before changing output"
        );
        assert_eq!(compressor.output.as_ptr(), pointer);
        let (codec, encoded) = compressor.encode(b"").unwrap();
        assert_eq!(codec, RAW);
        assert!(encoded.is_empty());
        assert_eq!(compressor.output.capacity(), maximum);
    }

    #[test]
    fn reusable_decoder_keeps_payload_capacity_bounded_and_reuses_equal_size_buffers() {
        let mut compressor = Compressor::new().unwrap();
        let mut decoder = Decoder::new();
        let raw = vec![9; 200000];
        let (codec, encoded) = compressor.encode(&raw).unwrap();
        assert_eq!(codec, ZSTD);
        let first = decoder.decode(codec, encoded, raw.len()).unwrap().as_ptr();
        let mut growths = 1;
        for _ in 0..100 {
            let capacity = decoder.output.capacity();
            let decoded = decoder.decode(codec, encoded, raw.len()).unwrap();
            assert_eq!(decoded, raw);
            assert_eq!(first, decoded.as_ptr());
            growths += usize::from(decoder.output.capacity() != capacity);
        }
        assert_eq!(
            growths, 1,
            "one decoded payload allocation across101 chunks"
        );
        assert!(decoder.decode(codec, encoded, 1).is_err());
        for size in [220000, 16384, super::super::chunking::MAX_BYTES] {
            let raw = vec![5; size];
            let (codec, encoded) = compressor.encode(&raw).unwrap();
            assert_eq!(decoder.decode(codec, encoded, size).unwrap(), raw);
            assert!(decoder.output.capacity() <= super::super::chunking::MAX_BYTES);
        }
        assert!(decoder.decode(ZSTD, b"corrupt", 16).is_err());
        let mut raw_only = Decoder::new();
        assert_eq!(
            raw_only.decode(RAW, b"raw", 3).unwrap().as_ptr(),
            b"raw".as_ptr()
        );
        assert!(raw_only.context.is_none());
        assert_eq!(raw_only.output.capacity(), 0);
    }

    #[test]
    fn compression_has_raw_fallback_and_bounded_decompression() -> Result<()> {
        let mut source = vec![0u8; crate::chunking::MAX_BYTES];
        let mut state = 7u64;
        for byte in &mut source {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state as u8;
        }
        let mut codec = Compressor::new()?;
        let (kind, encoded) = codec.encode(&source)?;
        assert_eq!(kind, RAW);
        assert_eq!(decode(kind, encoded, source.len())?, source);
        let repeated = vec![3u8; crate::chunking::MAX_BYTES];
        let (kind, encoded) = codec.encode(&repeated)?;
        assert_eq!(kind, ZSTD);
        assert!(matches!(
            decode(kind, encoded, 1),
            Err(Error::Corruption(_))
        ));
        assert_eq!(decode(kind, encoded, repeated.len())?, repeated);
        Ok(())
    }
}
