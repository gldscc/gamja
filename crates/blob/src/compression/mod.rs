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
        let context = if let Some(context) = &mut self.context {
            context
        } else {
            self.context.insert(zstd::bulk::Decompressor::new()?)
        };
        if logical > self.output.capacity() {
            let capacity = logical.next_power_of_two().min(super::chunking::MAX_BYTES);
            self.output.reserve_exact(capacity - self.output.len());
        }
        self.output.resize(logical, 0);
        let length = context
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
    fn reusable_decoder_and_raw_ownership_keep_capacity_bounded() {
        for size in [1, 200000, super::super::chunking::MAX_BYTES] {
            let raw = vec![7; size];
            let pointer = raw.as_ptr();
            let capacity = raw.capacity();
            let moved = decode_owned(RAW, raw, size).unwrap();
            assert_eq!((pointer, capacity), (moved.as_ptr(), moved.capacity()));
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

        let mut compressor = Compressor::new().unwrap();
        let mut decoder = Decoder::new();
        let raw = vec![9; 200000];
        let (codec, encoded) = compressor.encode(&raw).unwrap();
        assert_eq!(codec, ZSTD);
        let first = decoder.decode(codec, encoded, raw.len()).unwrap().as_ptr();
        for _ in 0..16 {
            let decoded = decoder.decode(codec, encoded, raw.len()).unwrap();
            assert_eq!(decoded, raw);
            assert_eq!(first, decoded.as_ptr());
        }
        assert!(decoder.decode(codec, encoded, 1).is_err());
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
        assert_eq!(codec.output.capacity(), 0);
        let (kind, encoded) = codec.encode(&source)?;
        assert_eq!(kind, RAW);
        assert_eq!(encoded.as_ptr(), source.as_ptr());
        assert_eq!(decode(kind, encoded, source.len())?, source);
        assert!(matches!(
            codec.encode(&vec![0; source.len() + 1]),
            Err(Error::InvalidArgument(_))
        ));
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
