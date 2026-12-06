//! Thin adapter over [`replication::slab::codec`] for `block::cold` consumers.
use model::{Error, Result, cdc::MAX_BYTES};
use replication::slab::codec::{PooledDecoder, global_codec_pool};

pub const RAW: u8 = 0;
pub const ZSTD: u8 = 1;

pub fn checkout_decoder() -> Result<PooledDecoder<'static>> {
    global_codec_pool().checkout_decoder()
}

pub fn decode_borrowed(
    codec: u8,
    bytes: &[u8],
    logical: usize,
) -> Result<std::borrow::Cow<'_, [u8]>> {
    validate(codec, bytes.len(), logical)?;
    if codec == RAW {
        return Ok(std::borrow::Cow::Borrowed(bytes));
    }
    let mut decoder = checkout_decoder()?;
    Ok(std::borrow::Cow::Owned(decoder.decompress(bytes, logical)?))
}

pub(super) fn validate(codec: u8, stored: usize, logical: usize) -> Result<()> {
    if logical == 0 || logical > MAX_BYTES || stored > MAX_BYTES {
        return Err(Error::Corruption(
            "chunk length exceeds configured bounds".into(),
        ));
    }
    if !matches!(codec, RAW | ZSTD) || (codec == RAW && stored != logical) {
        return Err(Error::Corruption(
            "unsupported chunk codec or raw length".into(),
        ));
    }
    Ok(())
}

pub struct Compressor {
    output: Vec<u8>,
}

impl Compressor {
    pub fn new() -> Result<Self> {
        Ok(Self { output: Vec::new() })
    }

    pub fn encode<'a>(&'a mut self, source: &'a [u8]) -> Result<(u8, &'a [u8])> {
        if source.len() > MAX_BYTES {
            return Err(Error::InvalidArgument(
                "compression input exceeds maximum chunk size".into(),
            ));
        }
        let mut pooled = global_codec_pool().checkout_compressor()?;
        let (compressed, encoded) = pooled.encode_slice(source)?;
        if compressed {
            self.output.clear();
            self.output.try_reserve_exact(encoded.len()).map_err(|_| {
                Error::ResourceExhausted("compression output allocation failed".into())
            })?;
            self.output.extend_from_slice(encoded);
            Ok((ZSTD, &self.output))
        } else {
            Ok((RAW, source))
        }
    }
}

#[derive(Default)]
pub struct Decoder {
    context: Option<PooledDecoder<'static>>,
    output: Vec<u8>,
}

impl Decoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn take_output(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.output)
    }

    pub fn replace_output(&mut self, output: Vec<u8>) -> Result<()> {
        if output.capacity() > MAX_BYTES {
            return Err(Error::InvalidArgument(
                "decoded buffer exceeds chunk bound".into(),
            ));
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
        let decoder = match &mut self.context {
            Some(decoder) => decoder,
            None => self.context.insert(checkout_decoder()?),
        };
        decoder.decompress_into(bytes, logical, &mut self.output)?;
        Ok(&self.output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pooled_facade_roundtrips_zstd_and_raw() -> Result<()> {
        let mut compressor = Compressor::new()?;
        let mut decoder = Decoder::new();
        let repeated = vec![9u8; 64 * 1024];
        let (codec, encoded) = compressor.encode(&repeated)?;
        assert_eq!(codec, ZSTD);
        assert_eq!(decoder.decode(codec, encoded, repeated.len())?, repeated);
        assert!(decoder.decode(codec, encoded, 1).is_err());
        Ok(())
    }
}
