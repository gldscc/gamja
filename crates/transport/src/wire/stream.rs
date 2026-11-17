use super::{Decoder, Encoder, FRAME_BYTES, MAX_ERROR, STREAM_MAGIC, VERSION};
use bytes::Bytes;
use model::{Error, Result};
use std::io::{Read, Write};

pub(crate) fn prefix() -> Bytes {
    let mut b = Vec::with_capacity(10);
    b.extend_from_slice(STREAM_MAGIC);
    b.extend_from_slice(&VERSION.to_le_bytes());
    Bytes::from(b)
}
pub(crate) fn data(payload: &[u8]) -> Bytes {
    let mut b = Vec::with_capacity(payload.len() + 5);
    b.push(1);
    b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    b.extend_from_slice(payload);
    Bytes::from(b)
}
pub(crate) fn terminal(result: Result<()>) -> Bytes {
    let (kind, payload) = match result {
        Ok(()) => (0, Vec::new()),
        Err(error) => {
            let mut e = Encoder::raw();
            e.domain_error(&error);
            (2, e.finish().expect("bounded stream error"))
        }
    };
    let mut b = Vec::with_capacity(payload.len() + 5);
    b.push(kind);
    b.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    b.extend_from_slice(&payload);
    Bytes::from(b)
}
pub(crate) fn decode(reader: &mut dyn Read, expected: u64, output: &mut dyn Write) -> Result<()> {
    let mut header = [0u8; 10];
    read_exact(reader, &mut header)?;
    if &header[..8] != STREAM_MAGIC
        || u16::from_le_bytes(header[8..].try_into().unwrap()) != VERSION
    {
        return Err(Error::Corruption("unsupported RPC stream version".into()));
    }
    let mut received = 0u64;
    let mut buffer = vec![0u8; FRAME_BYTES];
    loop {
        let mut frame = [0; 5];
        read_exact(reader, &mut frame)?;
        let length = u32::from_le_bytes(frame[1..].try_into().unwrap()) as usize;
        match frame[0] {
            0 if length == 0 => {
                if received != expected {
                    return Err(Error::Corruption("RPC stream ended at wrong length".into()));
                }
                let mut extra = [0; 1];
                if reader.read(&mut extra).map_err(incomplete)? != 0 {
                    return Err(Error::Corruption("trailing RPC stream bytes".into()));
                }
                return Ok(());
            }
            1 if length > 0 && length <= FRAME_BYTES => {
                received = received
                    .checked_add(length as u64)
                    .ok_or_else(|| Error::Corruption("RPC stream length overflow".into()))?;
                if received > expected {
                    return Err(Error::Corruption(
                        "RPC stream exceeds requested range".into(),
                    ));
                }
                read_exact(reader, &mut buffer[..length])?;
                output.write_all(&buffer[..length])?;
            }
            2 if length <= MAX_ERROR + 8 => {
                read_exact(reader, &mut buffer[..length])?;
                let mut d = Decoder::raw(&buffer[..length])?;
                let error = d.remote_error()?;
                d.finish()?;
                return Err(error);
            }
            _ => return Err(Error::Corruption("invalid RPC stream frame".into())),
        }
    }
}
fn read_exact(reader: &mut dyn Read, bytes: &mut [u8]) -> Result<()> {
    reader.read_exact(bytes).map_err(incomplete)
}
fn incomplete(error: std::io::Error) -> Error {
    Error::OutcomeUnknown(format!("RPC stream incomplete: {}", error.kind()))
}
