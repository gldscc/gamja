//! ONC RPC over TCP record marking, with a total record and fragment bound.
use crate::wire::{BADXDR, Decoder, Encoder, NfsError, Result, WRONGSEC};
use std::io::{self, IoSlice, Read, Write};

#[cfg(test)]
mod tests;

#[derive(Clone, Debug)]
pub struct Principal {
    pub uid: u32,
    pub gid: u32,
    pub groups: Vec<u32>,
}

pub struct Call<'a> {
    pub xid: u32,
    pub procedure: u32,
    pub principal: Principal,
    pub body: &'a [u8],
}

pub fn read_record(input: &mut impl Read, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut result = Vec::new();
    let mut fragments = 0;
    loop {
        let mut marker = [0; 4];
        let mut read = 0;
        while read < 4 {
            match input.read(&mut marker[read..]) {
                Ok(0) if read == 0 && fragments == 0 => return Ok(None),
                Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
                Ok(n) => read += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        fragments += 1;
        if fragments > 64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "too many RPC fragments",
            ));
        }
        let marker = u32::from_be_bytes(marker);
        let size = (marker & 0x7fffffff) as usize;
        let end = result
            .len()
            .checked_add(size)
            .filter(|n| *n <= max)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "RPC record exceeds limit")
            })?;
        let start = result.len();
        result.resize(end, 0);
        input.read_exact(&mut result[start..])?;
        if marker >> 31 != 0 {
            return Ok(Some(result));
        }
    }
}
pub fn write_record(output: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    let marker = marker(bytes.len())?;
    write_buffers(output, &mut [IoSlice::new(&marker), IoSlice::new(bytes)])
}
/// Send two already durable replies in wire order, without copying either payload.
pub(crate) fn write_pair(output: &mut impl Write, first: &[u8], second: &[u8]) -> io::Result<()> {
    let first_marker = marker(first.len())?;
    let second_marker = marker(second.len())?;
    write_buffers(
        output,
        &mut [
            IoSlice::new(&first_marker),
            IoSlice::new(first),
            IoSlice::new(&second_marker),
            IoSlice::new(second),
        ],
    )
}
fn marker(length: usize) -> io::Result<[u8; 4]> {
    let size = u32::try_from(length)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "RPC reply too large"))?;
    if size > 0x7fffffff {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((size | 0x80000000).to_be_bytes())
}
fn write_buffers(output: &mut impl Write, mut remaining: &mut [IoSlice<'_>]) -> io::Result<()> {
    while !remaining.is_empty() {
        match output.write_vectored(remaining) {
            Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
            Ok(written) => IoSlice::advance_slices(&mut remaining, written),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    output.flush()
}

pub fn decode(bytes: &[u8], root_squash: bool) -> Result<Call<'_>> {
    let mut d = Decoder::new(bytes);
    let xid = d.u32()?;
    if d.u32() != Ok(0) || d.u32() != Ok(2) || d.u32() != Ok(100003) || d.u32() != Ok(4) {
        return Err(NfsError(BADXDR));
    }
    let procedure = d.u32()?;
    let flavor = d.u32()?;
    let credential = d.opaque(400)?;
    let verifier_flavor = d.u32()?;
    let verifier = d.opaque(400)?;
    if verifier_flavor != 0 || !verifier.is_empty() {
        return Err(NfsError(WRONGSEC));
    }
    let mut principal = if flavor == 1 {
        let mut auth = Decoder::new(credential);
        auth.u32()?;
        auth.opaque(255)?;
        let uid = auth.u32()?;
        let gid = auth.u32()?;
        let n = auth.u32()? as usize;
        if n > 16 {
            return Err(NfsError(BADXDR));
        }
        let mut groups = Vec::with_capacity(n);
        for _ in 0..n {
            groups.push(auth.u32()?);
        }
        auth.finish()?;
        Principal { uid, gid, groups }
    } else if flavor == 0 && procedure == 0 && credential.is_empty() {
        Principal {
            uid: 65534,
            gid: 65534,
            groups: Vec::new(),
        }
    } else {
        return Err(NfsError(WRONGSEC));
    };
    if root_squash && principal.uid == 0 {
        principal.uid = 65534;
        principal.gid = 65534;
        principal.groups.clear();
    }
    Ok(Call {
        xid,
        procedure,
        principal,
        body: &bytes[d.position()..],
    })
}
pub fn accepted(xid: u32, status: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Encoder::default();
    out.u32(xid);
    out.u32(1);
    out.u32(0);
    out.u32(0);
    out.u32(0);
    out.u32(status);
    out.fixed(body);
    out.bytes
}
pub fn denied_auth(xid: u32) -> Vec<u8> {
    let mut out = Encoder::default();
    out.u32(xid);
    out.u32(1);
    out.u32(1);
    out.u32(1);
    out.u32(5);
    out.bytes
}

pub fn denied_version(xid: u32) -> Vec<u8> {
    let mut out = Encoder::default();
    for n in [xid, 1, 1, 0, 2, 2] {
        out.u32(n);
    }
    out.bytes
}
