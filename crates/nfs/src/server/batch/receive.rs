//! Preview leaves incompatible records in the socket; leases follow owned allocations.
use super::super::{Shared, pair};
use std::{
    io::{self, Read},
    net::TcpStream,
};

pub(super) const RECORD_OVERHEAD: usize = 1024;

pub(super) struct Frame {
    pub bytes: Vec<u8>,
    pub _lease: Box<dyn Send>,
    pub credit: Option<contracts::admission::Credit>,
}
impl Frame {
    pub fn body(&self) -> &[u8] {
        &self.bytes[4..]
    }
}
pub(super) enum Available {
    MarkerMissing,
    MarkerInvalid,
    BodyShort,
    CreditRefused,
    Refused,
    Frame(Frame),
}
pub(super) enum Marker {
    Missing,
    Invalid,
    Present,
}
pub(super) trait Input {
    fn has_write(&self, _: usize) -> io::Result<Marker> {
        Ok(Marker::Present)
    }
    fn preview(&mut self, inode: u64, shared: &Shared) -> io::Result<Available>;
    fn consume(&mut self, frame: &mut Frame) -> io::Result<()>;
}
pub(super) struct Socket<'a>(pub &'a mut TcpStream);

impl Input for Socket<'_> {
    fn has_write(&self, minimum: usize) -> io::Result<Marker> {
        pair::receive::nonblocking(self.0, || {
            let mut marker = [0; 4];
            if self.0.peek(&mut marker).ok() != Some(marker.len()) {
                return Ok(Marker::Missing);
            }
            let marker = u32::from_be_bytes(marker);
            if marker >> 31 == 1 && (marker & 0x7fff_ffff) as usize >= minimum {
                Ok(Marker::Present)
            } else {
                Ok(Marker::Invalid)
            }
        })
    }
    fn preview(&mut self, inode: u64, shared: &Shared) -> io::Result<Available> {
        let stream = &*self.0;
        pair::receive::nonblocking(stream, || {
            let mut marker = [0u8; 4];
            if stream.peek(&mut marker).ok() != Some(marker.len()) {
                return Ok(Available::MarkerMissing);
            }
            let marker = u32::from_be_bytes(marker);
            let length = (marker & 0x7fff_ffff) as usize;
            let limit = shared
                .config
                .max_record_bytes
                .min(shared.config.max_io_bytes as usize + 1024);
            if marker >> 31 == 0 || length > limit {
                return Ok(Available::MarkerInvalid);
            }
            let wire = length + 4;
            // A short peek would copy bytes that this attempt cannot consume.
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            if rustix::io::ioctl_fionread(stream).is_ok_and(|ready| ready < wire as u64) {
                return Ok(Available::BodyShort);
            }
            let Some(credit) = shared.extra_record_credits(1) else {
                return Ok(Available::CreditRefused);
            };
            let Some(Ok(lease)) = shared
                .fs
                .reserve_write_buffer(inode, wire + RECORD_OVERHEAD)
            else {
                return Ok(Available::Refused);
            };
            let mut bytes = Vec::new();
            if bytes.try_reserve_exact(wire).is_err() || bytes.capacity() > wire {
                return Ok(Available::Refused);
            }
            bytes.resize(wire, 0);
            if stream.peek(&mut bytes).ok() != Some(wire) {
                return Ok(Available::BodyShort);
            }
            Ok(Available::Frame(Frame {
                bytes,
                _lease: lease,
                credit,
            }))
        })
    }
    fn consume(&mut self, frame: &mut Frame) -> io::Result<()> {
        self.0.read_exact(&mut frame.bytes)
    }
}
