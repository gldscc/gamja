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
}
impl Frame {
    pub fn body(&self) -> &[u8] {
        &self.bytes[4..]
    }
}
pub(super) enum Available {
    Missing,
    Refused,
    Frame(Frame),
}
pub(super) trait Input {
    fn preview(&mut self, inode: u64, shared: &Shared) -> io::Result<Available>;
    fn consume(&mut self, frame: &mut Frame) -> io::Result<()>;
}
pub(super) struct Socket<'a>(pub &'a mut TcpStream);
impl Input for Socket<'_> {
    fn preview(&mut self, inode: u64, shared: &Shared) -> io::Result<Available> {
        let stream = &*self.0;
        pair::receive::nonblocking(stream, || {
            let mut marker = [0u8; 4];
            if stream.peek(&mut marker).ok() != Some(marker.len()) {
                return Ok(Available::Missing);
            }
            let marker = u32::from_be_bytes(marker);
            let length = (marker & 0x7fff_ffff) as usize;
            let limit = shared
                .config
                .max_record_bytes
                .min(shared.config.max_io_bytes as usize + 1024);
            if marker >> 31 == 0 || length > limit {
                return Ok(Available::Missing);
            }
            let wire = length + 4;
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
                return Ok(Available::Missing);
            }
            Ok(Available::Frame(Frame {
                bytes,
                _lease: lease,
            }))
        })
    }
    fn consume(&mut self, frame: &mut Frame) -> io::Result<()> {
        self.0.read_exact(&mut frame.bytes)
    }
}
