use crate::pool::Pool;
use bytes::Bytes;
use std::{
    io::{self, Write},
    sync::Arc,
};

pub struct Writer {
    sender: tokio::sync::mpsc::Sender<io::Result<Bytes>>,
    pool: Arc<Pool>,
    remaining: u64,
}
impl Writer {
    pub(crate) fn new(
        sender: tokio::sync::mpsc::Sender<io::Result<Bytes>>,
        pool: Arc<Pool>,
        remaining: u64,
    ) -> Self {
        Self {
            sender,
            pool,
            remaining,
        }
    }
    /// Completes the stream, forwarding storage errors and incomplete lengths.
    pub fn finish(self, result: io::Result<()>) {
        let result = result.and_then(|()| {
            if self.remaining == 0 {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "stream producer truncated content",
                ))
            }
        });
        if let Err(error) = result {
            let _ = self.sender.blocking_send(Err(error));
        }
    }
}
impl Write for Writer {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if input.is_empty() {
            return Ok(0);
        }
        if input.len() as u64 > self.remaining {
            return Err(io::Error::other(
                "stream producer exceeded expected content length",
            ));
        }
        let chunk = &input[..input.len().min(self.pool.size())];
        let bytes = self.pool.acquire()?.copy(chunk).map_err(io::Error::other)?;
        self.sender.blocking_send(Ok(bytes)).map_err(|_| {
            io::Error::new(io::ErrorKind::BrokenPipe, "stream consumer disconnected")
        })?;
        self.remaining -= chunk.len() as u64;
        Ok(chunk.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use crate::{Config, channel};
    use std::{
        io::{ErrorKind, Read, Write},
        thread,
    };

    const CONFIG: Config = Config {
        buffer_bytes: 4096,
        buffer_count: 1,
    };

    #[test]
    fn write_publishes_single_bounded_chunk_and_preserves_progress_before_disconnect() {
        let (mut writer, mut rx) = channel(CONFIG, 2 * 4096, None).unwrap();
        let mut input = vec![0xAAu8; 4096];
        input.extend_from_slice(&[0xBBu8; 4096]);

        let written = writer.write(&input).unwrap();
        assert_eq!(written, 4096);

        let first = rx.blocking_recv().unwrap().unwrap();
        assert_eq!(first.as_ref(), &[0xAAu8; 4096]);
        drop(rx);
        drop(first);

        let err = writer.write(&input[written..]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::BrokenPipe);
    }

    #[test]
    fn write_all_streams_multi_chunk_and_reports_disconnect_on_later_chunk() {
        let mut input = vec![0x11u8; 4096];
        input.extend_from_slice(&[0x22u8; 4096]);

        let (mut writer, rx) = channel(CONFIG, input.len() as u64, None).unwrap();
        let producer_input = input.clone();
        let producer = thread::spawn(move || {
            writer.write_all(&producer_input).unwrap();
            writer.finish(Ok(()));
        });
        let mut output = Vec::new();
        rx.into_reader().read_to_end(&mut output).unwrap();
        producer.join().unwrap();
        assert_eq!(output, input);

        let (mut writer, mut rx) = channel(CONFIG, input.len() as u64, None).unwrap();
        let producer_input = input.clone();
        let producer = thread::spawn(move || writer.write_all(&producer_input).unwrap_err().kind());
        let first = rx.blocking_recv().unwrap().unwrap();
        assert_eq!(first.as_ref(), &[0x11u8; 4096]);
        drop(rx);
        drop(first);
        assert_eq!(producer.join().unwrap(), ErrorKind::BrokenPipe);
    }

    #[test]
    fn write_preserves_empty_and_oversized_length_checks() {
        let cfg = Config {
            buffer_bytes: 4096,
            buffer_count: 2,
        };
        let (mut writer, rx) = channel(cfg, 5000, None).unwrap();
        assert_eq!(writer.write(b"").unwrap(), 0);
        assert!(writer.write(&[1u8; 5001]).is_err());

        let first = writer.write(&[2u8; 5000]).unwrap();
        assert_eq!(first, 4096);
        assert!(writer.write(&[3u8; 905]).is_err());

        let second = writer.write(&[3u8; 904]).unwrap();
        assert_eq!(second, 904);
        writer.finish(Ok(()));

        let mut output = Vec::new();
        rx.into_reader().read_to_end(&mut output).unwrap();
        let mut expected = vec![2u8; 4096];
        expected.extend_from_slice(&[3u8; 904]);
        assert_eq!(output, expected);
    }
}
