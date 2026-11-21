//! Metadata-first whole-object RPC with the shared verified source credits.
use super::{
    ResponseBody, ResponseChunk, STREAM_FRAMES, StreamFinish, Work, copy_stream, reply_error,
    spawn_stream, stream_response, wire,
};
use bytes::Bytes;
use contracts::shard::ReadReply;
use hyper::Response;
use model::io::trace::read_failure;
use model::{Error, Result};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::sync::{mpsc, oneshot};
use tokio_stream::{Stream, wrappers::ReceiverStream};

pub(in crate::server) async fn open_stream(
    permit: Work,
    select: impl FnOnce() -> Result<(Bytes, ReadReply)> + Send + 'static,
) -> Response<ResponseBody> {
    let (ready, selected) = oneshot::channel();
    spawn_stream(permit, move |work| {
        let (prefix, reply) = match select() {
            Ok(selected) => selected,
            Err(error) => {
                read_failure("owner_read_select", 0, 0, &error);
                let _ = ready.send(Err(error));
                return None;
            }
        };
        let length = reply.object.size;
        if length == 0 || !reply.body.supports_frames() {
            let (sender, receiver) = mpsc::channel(STREAM_FRAMES);
            ready
                .send(Ok(stream_response(
                    work.clone(),
                    ReceiverStream::new(receiver),
                )))
                .ok()?;
            return copy_stream(sender, Some(prefix), length, |out| {
                reply.body.copy(0, length, out)
            });
        }

        // Work already reserves MAX_MESSAGE. Only credit bookkeeping is added here.
        let (mut writer, receiver) = match streaming::frame_channel(
            streaming::Config {
                buffer_bytes: wire::FRAME_BYTES,
                buffer_count: STREAM_FRAMES,
            },
            length,
            None,
        ) {
            Ok(channel) => channel,
            Err(error) => {
                let _ = ready.send(Err(error));
                return None;
            }
        };
        let producer = match writer.hold_until_last_frame(Box::new(work.clone())) {
            Ok(producer) => producer,
            Err(error) => {
                let _ = ready.send(Err(error));
                return None;
            }
        };
        let stream = OwnedWire {
            receiver,
            prefix: Some(prefix),
            stream_prefix: Some(wire::stream::prefix()),
            done: false,
        };
        ready.send(Ok(stream_response(work.clone(), stream))).ok()?;
        let result = reply.body.frames(0, length, &mut writer);
        if let Err(error) = &result {
            read_failure(
                "owner_read_body",
                length,
                length.saturating_sub(writer.remaining_bytes()),
                error,
            );
        }
        Some(StreamFinish::Owned(writer, producer, result))
    });
    match selected.await {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => reply_error(error),
        Err(_) => reply_error(Error::Backend(Box::new(io::Error::other(
            "RPC read worker stopped before selection",
        )))),
    }
}

struct OwnedWire {
    receiver: streaming::Receiver,
    prefix: Option<Bytes>,
    stream_prefix: Option<Bytes>,
    done: bool,
}

impl Stream for OwnedWire {
    type Item = ResponseChunk;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<ResponseChunk>> {
        if let Some(prefix) = self.prefix.take().or_else(|| self.stream_prefix.take()) {
            return Poll::Ready(Some(prefix.into()));
        }
        if self.done {
            return Poll::Ready(None);
        }
        let terminal = match ready!(self.receiver.poll_recv(cx)) {
            Some(Ok(bytes)) => {
                let header = wire::stream::data_header(bytes.len());
                return Poll::Ready(Some(ResponseChunk::with_header(header, bytes)));
            }
            Some(Err(error)) => Err(source_error(error)),
            None => Ok(()),
        };
        self.done = true;
        Poll::Ready(Some(wire::stream::terminal(terminal).into()))
    }
}

fn source_error(error: io::Error) -> Error {
    if error.get_ref().is_some_and(|source| source.is::<Error>()) {
        return *error.into_inner().unwrap().downcast::<Error>().unwrap();
    }
    if error.kind() == io::ErrorKind::UnexpectedEof {
        return Error::Corruption("backend range returned wrong length".into());
    }
    Error::Io(error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Buf;
    use contracts::frames::FrameSink;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tokio_stream::StreamExt;

    #[tokio::test]
    async fn framed_wire_lends_unmodified_bytes_and_withholds_late_failure() -> Result<()> {
        #[derive(Clone)]
        struct Held(Arc<AtomicBool>);
        impl Drop for Held {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let frame_bytes = wire::FRAME_BYTES;
        let (mut writer, receiver) = streaming::frame_channel(
            streaming::Config {
                buffer_bytes: frame_bytes,
                buffer_count: STREAM_FRAMES,
            },
            (2 * frame_bytes) as u64,
            None,
        )?;
        let first = Bytes::from(vec![0x13; frame_bytes]);
        let address = first.as_ptr() as usize;
        let released = Arc::new(AtomicBool::new(false));
        let producer = writer.hold_until_last_frame(Box::new(Held(released.clone())))?;
        let run = std::thread::spawn(move || -> Result<()> {
            let _producer = producer;
            let credit = writer.reserve_credit()?;
            writer.push(credit, first)?;
            let credit = writer.reserve_credit()?;
            writer.push(credit, Bytes::from(vec![0xff; frame_bytes]))?;
            writer.finish(Err(io::Error::other(Error::Corruption(
                "late checksum".into(),
            ))));
            Ok(())
        });
        let mut response = OwnedWire {
            receiver,
            prefix: Some(Bytes::from_static(b"metadata")),
            stream_prefix: Some(wire::stream::prefix()),
            done: false,
        };
        assert_eq!(response.next().await.unwrap().chunk(), b"metadata");
        let mut encoded = response.next().await.unwrap().chunk().to_vec();
        assert_eq!(encoded, wire::stream::prefix());
        let mut retained = response.next().await.unwrap();
        let header = wire::stream::data_header(frame_bytes);
        {
            let mut slices = [io::IoSlice::new(&[]); 2];
            assert_eq!(retained.chunks_vectored(&mut slices[..0]), 0);
            assert_eq!(retained.chunks_vectored(&mut slices[..1]), 1);
            assert_eq!(retained.chunks_vectored(&mut slices), 2);
            assert_eq!(&*slices[0], header);
            assert_eq!(slices[1].as_ptr() as usize, address);
            encoded.extend_from_slice(&slices[0]);
            encoded.extend_from_slice(&slices[1]);
        }
        retained.advance(3);
        assert_eq!(retained.chunk(), &header[3..]);
        retained.advance(3);
        assert_eq!(retained.chunk().as_ptr() as usize, address + 1);
        assert_eq!(retained.remaining(), frame_bytes - 1);
        encoded.extend_from_slice(response.next().await.unwrap().chunk());
        assert!(response.next().await.is_none());
        let mut decoded = Vec::new();
        assert!(
            matches!(wire::stream::decode(&mut encoded.as_slice(), (2 * frame_bytes) as u64, &mut decoded), Err(Error::Corruption(message)) if message == "late checksum")
        );
        assert_eq!(decoded.len(), frame_bytes);
        assert!(decoded.iter().all(|&byte| byte == 0x13));
        run.join().unwrap()?;
        assert!(!released.load(Ordering::Acquire));
        drop(retained);
        assert!(released.load(Ordering::Acquire));
        Ok(())
    }
}
