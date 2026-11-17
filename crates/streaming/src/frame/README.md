# Owned read frames

`frame_channel` allocates the configured number of **credits**, without unused payload buffers. Each frame owns one credit until its final `Bytes` clone/slice drops. The native source lends an already verified chunk allocation and splits it into bounded frames. `FrameWriter` holds the final frame behind `finish(Ok(()))`; an error, short source, or unwinding producer never publishes a complete Content-Length before terminal validation.

The caller attaches its read-worker permit with `hold_until_last_frame` and retains the returned `ProducerCompletion` guard in the actual blocking job until source work and cleanup finish. Admission returns only after that guard and every outstanding frame credit are released. Cancellation cannot release admission while the producer is running; producer EOF cannot release it before the final network clone. An empty Receiver may remain alive without occupying a source worker. Data owners drop before their credits.

The fallback `push_copy` allocates its bounded recyclable payload pool lazily. It uses the same credits and requested-memory callback. Native frames never initialize this pool. Zero-length responses allocate no payload/credit reservation; small known ranges reduce frame length and count as in the existing copy channel.

This removes payload copies, not all allocations: a native chunk has a `Bytes::from_owner` owner; each HTTP frame has an opaque credit box and a `Bytes::from_owner` envelope. Channels, metadata, TLS, kernel I/O and filesystem fallback may still allocate/copy. No workers, HTTP limits, configured frame sizes/counts, or durable write behavior change.
