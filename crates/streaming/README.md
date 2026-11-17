# Bounded stream bridge

S3 downloads, registry downloads, and registry upload composition share this bridge.
It copies into a fixed pool once, then transfers `Bytes` owners without another
payload copy. A slot is reusable only after the last clone or slice is dropped,
including frames retained by the HTTP body consumer.

The configured count includes producer, queued, and consumer-held payloads. With
64 KiB × 2, their combined payload capacity is at most 128 KiB per bridge, rather
than two queued buffers plus separate producer and consumer buffers. Known short
responses reduce both buffer length and count: a 4 KiB response uses one 4 KiB
slot. Empty responses allocate no payload buffers.

Admission reserves that effective payload capacity plus 4096 + 256 × slot count
bytes for conservative bookkeeping before creating buffers. The reservation
remains until the final owner is dropped. This bounds requested bridge memory;
it is not an RSS guarantee or an accounting of kernel socket buffers, storage
decoding buffers, allocator rounding, or every library allocation. `Bytes` owner
metadata may allocate for each frame; payload allocations are reused.

Dropping the receiver closes the pool and wakes a blocked producer. Consumers
validate the exact expected byte length, including premature producer exit.
Synchronous composition must drop its reader before joining its producer if the
destination fails. Producers and synchronous readers run outside async runtime
worker threads; asynchronous receivers use `recv().await`.

The safe ownership mechanism is documented by
[`Bytes::from_owner`](https://docs.rs/bytes/latest/bytes/struct.Bytes.html#method.from_owner).
Tests cover retained slices, slow consumers, cancellation, a single buffer,
truncated/oversized producers, admission failure, and reservation lifetime.
