# Storage service transport

This crate provides real HTTP/1 TCP servers and synchronous clients for `MetadataPort`, `NamespacePort`, and `BlobPort`. It depends on service contracts and domain values, not a concrete DB, Pack layout, or block-volume backend. Tests run against native `pool::Pool` backends over temporary sparse images.

## Public API

```rust,ignore
let config = transport::ServerConfig::loopback(0, token);
let server = transport::start_metadata(config, metadata_service)?;
let client = transport::MetadataClient::new(server.address(), token)?;
// client implements MetadataPort/NamespacePort and forwards advertised optional capabilities.
server.shutdown()?;
```

`start_metadata` accepts `Arc<dyn NamespacePort + Send + Sync>`; `start_blob` accepts `Arc<dyn BlobPort + Send + Sync>`. Both return `ServerHandle` with `address()` and consuming `shutdown()`. Dropping a handle also signals shutdown. Backend values stay on the server side; no DB transaction, File, path, pointer, or internal storage type crosses the wire.

`MetadataClient::new(address, token)` and `BlobClient::new(address, token)` use defaults. Metadata client construction now performs an authenticated capability request and can fail immediately for an unreachable server, wrong credential, malformed response or older server without capability negotiation. It never silently assumes that a failed capability probe means a basic backend. Blob construction keeps its existing local configuration validation behavior. `with_config(ClientConfig)` permits a different timeout and stream limit. `ClientConfig::new(address, token)` initializes public `address`, `token`, `timeout`, and `max_stream_bytes` fields.

`ServerConfig::loopback(port, token)` defaults to `127.0.0.1`, 16 active connections, 4 backend workers, a 64 GiB stream limit, and a 30-second request deadline. Public fields are `bind`, `token`, `max_connections`, `max_workers`, `max_stream_bytes`, and `request_timeout`. Long transfers need an explicitly suitable timeout; stream size and time limits are independent.

`MetadataClient::decision_outbox()` and `publication_metadata()` return `Some` only for capabilities advertised by the bound backend. Direct `DecisionOutbox`/`NamespacePublication` calls on a client lacking that capability return `InvalidArgument`; unsupported server commands likewise fail explicitly. A basic backend retains `None` behavior. Reconstruct clients after replacing a server with a differently composed backend: capability flags belong to that client/server composition, not a mutable service discovery cache. These are general module-port adapters; the embedded native owner does not require another runtime process.

## Security boundary

Each bound service uses a configured bearer token of 32–256 printable, non-space ASCII bytes. Use a high-entropy generated secret, not a repeated-character test token. Header values containing spaces, CR/LF, or other control bytes are rejected at configuration time. Tokens are never logged or included in wire errors. Verification hashes the supplied credential and uses a constant-time 32-byte comparison. Missing, duplicate, and wrong authorization are rejected before request-body decoding or backend calls.

There is **no TLS in the plaintext loopback adapter** (`ServerConfig::loopback`). Bearer credentials and payload are plaintext on the connection and are restricted strictly to loopback addresses for local dev/tests; all cluster and non-loopback listeners require SPIFFE mTLS via `ServerConfig::mtls` (`AuthMode::MtlsPrincipal` is the default). This is service-to-service authentication, not per-user IAM or dataset authorization. A trusted service credential can invoke the entire bound port and must not be given directly to an untrusted S3/NFS client.

Clients connect only to the configured numeric socket address. Environment proxies and redirects are disabled, avoiding forwarding credentials to a different host. `:7000` uses the `GJRPC01` 16-byte binary multiplexed mTLS protocol over QUIC TLS 1.3 with TCP mux fallback; `:7443` controller control-plane uses `hyper` + `tokio-rustls` HTTPS mTLS.

## Bounds and scheduling

| Resource | Limit |
| --- | --- |
| Request/response headers | 16 KiB; server at most 16 headers |
| Unary request/response | 1 MiB |
| UTF-8 key/prefix/cursor | 4,096 bytes |
| Atomic application metadata | 16 KiB |
| Decision/object batch | 1–128 entries |
| Data stream frame | 64 KiB |
| Stream error detail | 2,048 bytes |
| Upload/download channel | 2 frames per active stream |
| Connections/backend workers | Configured bounded semaphores; no unbounded waiter queue |
| Stream size/deadline | Configured independently; checked before success |

Excess connections are closed without entering a backend. Admitted connections with no worker permit receive a typed `ResourceExhausted` result when HTTP framing permits a response. Hyper connection/header tasks and completed-task bookkeeping remain bounded. Backend calls use a bounded blocking pool; synchronous storage and compression never run directly on the async I/O worker.

Upload bytes flow from Hyper through a two-frame channel into a `Read` adapter; incomplete HTTP bodies fail rather than becoming a normal stream EOF. Read responses flow from the backend `Write` adapter through a two-frame channel to the socket. Neither direction buffers a complete object. Unary metadata messages are intentionally collected only up to their fixed bound. The client hashes upload bytes as it sends them and checks returned receipt identity, length, and digest.

The request deadline also closes slow upload pumps. Shutdown aborts network tasks and gives blocking workers up to the configured timeout to finish. Rust cannot forcibly cancel arbitrary backend blocking I/O: an already-started durable operation may still finish after the caller loses its connection. Query the operation decision before treating a mutation as aborted.

## Protocol

All operations use POST with `Content-Type: application/x-gamja-rpc`. Ordinary metadata calls use `/v1/metadata`; Blob uses `/v1/blob/prepare`, `/v1/blob/read`, and `/v1/blob/apply`. Unknown methods, paths, versions, field tags, trailing bytes, unsupported content encoding, and oversized messages are rejected.

Unary requests start with the 8-byte `GAMJAR01` magic, little-endian u16 version 1, and a command byte. Responses start with `GAMJAS01`, the version, and a success/error byte. Integer fields use explicit little-endian encoding; length-prefixed strings and opaque metadata have independent checked limits. No Rust struct memory layout is serialized.

Metadata commands cover begin, commit, abort, decision, head, bounded scan, operation allocation, conditional delete, bounded list, rename, atomic `commit_object` with application metadata, and `object_metadata`. The unchanged version-1 unary envelope has these additive commands:

| Command | Value | Bounded payload/result |
| --- | --- | --- |
| CAPABILITIES | 13 | Empty request; u8 flags: bit0 outbox, bit1 publication receiver |
| SCAN_OUTBOX | 14 | Optional exclusive dataset/operation cursor + limit 1–128; terminal decisions only |
| ACKNOWLEDGE | 15 | Exact committed/aborted decision; pending/unknown tags rejected |
| LOOKUP_PUBLICATION | 16 | Validated publication identity; optional versioned domain result |
| RESERVE_PUBLICATION | 17 | Same identity; bounded UploadRequest |
| COMMIT_PUBLICATION | 18 | Identity + reserved UploadRequest + prepared receipt; committed object |

Flags with unknown bits are rejected by this client. Older servers do not support command 13 and are explicitly incompatible with new Metadata client construction; existing basic command encodings remain unchanged. Deploy an outbox-aware client with an outbox-enabled server: an older client that never acknowledges notifications can fill the server's bounded delivery queue. There is no history-scan fallback or automatic protocol downgrade.

Outbox scan validates batch size, strictly increasing exclusive cursor order and terminal identities on both sides. ACK checks complete decode before invoking the backend; the backend then compares the exact durable decision, preserving mismatch/NotFound errors and idempotent acknowledgements. `Storage` over these clients acknowledges successful Blob delivery and can drain only the durable bounded outbox. Retained operation history is not scanned by that path.

Publication identity carries dataset/key/request-id/signature, opaque condition and at most 16 KiB application metadata. Lookup results reuse `model::encode_publication_result`/`decode_publication_result`, including their explicit result version and maximum length; no struct layout or unchecked allocation crosses the wire. Clients validate the returned dataset/key/metadata or commit receipt. The remote `Storage.publication()` capability preserves the receiver ledger across namespace deletion/recreation and reply loss; conflicting reuse of an identity is returned as Conflict. No unsafe ordinary-put retry fallback is introduced. `ObjectCondition` uses explicit Any/Missing/Version tags; Version carries all 32 opaque version bytes, preserving delete/recreate ABA protection rather than reducing it to a generation integer.

Blob prepare sends a 35-byte request prefix followed by the raw HTTP streaming body. A successful reply means the backend returned its durable receipt, not merely that the transport consumed bytes. Blob read sends a bounded receipt/range command and returns a versioned stream: DATA frames, followed by exactly one terminal success or typed error frame. Receiving the requested number of bytes alone is **not** success. The client requires the terminal frame and rejects early EOF, oversized frames, wrong length, unsupported versions, and trailing bytes. Backend failure after partial output remains an error.

An unconditional whole-object GET can select and stream the object in one
owner request on `/v1/objects/read`. The owner sends a bounded,
length-prefixed object descriptor before the existing data stream, and both
come from the selected read view. Selection errors use the ordinary RPC error
response before data starts. Explicit version and range reads use the
existing range command.

Every model error variant has a wire tag, including Unauthorized, Conflict, Corruption, ResourceExhausted and OutcomeUnknown. Backend implementation errors and OS I/O detail are sanitized; remote InvalidArgument keeps its variant with a fixed local message rather than allocating leaked `'static` strings. No automatic mutation retry is hidden inside the client.

Operation IDs and durable decisions preserve retry semantics. A dropped prepare reply may leave durable prepared data; a dropped commit reply may hide a completed mutation. Retrying with the same ID/input is allowed by the backend contract, and temporary stripe/worker pressure can require backoff. A transport timeout never authorizes deleting prepared data or reversing COMMITTED.

## Layout and verification

```text
src/
  wire/            bounded versioned value/error codecs and stream frames
  client/
    metadata.rs    negotiated MetadataPort/NamespacePort RPC client
    metadata/      bounded outbox and publication capability forwarding
    blob.rs        streaming BlobPort RPC client
  server/
    metadata.rs    complete decode/validation before domain invocation
    blob.rs        bounded streaming adapters
    auth.rs        token validation and constant-time verification
    limits.rs      bounded body reader/upload pump
  tests/           actual TCP roundtrips, security, streaming, errors, concurrency
```

Tests use real TCP sockets and independent client/server objects. They cover durable prepare/commit/read, namespace operations, atomic opaque attributes and CAS, auth before body/state changes, protocol/header/string bounds, all error variants without backend details, worker/connection admission, truncated/deadline uploads, wrong receipts, late read failures, and dropped prepare/commit replies. Additional actual TCP tests cover capability negotiation/basic backends, terminal outbox scan/ACK and remote Storage uploads leaving the queue empty without any history scan, invalid/unknown acknowledgements, publication reserve/commit reply-loss retry and exact replay after namespace replacement. These are not TLS penetration tests or proof of production p99/RSS targets.
