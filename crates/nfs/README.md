# NFSv4 gateway

This crate implements NFS **v4.0**, minor version 0, over TCP. It does not use an NFSv3 server and does not advertise v4.1 sessions. Wire definitions follow [RFC 7531](https://www.rfc-editor.org/rfc/rfc7531), with state/operation semantics from [RFC 7530](https://www.rfc-editor.org/rfc/rfc7530).

```rust,ignore
let config = nfs::Config::new("/var/lib/gamja/nfs-state");
let server = nfs::Server::bind("127.0.0.1:2049", filesystem, config)?.start()?;
// Keep the server alive while serving; shutdown also releases backend open references.
server.shutdown()?;
```

`filesystem` is an `Arc<dyn nfs::FileSystem>`. The backend owns persistent inode identities, directory entries, attributes, file data and atomic directory operations. An inode/generation filehandle remains valid across rename and daemon restart. Filehandle authentication keys, restart incarnation and eligible recovery-client identities are persisted in the gateway's dedicated state directory.

## Native protocol persistence and planned main handoff

Native mode uses `Config::with_state_store(Arc<dyn contracts::StateStore>)`. Recovery records, signing key and handoff state belong to the same storage authority as user data. This path does not create a state directory, lock file or snapshot file. `Config::new(path)` remains an explicit file-reference backend for tests and development; its records are private files and its directory is single-owner locked.

Ordinary `Server::bind` is crash recovery: it advances the persisted boot epoch/write verifier, invalidates old stateids and establishes reclaim grace. It does **not** silently treat an old handoff snapshot as live state. Planned transfer is explicit:

1. The application suspends filesystem orphan reclamation and stops/drains other data authorities as appropriate.
2. Call `RunningServer::freeze(timeout)`. It closes protocol admission, waits for current COMPOUND and maintenance activity, then durably stores a bounded full snapshot and CAS-publishes its frozen owner-instance marker. New commands receive DELAY; RPC NULL remains available. A timeout/error leaves admission paused. The timeout governs admission drain, not a hard upper bound on synchronous storage flush time.
3. Preserve the returned `HandoffToken` (fixed 64-byte encode/decode). `export_handoff` can retrieve the bounded snapshot **before** the underlying pool is drained. `Server::import_handoff` validates and imports it into an empty compatible state authority when a controlled copy is required; importing identical bytes is idempotent.
4. The application checkpoints/drains the pool and releases old physical ownership. Shut down the old gateway; its runtime backend references close without deleting grace-protected orphan data.
5. Use `Server::bind_handoff(address, filesystem, config, token)` on the successor. It validates export identity, policy, checksums, lengths/counts and state graph; restores backend open references before admission; then CAS-consumes the frozen marker. Client IDs, stateids, locks, owner sequence/replay state, filehandle signing key, write verifier and bounded RPC replay cache are preserved. Clients reconnect their TCP transport.

The snapshot is a custom, versioned format capped at 16 MiB, preflight-counted before its main allocation. Every opaque value/count is validated before copying/allocating. It includes actual clients, open/lock owners and ranges, counters, replay replies, lease ages and grace remainder. It does not reload the full filesystem inode catalog. Lease time elapsed during transfer is deducted; expired leases are not refreshed. Backwards wall-clock movement is rejected conservatively, so hosts need a compatible time basis for planned continuity. Permission/export policy changes are rejected during import rather than replaying replies under different security semantics.

`resume()` cancels a paused handoff only while the same durable owner instance still owns the marker. After successor consumption on the **same StateStore authority**, the old server cannot resume or reuse the token. A failed backend open-reference restore closes references already acquired and leaves the token retryable. Successful restore/cancellation removes the consumed snapshot best-effort; a failed cleanup may leave an unreachable record for maintenance.

Export/import into a **different copied StateStore** does not let the old authority observe consumption in the new one. The application must permanently drain/fence the old main before activating the copied target. Owner-record CAS is not physical device fencing and does not authorize two raw writers. The parent raw owner controls exclusive device access and handoff ordering. Snapshot exports contain signing material and cached user replies and must be handled as protected state.

No callback/state/lease maintenance mutates a frozen protocol image. Administrative freeze/resume operations are serialized. Filesystem reclamation remains the application's lifecycle responsibility: it must stay suspended until references have been restored or crash grace has completed. This crate does not claim Kubernetes zero-downtime, tested CSI behavior or hardware fencing.

## Implemented wire behavior

- ONC RPC/TCP record fragmentation, NULL and v4.0 COMPOUND; current/saved filehandles and first-error termination.
- SETCLIENTID/CONFIRM, RENEW, bounded open-owner sequence/replay state, OPEN/OPEN_CONFIRM/DOWNGRADE/CLOSE and share reservations.
- LOOKUP/LOOKUPP, GETFH/GETATTR/SETATTR, ACCESS, SECINFO and VERIFY/NVERIFY.
- READ, WRITE and COMMIT. The backend's write contract is FILE_SYNC4, and the server reports that stronger stability even for UNSTABLE4 requests.
- READDIR with cookies/change verifier, CREATE directory/symlink, READLINK, LINK, REMOVE and RENAME.
- Byte-range LOCK/LOCKT/LOCKU and RELEASE_LOCKOWNER, overlap conflicts and POSIX range replacement/splitting.
- Lease expiry, changed restart verifier, stale stateid rejection, reboot grace and eligible CLAIM_PREVIOUS/lock reclaim.
- Bounded replay cache, clients, owners, open/lock state, total lock ranges, connections, frames, operation count, read/write bytes and directory batches. No inode/path catalog is held by the gateway.

Delegations are never granted, and named-attribute directories and device/socket/FIFO creation are unsupported with explicit protocol errors. The server intentionally exposes only its configured export root and requires stable backend identities. All modifying backend calls must be durable before successful return. `open`/`close` preserve unlink-while-open data; the backend must recover orphan inodes conservatively after a process crash and defer reaping past the server's grace interval.

## Pure READ and replay memory

An exactly parsed AUTH_SYS v4.0 `COMPOUND(PUTFH, READ)` is re-dispatched rather than
stored in the whole-RPC replay cache. The preflight borrows bounded XDR slices;
malformed framing/auth, another minor version, extra operations or trailing bytes
use the existing cache path. Every uncached read still validates the handle,
stateid/UID, permissions and lease through the normal dispatcher under its existing
state/filesystem locks. The request remains in freeze/drain admission until I/O
finishes; there is no parallel state-lock drop or inode-lifetime change.

This removes retained pure-READ file bodies and their replay-response clone.
Mixed compounds and mutating/state-owner operations keep the existing complete
RPC and owner-seqid replay handling. A planned handoff from an older compatible
server can still contain bounded historical cached replies; unknown entries are
not silently discarded.

Re-executing this exact read-only shape is an inference from
[RFC7530 PUTFH](https://www.rfc-editor.org/rfc/rfc7530.html#section-16.20.4),
[READ checks](https://www.rfc-editor.org/rfc/rfc7530.html#section-16.23.4) and
[owner replay rules](https://www.rfc-editor.org/rfc/rfc7530.html#section-9.1.9),
not a claim that every COMPOUND is idempotent. Intervening data, permission or
state changes can change a read response. Tests reconnect/repeat the same pure
read after such changes and retain exact mutation/mixed-compound replies. Clients
must still follow [TCP retry restrictions](https://www.rfc-editor.org/rfc/rfc7530.html#section-3.1.1).

## Security boundary

Only AUTH_SYS is supported for filesystem operations. The default peer policy permits exact loopback addresses and root squash is enabled. AUTH_NONE is accepted only for the RPC NULL procedure. Unsupported authentication, including RPCSEC_GSS, is rejected.

Client IDs identify a client machine incarnation and shared lease; they are not
bound to every calling process's UID. SETCLIENTID_CONFIRM retains the establishment
credential check. Open/lock owners, sequence/reply caches and stateid reuse are
additionally bound to their AUTH_SYS UID; a different UID cannot reuse that state
or bypass share reservations. RENEW accepts the establishment principal or a UID
with an open on that client. Planned handoff payloads use `GAMJAH02` to preserve
this ownership; `GAMJAH01` snapshots are rejected, never assigned a default UID.
Normal cold restart keeps the existing control record and starts ordinary reclaim
grace with a new stateid epoch.

AUTH_SYS is an asserted UID/GID, not cryptographic user authentication. This implementation is for explicitly trusted peers and is **not full RFC 7530 security-mechanism conformance**, which requires RPCSEC_GSS/Kerberos support. Exposing it to an untrusted network is outside this support boundary. Root squash does not stop a trusted peer from asserting another nonzero UID. Initialize export ownership/modes deliberately; a root-owned mode-755 export is not writable by squashed or ordinary users.

## Verification and limits

`cargo test -p nfs` exercises actual TCP using the independent NFSWolf `nfs-v4` request/response codecs and its published `Nfs4Client`/`DirectTransport`. Tests cover stateful I/O, rename-preserved filehandles, directory/link/attribute operations, open-unlink lifetime, locks and replays, restart/grace/reclaim, read-only/squash/peer limits and malformed RPC framing. Native handoff tests use an atomic in-memory StateStore, including reconnect with existing IDs/locks/verifier, cached mutation replay, successor CAS/token reuse rejection, corruption/length bombs, failed restore cleanup, drain timeout, ambiguous frozen-marker replies and lease expiry. The test filesystem is an in-memory fixture; the application supplies the persistent storage adapter.

A Linux6.8 arm64 kernel NFSv4.0 mount and file I/O were verified through an isolated
Docker/Colima image-backed deployment; see [the runtime record](../../deploy/compose/NFS-VERIFICATION.md).
No macOS kernel mount was tested. No general NFSv4 interoperability, power-loss, throughput, p99 or 30 MB RSS result is claimed. The implementation serializes COMPOUND execution for correctness; workload performance and broader client compatibility require validation. `nfs-v4`, ONC client libraries and Tokio are dev-only independent test clients, not runtime gateway dependencies.

Source responsibilities: `wire/` validates XDR and attributes, `rpc/` handles RPC records and AUTH_SYS, `state/` owns bounded protocol/recovery state, `filesystem/` defines the persistence contract, `server/` owns serving and operation execution.
