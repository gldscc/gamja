# Embedded OCI/Docker registry

`registry` adapts `ObjectService` and `StateStore` to OCI Distribution v1.1.1-style HTTP operations. It owns no database and stores layer bytes unchanged: OCI SHA256 identifies the exact uploaded representation, independently of the native backend's BLAKE3 chunk deduplication. Native composition uses private protocol roles; repository membership is never inferred from another repository's content digest.

## API and authentication boundary

```rust,ignore
let mut config = registry::Config::new(dataset, spool_directory);
config.public_origin = Some("https://registry.example.com".into());
config.memory_reserve = Some(native_memory_reservation);
let gateway = registry::Gateway::new(objects, records, config, authorizer)?;
gateway.serve(listener, shutdown_signal).await?;
gateway.quiesce(timeout).await?;
```

The required async `Authorizer` receives the real peer IP, headers, optional repository and `Discover`/`Pull`/`Push`/`Delete`/`Catalog` action. It returns a stable principal or denies access. `None` produces401 with a validated challenge; provider errors produce403 without soliciting credentials. This crate does not parse OIDC JWTs or grant anonymous access by default. Native integration uses the separately configured Basic role-alias/external JWT policy over verified HTTPS proxy transport; local admin and S3 policies give no implicit registry grant. TLS termination and trusted-peer/Host checks belong to the supplied integration.

## Implemented operations and profile

The adapter implements `/v2/`, blob HEAD/GET with single HTTP ranges, monolithic POST/PUT and resumable PATCH uploads, upload GET status/cancel, cross-repository mount with source-pull/destination-push checks and202 fallback, OCI image/index and Docker schema2 manifest PUT/GET/HEAD by tag or digest, paginated tags, blob/tag/manifest deletion, referrers with artifactType filtering, and the Docker catalog extension. SHA256 is the supported digest algorithm. Manifest bytes are preserved exactly, including whitespace; unknown JSON extensions are skipped, not retained as arbitrary trees. Known descriptor dependencies are checked, while a missing subject is accepted. Digest deletion removes the live manifest record, invalidating every alias immediately; incarnations prevent deleted aliases from resurrecting on repush.

The target rules and conformance categories are recorded in the [versioned OCI specification](https://github.com/opencontainers/distribution-spec/blob/v1.1.1/spec.md). Its manifest-size recommendation is at least4 megabytes, not a mandatory4MiB constant; our default/floor4MiB follows that recommendation. The [official conformance runner](https://github.com/opencontainers/distribution-spec/tree/v1.1.1/conformance) must be run for each claimed workflow category; implementation/tests alone are not official certification. Native Docker/OCI execution evidence belongs to the deployment validation report, not an inferred claim here.

## Persistence and crash ordering

Each repository has independent immutable object references for blobs/manifests; the storage engine may deduplicate their chunks. Deleting one repository reference never deletes another repository's reference. Upload state holds only offsets/counts and per-part records, not a growing RAM part list. Each HTTP chunk is completely received and validated in a bounded-quota temporary spool **before** object storage is invoked, so client disconnects cannot create native pending preparations.

Upload headers and session identity, owner, expiry, phase, offset, declared length and known part/size limits are checked before polling the body or emitting100 Continue. Publication rechecks authoritative state under the upload lock after reception, so a concurrent append cannot invalidate the first check silently. Unknown chunked lengths defer only checks requiring actual bytes. Spools create a temporary file on the first nonempty data frame; empty PATCH and final PUT requests require no temporary-file create/reopen/flush, including chunked empty retries.

A durable intent reserves quota before publishing each private part object. Offset/part publication removes that intent atomically; a lost reply never advances the reported offset without durable data. Finalization freezes the session and verifies aggregate SHA256 during the one actual copy through a bounded channel. A digest mismatch is delivered as a terminal reader error before clean EOF. The small native path rejects that error before publication; the streaming fallback cleans known unpublished internal operations through its existing durable decision/outbox flow. Producer panics are also converted to terminal errors. The reader requires the exact declared length and rejects producer truncation/overrun before namespace input EOF. Terminal state and quota accounting are durable; private-part quota stays charged until each cleanup deletion/cursor/counter update completes. Explicit resumable uploads and ambiguous storage outcomes remain protected and queryable rather than being converted into aborts.

Manifest record/tag/referrer mutations are serialized and their escaped/aggregate metadata is checked against the StateStore's60KiB atomic-batch contract **before** body publication. Durable orphan markers cover the unavoidable object-before-state crash boundary. Terminal part, intent, expiry and manifest-orphan cleanup uses bounded indexes, not an all-repository/history scan. At most one background cleanup job runs, and it is skipped while foreground workers are busy. Failures can retain quota/data conservatively for later cleanup; this is not a zero-garbage crash claim. Control schema version1 rejects unknown/legacy schemas; the unreleased prototype format has no automatic migration.

## Resource bounds

Native protocol objects use the existing 64 KiB small-object atomic publication path, inside the role scope and system metadata namespace. Larger streams and the explicit publication receiver retain their generic service-port paths. A closing nonempty append publishes its durable part and finalizing phase in one CAS; the final cleanup CAS also removes its GC marker. Empty uploads need no part-cleanup marker. The final copy still verifies SHA256 over the actual bytes; ingress spooling no longer computes an unused digest. These changes do not reduce persistence barriers or raise memory/concurrency limits.

The native TCP regression counts root generations for POST plus a final PUT: empty payload 11→4, 4 KiB/64 KiB 24→8, and 65,537 bytes 24→22. Completed final retries add zero roots. These isolated counts exclude conflicts and maintenance; they are not throughput or p99 measurements. Each path retains quota intents, owner/offset checks and ambiguous-outcome recovery.

Defaults are16 connections,4 complete active requests,2 storage workers,300-second deadlines,20GiB blobs,1GiB PATCH bodies,4MiB manifests,32MiB local JSON accounting,4,096 active uploads and64GiB staged/spool quota. Limits are configurable within validation bounds. Keepalive is initially disabled: one request perconnection makes its deadline include response backpressure; this is a deliberate initial performance profile, not a throughput optimization claim.

Request admission waits FIFO inside the existing accepted-connection bound, rather
than rejecting ordinary contention with429. The same deadline covers headers,
admission wait, body/service and response transport. No application body is read
or spooled before admission, and the request permit survives body EOF until the
connection completes or closes. Shutdown closes idle connections while accepted
bodies finish; quiesce then waits for actual blocking workers. A timeout or lost
connection does not prove an already-started publication was aborted, and the
gateway never retries that mutation automatically.

Layer bodies stream through files/channels, never a whole-layer Vec. Manifest parsing is typed: at most4,096 descriptors,64 top-level annotations and16KiB total annotation bytes. These are implementation profile guards, not universal OCI limits. Known-length manifest input reserves conservatively from actual declared bytes plus a64KiB floor and preallocates that length; unknown length uses the maximum budget. Actual body length remains checked. Tiny manifests do not allocate4MiB buffers. Tags/catalog cap ASCII results at1,000 perpage with a1MiB accounting guard; referrers retain a conservative full guard and paginate. All JSON leases can also reserve from the native global budget and stay alive through actual worker completion/response consumption. Accounting is not an allocator or RSS ceiling.

`serve` bounds connection tasks and request bodies; `quiesce` permanently closes new work and waits actual worker permits, including work outliving canceled HTTP futures. Shutdown must await both before releasing the native owner. Temporary filesystem spools and workspace locks are runtime data; acknowledged upload parts and registry metadata live in the supplied storage authority. Operator must provision physical capacity and cleanup headroom separately from logical blob limits.

Folders separate authentication, wire validation/errors, server config/runtime/spool/routing, upload start/append/finalize/cleanup, blob streams, typed manifests and content discovery. Real TCP/native-reopen tests cover byte integrity, repository isolation, resumable offsets, deletion/referrers, quota and malformed inputs. Hardware power-loss, full-client interoperability and performance require their separate executed reports.

## Web interface

The same-address user console includes repository creation, paged repositories/tags/manifests, bounded manifest/config inspection, Docker login/push/pull commands and revision-checked tag/manifest deletion. It intersects native repository grants with configured OIDC RBAC. The embedded metadata handle is weak and shares gateway admission/locks; no second registry database or Authority/Gateway ownership cycle is introduced. See [user data interfaces](../dashboard/DATA.md) for limits and authentication boundaries.
