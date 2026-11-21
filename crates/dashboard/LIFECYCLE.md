# Native device lifecycle

The embedded owner exposes expansion, replacement, member removal and restart through the console and native control path. Targets must be explicitly present in `console.join_candidates`. Browser requests identify them by index.

## Discovery and reinstallation

The console and `gamja native inspect-devices <config.toml>` report matching and foreign Pool members, transition records, missing paths and unverified media. Approved paths are probed read-only. Linux discovery lists unapproved hardware-backed devices from sysfs without opening them. A zero header leaves a device unverified.

An explicit add or replace operation checks an existing target from beginning to end under exclusive ownership before initializing it. A new image is created exclusively. Nonzero data or an unknown identity blocks initialization. Replacement recovery can resume a matching recorded transfer to its original target. A full scan can take time on large blank disks.

For reinstallation, retain the Pool UUID as the top-level `expected_pool_id` (32 hexadecimal digits, available from the console) or set `GAMJA_CONFIG__EXPECTED_POOL_ID`. List known member paths and any changed approved paths in `devices` and `console.join_candidates`. The owner reconnects only the authoritative member set after checking UUID, membership and witnesses. A reused path pointing to another Pool does not become the new authority. Service removal leaves the Pool data on disk.

## Expansion

`grow` adopts observed raw-device growth or explicitly expands an image. `join` adds a new member and publishes geometry and membership in the witnessed COW root. As foreground writes need new payload segments, allocation prefers the eligible member with the lowest initialized fraction of capacity. Existing payload and pinned read bounds stay in place. This policy applies within a single Pool. Keep approved candidate paths in configuration so restart can discover the authoritative member set.

Adding a node does not change the placement of existing owners. Dedicated S3 ranges have a separate certified owner transfer workflow documented in the [native configuration guide](../../apps/gamja/src/daemon/native/config/README.md). Cross-Pool placement and moves require their own durable route publication and source fencing. The console device removal operates on members of the local Pool.

## Restart

`restart` stops request admission, awaits real gateway/auth/console/blocking workers, freezes NFS state when configured, checkpoints and releases all Pool ownership. The old runtime is shut down. Unix `exec` then starts a fresh instance of the same executable and canonical configuration. There is no external agent or simultaneously active writer. NFS state restoration follows its durable handoff, replay and lease checks; a lease that expires during maintenance is not extended indefinitely.

## Physical replacement

1. Persist one administrative intent in the raw protocol store and drain the owner.
2. Validate the approved blank/new target and unchanged source geometry.
3. Stream allocated ranges into the target using fixed buffers. Skip reusable extents, virgin ranges and allocation-cursor slack. Read back and compare copied bytes.
4. Sync the prepared target, then persist and sync the source replacement intent.
5. Replace and sync the source header with a retired marker before activating the target. The logical device UUID and ID stay stable.
6. Publish the new witnessed root and durable ready marker, release ownership and restart automatically.

A prepared target cannot mount as a device. Before source retirement, retry checks the recorded source identity and copies from its current authoritative root. After retirement, recovery requires matching source and target intent, device identity and the original root digest. It completes an interrupted transition before normal open. A completed/ready target never revives a stale source. Restart can discover a ready target after the retired source is unplugged, using approved paths and its recorded identity. All normal witness, activation, allocation-bank and exact-membership checks still apply.

## Member removal

Removal drains first. It excludes the retiring member from new allocations, streams indexed Blob records, relocates their allocated locators while preserving handles, verifies decoded chunk hashes, and rebuilds metadata off that member. A preflight reserves destination/emergency extents. The operation proves that tree pages and typed payload locators no longer reference the member before publishing removal and fencing its old header. Device IDs are never reused. Control device0 cannot be removed; replace it instead. This is evacuation, not OS-level disk shrinking, and requires adequate free destination space.

## Recovery, budgets and limits

The authoritative intent is in the raw COW store. One private0600 operation JSON file holds disposable progress, regenerated from raw state if lost or corrupt. It stores no credentials. Interrupted operations retry at most three times, with identity/outcome validation; terminal raw state wins. A private NFS token accelerates restart, and authoritative frozen protocol state can recover the token after a host restart. A failed operation does not resume a fenced Store object: the fresh owner validates either the original membership or recovered target.

`maintenance_timeout_seconds` defaults to86400 (valid5 seconds–30 days). `copy_bytes_per_second` defaults to64MiB/s (valid1–256MiB/s). Configure timeout for allocated bytes and actual device speed; timeout is checked only at safe boundaries, never between source fencing and activation. Progress reports actual copied bytes rather than full device capacity. Raw recovery may replay a bounded-buffer copy. One worker runs, and browser disconnect or timeout does not pretend the actual worker has stopped. Fixed copy/verification buffers are memory-budgeted independently of capacity.

The replacement header feature and reconfigured root version3 intentionally reject older writers that do not understand replacement or monotonic member IDs. Do not downgrade an altered volume to an older binary.

**A single-owner drain pauses service I/O.** Automatic restart and NFS state preservation do not establish zero client-visible downtime. Raw Linux devices, controller caches, power loss, CSI/RWO attachment, external fencing and production p99 need deployment-specific validation. Local temporary-image tests cover write/flush failures, torn writes, sparse copy, source fencing, raw-intent recovery without the private cache, payload evacuation and subprocess restart; they are not hardware certification.
