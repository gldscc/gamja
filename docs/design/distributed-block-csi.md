# Distributed Block Storage and Kubernetes CSI

Gamja exposes striped raw block volumes over Kubernetes CSI (`apps/csi`, driver name `block.gamja.io`) backed by a Linux kernel `blk-mq` and kTLS client module ([`drivers/block/`](../../drivers/block/README.md)) talking directly to `gamja-agent` instances on `:7000`. User data is striped across storage nodes in `64 KiB` stripes, while volume metadata, writer grants, and attachment generations are persisted by the CSI controller and enforced by each shard owner.

## Components and Boundaries

| Component | Path | Responsibility |
| --- | --- | --- |
| Block contracts | [`crates/contracts/src/block/`](../../crates/contracts/src/block/mod.rs) | Volume IDs, stripe geometry (`VolumeLayout`), extent commands, writer generations, relocation proofs, FLUSH targets |
| Node frontend | [`crates/node/src/block/`](../../crates/node/src/block/mod.rs) | Stripe boundary splitting, owner routing, and FLUSH fan-out |
| Shard owner | [`crates/pool/src/block/`](../../crates/pool/src/block/mod.rs) | COW block shard mutations, persistent writer fencing, online lane migration, and optional cold Zstd frames |
| Agent transport | [`crates/transport/src/client/block.rs`](../../crates/transport/src/client/block.rs) | Authenticated `:7000` `GJRPC01` block RPC and `BlockAdmin` lifecycle calls |
| CSI Controller & Node | [`apps/csi/`](../../apps/csi/src/lib.rs) | Volume provisioning (`crates/placement`), Redfish power-loss fencing, writer grant ledger, and kernel map attachment |
| Kernel block driver | [`drivers/block/`](../../drivers/block/README.md) | Linux `blk-mq` request tags, RCU lane map swaps, kTLS socket handoff, and tracefs latency histograms |
| Kubernetes chart | [`deploy/helm/charts/csi/`](../../deploy/helm/charts/csi/README.md) | Helm deployment for CSI Controller, worker Node DaemonSet, and StorageClass |

## Addressing and Stripe Layout

A volume carries a fixed 16-byte ID, capacity, logical sector size, power-of-two stripe size `S = 2^b` (default `64 KiB`), and `K = 2^k` (`2..=64`) lanes mapped to shard owners. Byte offset `x` resolves in constant time:

```text
stripe        = x >> b
lane          = stripe & (K - 1)
owner_offset  = ((stripe >> k) << b) | (x & (S - 1))
```

In [`apps/csi/src/kernel_map.rs`](../../apps/csi/src/kernel_map.rs), the CSI Node encodes the controller's `PublishGrant` into a binary kernel map with an 88-byte header and `K` 56-byte lane descriptors (little-endian integers, network-order IPv4/IPv6 addresses, shard ID, owner epoch, and Pool ID). [`drivers/block/map_slot.c`](../../drivers/block/map_slot.c) installs the map via RCU so in-flight requests finish against the map snapshot they started on while preventing epoch regressions.

## Kernel Data Path (`blk-mq` + kTLS)

1. [`drivers/block/device.c`](../../drivers/block/device.c) exposes `/dev/gamja{minor}` backed by 32 shared `blk-mq` request tags per worker and a `128 KiB` staging buffer per device. Two `<= 64 KiB` requests targeting distinct lanes can execute concurrently; larger transfers claim the full buffer.
2. Privileged user-space (`gamja-csi` Node) completes the TLS 1.3 handshake and mTLS peer authentication, sets `TCP_NODELAY`, and hands the kTLS socket descriptor to `/dev/gamja-block-control` ([`drivers/block/control.c`](../../drivers/block/control.c)).
3. The kernel driver requires `/dev/gamja-block-control` and kernel TLS support; if unavailable, attachment fails closed rather than falling back to an unencrypted or user-space path.
4. If a write fails mid-flight or an owner returns `OutcomeUnknown`, the driver fences only the affected lane, failing subsequent I/O and `FLUSH` calls on that lane until a higher `attachment_generation` grant passes owner `FLUSH` verification.

## Writer Fencing and Failover

Three independent monotonic counters separate routing, shard ownership, and client authority:

- **Placement / Map epoch**: identifies topology map revisions.
- **Shard owner epoch**: incremented when a shard moves to a new `gamja-agent` owner.
- **Attachment generation**: incremented whenever a volume changes its active Kubernetes writer node.

Every block RPC carries the caller's writer ID, owner epoch, and attachment generation, checked on admission and again before durable commit. When moving a volume to a new worker node (including after an unclean node loss):

1. The CSI Controller revokes the prior attachment and holds new grants.
2. Under ungraceful node loss, [`apps/csi/src/failover/`](../../apps/csi/src/failover/mod.rs) verifies host power-off via Redfish BMC (or fenced pod/node confirmation) before issuing a new writer grant.
3. Every shard owner persists a durable fence record rejecting the old `writer_id` / `attachment_generation`, waits for admitted in-flight writes to settle, and confirms durability via `FLUSH`.
4. Only after all shard owners acknowledge the fence does the Controller issue a higher `attachment_generation` grant to the new CSI Node.

## Online Lane Relocation

Moving a single shard between `gamja-agent` owners without detaching the PVC isolates the pause to the migrating lane:

1. CSI Node calls `hold-lane` on the kernel control device, draining queued requests for that lane while other lanes continue serving I/O.
2. The source owner locks admission for the migrating shard, flushes approved writes, and exports the consistent snapshot to the target owner ([`crates/pool/src/block/migration/`](../../crates/pool/src/block/mod.rs)).
3. Once the target owner commits and verifies the shard and the source owner persists a permanent retire fence, CSI Node calls `rebind-lane` with the new owner epoch and kTLS socket, then `resume-lane`.

See [`crates/transport/tests/integration/block_import.rs`](../../crates/transport/tests/integration/block_import.rs) and [`crates/transport/tests/integration/owner_paths.rs`](../../crates/transport/tests/integration/owner_paths.rs) for cross-owner fencing, FLUSH, and migration verification suites.
