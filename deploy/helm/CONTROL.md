# Independent storage control and S3 owners

Use one Helm release for the storage authority, one for the S3 gateway and one
for each remote object owner. Each data release owns a distinct Pool. The S3
gateway resolves object keys from its locally published map and sends I/O
directly to the selected owner over the private object RPC. CSI workers also
reach their pinned Block owners directly.

## Deploy the authority

Install the chart with `daemon.enabled=false` and `controlPlane.enabled=true`.
Set `controlPlane.serverSecret` to an existing Secret with `ca.crt`, `tls.crt`,
`tls.key`, `token` and `admin-token`. The leaf certificate must cover the
authority's Service DNS name. The two tokens must differ. Use a Filesystem CSI
StorageClass that supports `ReadWriteOncePod`, or set
`controlPlane.stateClaim` to a pre-provisioned exclusively mounted Filesystem PVC.
Retain the state claim on reinstall. The authority Deployment uses one replica
and owns a durable registration and placement database in that claim.

Create a separate Secret for authority clients. It includes the peer token and
client mTLS credentials, along with a `client.json` descriptor such as the one
below. Use the mount-root paths appropriate to the client process.

```json
{
  "address": "authority-gamja-control.storage.svc:9444",
  "token_file": "/etc/gamja-control-client/token",
  "tls": {
    "ca_file": "/etc/gamja-control-client/ca.crt",
    "certificate_file": "/etc/gamja-control-client/tls.crt",
    "key_file": "/etc/gamja-control-client/tls.key"
  }
}
```

Attach this Secret to the S3 gateway through `controlPlane.clientSecret`. Set
`blockCsi.controller.controlPlaneSecret` for CSI mutation admission.
The CSI workers need only their existing Block owner credentials.

## Activate an additional owner

1. Configure the gateway's `objectRouting.toml` with an initial key layout.
   Define an unallocated shard using `reserved = true` and its inclusive
   `start`. The next range start is the exclusive end, or the range runs to the
   end of the keyspace. Keep at least one active shard. Keep this bootstrap
   configuration stable after the first successful start. The Pool pins it and
   replays published assignments on restart.
2. Start the new owner as a separate release with its own initialized Pool.
   Turn off S3, NFS, Registry and Block endpoints on this release. Set
   `objectRouting.ownerServicePort`, `objectRouting.peerSecret`, and the
   `object_routing.owner` table. Bind to the same port, assign the exact
   dataset, range and epoch, and set the certificate paths. The owner
   certificate must cover the private Service IP used as its RPC address.
3. Register the Pool and approve the slot using an operator client. The owner
   record contains `pool` as 16 byte values, `address`, `epoch`, `dataset`,
   `start`, and nullable `end`. The placement record contains `gateway_pool`
   as 16 byte values, `shard`, and the same `owner` record.
4. Write a candidate gateway TOML on the gateway host. Replace
   `reserved = true` on the selected interval with its owner address,
   token file and TLS settings. Use absolute paths available inside the
   gateway container for the candidate, placement and credentials. Publish
   using the gateway's private administration socket.

```sh
gamja control-plane register /path/client.json /path/owner.json /path/admin-token
gamja control-plane place /path/client.json /path/placement.json /path/admin-token
gamja native activate-object-range /run/gamja/control/owner.sock /path/candidate.toml /path/placement.json
```

The gateway checks that the owner is empty and proves the exact Pool, epoch
and interval over authenticated RPC. After authority approval it commits the
route record before making the new view visible. A published route survives
a process restart with the authority offline. A disconnected authority holds
new admissions, including CSI attach and detach, while previously admitted
operations can finish. Existing CSI writer transitions still require the
controller's fencing proof before the owner grants a successor.

This release supports assigning previously reserved key ranges. Active key
ranges keep their owners and boundaries. Plan the intervals when creating a
managed gateway. The authority remains a singleton, and the S3 gateway still
carries all client traffic for its configured buckets. Existing CSI volumes
keep their two pinned owners. NFS traffic keeps using its existing export
placement.
