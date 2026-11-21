# Independent storage control and S3 owners

Install [the control-plane chart](../control-plane) in a dedicated namespace.
Use the data chart for the S3 gateway and each remote object owner, with a
distinct Pool per data release. The S3 gateway resolves object keys from its
locally published map and sends I/O directly to the selected owner over the
private object RPC. CSI workers reach their pinned Block owners directly.

## Deploy the authority

Build [the authority image](../docker/control-plane/Dockerfile) and
set its repository and tag in the control-plane chart values. Configure an
existing `serverSecret` in the authority namespace with `ca.crt`, `tls.crt`,
`tls.key`, `token` and `admin-token`. The leaf certificate must cover the
authority's Service DNS name. The two tokens must differ.

Use a Filesystem CSI StorageClass that supports `ReadWriteOncePod`, or set
`stateClaim` to a pre-provisioned exclusively mounted Filesystem PVC.
Retain the state claim on reinstall. The authority Deployment uses one replica
and stores registrations and approvals in that claim.

```yaml
# authority-values.yaml
serverSecret: authority-server
ingressClients:
  - namespace: storage
    podLabels:
      app.kubernetes.io/instance: s3-gateway
      app.kubernetes.io/component: owner
  - namespace: storage-ops
    podLabels:
      app.kubernetes.io/name: topology-operator
```

```sh
helm upgrade --install authority ./deploy/control-plane -n storage-control \
  --create-namespace -f authority-values.yaml
```

The chart restricts ingress to the named namespaces and matching Pod labels,
and denies outbound connections from the authority. Use a CNI that enforces
NetworkPolicy and keep other policies for the authority namespace equally
restricted. To isolate host CPU and disk contention, reserve nodes and use
`nodeSelector` and `tolerations` for authority placement.

If moving an existing authority, stop the old process before copying its closed
`topology.redb` to the new retained claim. Reuse the authority credentials or
update the clients' trust material and Service address. Keep published gateway
routes and existing CSI grants in place during the migration. Start the
authority before bootstrapping a new managed gateway. A gateway with published
state can start from its retained Pool during an authority outage. When upgrading
the data release to chart 0.3.0, keep `controlPlane.clientSecret` in its values
and move the authority settings to the dedicated chart values.

Create a separate Secret for authority clients. It includes the peer token and
client mTLS credentials, along with a `client.json` descriptor such as the one
below. Use the mount-root paths appropriate to the client process.

```json
{
  "address": "authority-control.storage-control.svc:9444",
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
3. Run the authority image in an authorized operator Pod to register the Pool
   and approve the slot. Give this Pod the admin token and operator mTLS credentials. The owner
   record contains `pool` as 16 byte values, `address`, `epoch`, `dataset`,
   `start`, and nullable `end`. The placement record contains `gateway_pool`
   as 16 byte values, `shard`, and the same `owner` record.
4. Write a candidate gateway TOML on the gateway host. Replace
   `reserved = true` on the selected interval with its owner address,
   token file and TLS settings. Use absolute paths available inside the
   gateway container for the candidate, placement and credentials. Publish
   using the gateway's private administration socket.

```sh
control-plane register /path/client.json /path/owner.json /path/admin-token
control-plane place /path/client.json /path/placement.json /path/admin-token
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
