# Gamja Block CSI

This chart installs `block.gamja.io`, the controller, the Linux worker plugin,
and a `gamja-block` StorageClass. Applications request a raw Block PVC. Two
independent Gamja Block owners store the stripes. Each worker sends I/O directly
to those owners using the route and writer generation issued by the controller.

## Prepare the storage owners and workers

1. Prepare at least two independent Gamja Pools and start each with
   `gamja native block serve <owner.toml>`. Use COW mode for CSI-managed volumes.
   Each owner needs a distinct shard number, an mTLS endpoint with a matching IP
   SAN, a peer token, and the controller certificate's fingerprint in
   `rpc.admin_identity`. Obtain the fingerprint with
   `gamja native block peer-writer controller.crt`.
2. On the eligible Linux workers, load `ublk_drv` and confirm that
   `/dev/ublk-control` exists. Place the worker's own `tls.crt` and `tls.key`, the
   server CA `ca.crt` and the token in `/etc/gamja-block-csi`. Use a different
   leaf certificate per worker. Give the node DaemonSet permission for a
   privileged container and bidirectional kubelet mount propagation.
3. In the release namespace, create a Secret with the controller's own
   `tls.crt` and `tls.key`, the server CA `ca.crt` and the token. Configure each
   owner's client CA to trust the relevant controller and worker certificates.

Example storage owner configuration for one existing Pool:

```toml
devices = ["/data/pool.img"]
shard = 1

[rpc]
bind = "10.0.10.11:19080"
token_file = "/run/gamja/tls/token"
admin_identity = "ecf463106c3ef467be71cc1bf400dbf1"

[rpc.security]
mode = "mtls"
certificate_file = "/run/gamja/tls/server.crt"
key_file = "/run/gamja/tls/server.key"
client_ca_file = "/run/gamja/tls/ca.crt"
```

Set a distinct shard and endpoint in the second owner. Read the physical Pool UUID
with `gamja native inspect-devices <native-config.toml>` while that Pool is offline.
Use separate capacity budgets for the owners, leaving space for metadata and COW
rewrites.

## Install

Install this chart by itself for a CSI-only release. To include it with the
storage server, enable [`blockCsi` in the root chart](../../README.md#enable-block-csi-in-the-same-release)
and nest the settings below under that key.

Build and publish the CSI image:

```sh
docker build -f deploy/docker/block-csi/Dockerfile -t registry.example.com/gamja-block-csi:release .
```

Set the actual addresses, Pool UUIDs and budgets in release values. Set
`controller.stateStorageClass` to an **existing independent Filesystem
StorageClass**, or supply `controller.stateClaim`. Preserve this ledger PVC
and the same cluster ID on reinstall.

```yaml
image:
  repository: registry.example.com/gamja-block-csi
  tag: release
controller:
  clusterId: "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
  credentialsSecret: gamja-csi-admin
  stateStorageClass: standard
  owners:
    - shard: 1
      pool: "111111111111111111111111111111aa"
      address: "10.0.10.11:19080"
      epoch: 1
      capacityBytes: 10737418240
    - shard: 2
      pool: "222222222222222222222222222222bb"
      address: "10.0.10.12:19080"
      epoch: 1
      capacityBytes: 10737418240
node:
  selector:
    storage.gamja.io/ublk: "true"
```

Apply that label to the prepared workers before installing with this example.

```sh
helm upgrade --install gamja-block ./deploy/helm/charts/block-csi \
  -n storage --create-namespace -f block-values.yaml
```

The chart installs one controller with a retained ledger and one node plugin on
each selected worker. The StorageClass binds after a Pod is scheduled. This chart
uses the existing storage owners; it can run in a separate namespace from them.

## Automatic recovery after worker power loss

Enable `failover` for workers with a Redfish management endpoint reachable from
the controller independently of the worker OS. Create a Secret in the release
namespace with `ca.crt` for the HTTPS endpoints and the configured username and
password keys. Use Redfish accounts with read access to their ComputerSystem
resources. Keep the controller and its ledger available when a worker goes down.

```yaml
failover:
  enabled: true
  pollSeconds: 2
  credentialsSecret: gamja-redfish
  nodes:
    - name: worker-a
      nodeUid: "1d78cc2e-83c7-469d-98be-5aadea2614be"
      systemUuid: "c5fda95c-dd3f-451a-865d-777e7a0285e8"
      redfishUrl: https://bmc-worker-a.example.com/redfish/v1/Systems/1
      usernameKey: worker-a-user
      passwordKey: worker-a-password
```

Read the Node UID with `kubectl get node worker-a -o jsonpath='{.metadata.uid}'`.
Use the `UUID` reported by that worker's Redfish ComputerSystem. Update the
mapping after replacing a Kubernetes Node or its hardware.

For a worker with a Block CSI attachment, two fresh HTTPS reads must
report `PowerState: Off` for the expected system before the controller adds the
Kubernetes out-of-service taint. `NotReady`, an unknown power state, and an
unreachable management endpoint leave the attachment in place. The CSI
controller checks power again before abnormal detach, then waits for both
owners to durably revoke the old writer generation before granting its
successor. The workload controller must schedule a replacement using the
same PVC. Operators clear the out-of-service taint after the failed worker
has recovered and is safe to use again.

The delay before the second Redfish check defaults to `pollSeconds`.
Set `failover.powerConfirmMillis` separately when the power endpoint's
freshness supports a shorter confirmation interval. For example, `250`
checks again after 250 ms without increasing normal Redfish polling.

### Skip the PodGC wait for selected workloads

Set `failover.fastPodRecoveryNamespaces` to the existing namespaces in which
the CSI controller may finish eviction, and put the label
`storage.gamja.io/fast-failover: "true"` on the workload's Pod template.
Use a workload controller such as a StatefulSet to create the replacement.

The accelerator only handles Pods that Kubernetes has already marked for
deletion on the failed node. While an opted-in Pod is waiting to enter
termination, the CSI controller checks again within a short, bounded window
after confirming power loss. Every PVC must be bound to a Gamja raw Block PV.
ConfigMap, Secret, projected, downward API and emptyDir volumes are supported
alongside those PVCs. The controller checks the pinned Node UID, taint and
Redfish power immediately before submitting a zero-grace Pod deletion with
UID and resource-version preconditions. Native Pod finalizers and the normal
CSI detach and two-owner writer fence still apply. Kubernetes can then create
the replacement while the old Node's Ready condition still shows True.

### Shorten the replacement worker's volume status wait

Kubelet reports the volume in `Node.status.volumesInUse` before staging it.
The default 10-second node status computation period can delay this step
after Kubernetes confirms the attachment. On eligible Block CSI worker
pools you manage, install
[`worker/90-gamja-block-recovery.conf`](worker/90-gamja-block-recovery.conf)
in the kubelet's existing `--config-dir`, or set those fields in the
provider's kubelet configuration. Roll out the change through the worker
pool's normal kubelet restart or replacement procedure. Helm ships this
file with the chart for node provisioning.

The drop-in computes status every second and retains the stock five-minute
report interval for unchanged status. Keep your existing report interval
if it differs from the stock default. This raises kubelet status computation
frequency on those workers. Node leases and the CSI power and writer checks
continue to use their existing settings. Verify the effective worker profile
with `kubectl get --raw /api/v1/nodes/<worker>/proxy/configz`.

The CSI controller logs power confirmation, taint publication, each owner
revocation and writer grant. These timestamps distinguish power detection,
Kubernetes detach and owner fencing during recovery.

## Request a raw block device

```yaml
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: gamja-data
spec:
  storageClassName: gamja-block
  volumeMode: Block
  accessModes: [ReadWriteOnce]
  resources:
    requests:
      storage: 1Gi
```

In the consuming Pod, map the claim by device path:

```yaml
spec:
  containers:
    - name: application
      image: my-raw-block-application:release
      volumeDevices:
        - name: data
          devicePath: /dev/gamja-data
  volumes:
    - name: data
      persistentVolumeClaim:
        claimName: gamja-data
```

Use an application that accepts a raw device, and align direct I/O to 4 KiB.
Controller reservations, writer generation changes and owner fences persist across
controller restarts. `Retain` is the default reclaim policy. When explicitly using
`Delete`, the controller fences the volume and removes its COW sector records
before releasing the reservation.

The first worker adapter uses one bounded queue per device. If the node plugin is
forcefully stopped, workloads may see I/O errors; unpublish and restage before
reattaching the device. The driver supports single-node writer access, fixed
two-owner layouts and raw Block. Filesystem mounts, snapshots, expansion,
transparent ublk recovery and changes to routes belonging to existing PVCs are
outside this release.
