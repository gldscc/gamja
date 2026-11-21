# Gamja Block CSI worker failure and reattach

2026-11-21. Kubernetes v1.37.0 on a five-node kind cluster inside an isolated
Linux arm64 VM with kernel 6.8.0-117. The two Gamja owner Pods and their
local backing PVCs were on separate Kubernetes nodes. The original writer and
replacement reader ran on two other nodes. The controller and its ledger
remained on a surviving storage node. All Kubernetes nodes shared one VM.
The test mirrored dynamically created ublk device nodes into the kind workers.

| Role | Kubernetes node |
| --- | --- |
| Block owner 1 | gamja-csi-failover-worker |
| Block owner 2 | gamja-csi-failover-worker2 |
| Original writer | gamja-csi-failover-worker3 |
| Replacement reader | gamja-csi-failover-worker4 |

1. A Pod wrote 512 KiB at offset 60 KiB using direct I/O, called `fsync`, and
   verified the data. An mTLS probe using that worker's certificate and actual
   CSI grant then received a successful explicit FLUSH RPC from **each owner**.
2. The original worker container received SIGKILL while the volume was attached.
   Docker reported `Running=false` and exit code 137. Once Kubernetes reported
   Ready as Unknown, the test applied
   `node.kubernetes.io/out-of-service=nodeshutdown:NoExecute` to the confirmed
   stopped worker. Kubernetes and the external-attacher removed the old
   VolumeAttachment without a manual finalizer edit.
3. Before creating the replacement Pod, the probe sent WRITE and FLUSH to both
   reachable owners using the original certificate and generation 1. Both owners
   returned an authorization rejection for both operations.
4. A Pod on the replacement worker attached generation 2 with the same two
   owner routes. The PVC UID, PV name and CSI volume handle were equal before and
   after. The Pod read the same byte range with direct I/O and compared the full
   content and SHA-256. The original writer was still rejected for WRITE and
   FLUSH by both owners after the new attachment.
5. The reader Pod, test PVC and its PV were removed using the test StorageClass
   Delete policy. The disposable cluster, VM, images, volumes and credentials
   were removed afterward.

The byte comparison matched. Both SHA-256 results were:

```text
cac93cbb97609a5bf1172c01c3ee0d8c823bff676fc56cda2e47f7058be063d7
```

In this run the old attachment disappeared about 65 seconds after SIGKILL and
the replacement read completed about 70 seconds after SIGKILL. Those times
include Kubernetes detection and the test's explicit out-of-service action.
They are observations from one run.
