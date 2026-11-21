# Gamja Block CSI attachment to first read

2026-11-21. Five Kubernetes v1.37.0 kind nodes in an isolated Linux arm64 VM
with kernel 6.8.0-117, six vCPUs and 10 GiB RAM. Separate Kubernetes nodes
ran the two COW owners and their independent backing PVCs. Two other nodes
served as the failed and replacement workers. The same two-pool layout,
4 MiB raw Block PVC specification, 512 KiB direct write at offset 60 KiB,
fsync and explicit two-owner FLUSH were used as in
[the previous automatic failover run](gamja-block-csi-fast-failover-kind.md).

Docker killed the writer worker and the Redfish test endpoint read its real
container state independently of kubelet. The StatefulSet created the
replacement automatically. Product NodeStage and NodePublish were traced
with temporary phase markers in the test images. Kubelet, containerd, CSI
and the replacement shell all used the Linux guest clock. The application
measured the read and byte comparison directly, independent of the
readiness probe cadence. Hardware power management and physical worker
separation were outside this test.

## What the two baseline traces showed

The earlier 8.10 s from Kubernetes attach confirmation to Pod Ready did
not recur in either baseline trace. The largest observed delay after the
generation-2 grant and before Stage was Kubernetes propagation and
verification. Kubernetes v1.37.0's CSI attach controller starts its
VolumeAttachment status checks with a fixed 500 ms backoff. The observed
grant-to-controller-confirmation interval was 505–539 ms. An additional
284–1,041 ms elapsed before kubelet called NodeStage. Neither interval was
spent in the Gamja node plugin.

Stage took 213–234 ms. Its longest measured substage was the wait for the
kernel's already-started block device to appear in the worker's isolated
`/dev` namespace, 143–145 ms in both trials. The test used a 150 ms
device-mirroring poll to emulate devtmpfs propagation between kind
containers. The replacement's first kernel probe read took less than 1 ms
and was separate from the application's 24 ms direct readback.

## Change

After ublk START succeeds, the privileged node plugin can publish a missing
block node directly using the kernel-reported major and minor in sysfs.
It checks the block identity before use, leaves an existing node in
place, keeps the bounded wait if the namespace cannot create a node, and
removes a node it created when tearing the device down. The FLUSH and
writer generation checks remain in place.

## Timings

Both baselines and the candidate used a 150 ms fixture mirror, cached
images and the same replacement workload. The repeat enabled kubelet
verbosity 4 and reused the isolated cluster after reclaiming its test
volume. The candidate used a fresh cluster of the same shape. These are
individual runs.

| Interval | Baseline | Baseline repeat | Candidate |
| --- | ---: | ---: | ---: |
| CSI grant to Kubernetes attach confirmation | 539 ms | 505 ms | 539 ms |
| Attach confirmation to kubelet NodeStage | 1,041 ms | 284 ms | 1,124 ms |
| NodeStage to kernel ublk START complete | 89 ms | 67 ms | 69 ms |
| ublk START complete to block node ready | 143 ms | 145 ms | <1 ms |
| Block node ready to kubelet Pod mapping complete | 8 ms | 9 ms | 9 ms |
| Pod mapping complete to CRI sandbox start | 236 ms | 266 ms | 10 ms |
| CRI sandbox start to container start confirmation | 89 ms | 92 ms | 85 ms |
| Application direct read of 512 KiB | 24 ms | 24 ms | 30 ms |
| Worker exit to application byte verification | 8.155 s | 6.810 s | 7.868 s |
| Worker exit to Pod Ready observed | 8.601 s | 7.833 s | 8.658 s |

The candidate emitted the direct node creation marker on the replacement
worker. NodeStage fell from 213–234 ms to 70 ms. Kubernetes handoff varied
more than the measured driver improvement. The end-to-end trials therefore
do not establish a reduction in Pod Ready latency.

## Safety and cleanup

The candidate confirmed power and published out-of-service at 3.288 s.
Before any grant to the replacement, CSI rechecked power at 5.393 s,
received revoke acknowledgements from both owners by 5.396 s, and granted
generation 2 at 5.994 s. Both rejected a direct mTLS WRITE and FLUSH using
the old writer and generation 1 after reattachment. The PVC UID, PV, volume
handle and routes matched across reattachment. All 512 KiB matched the
original pattern, with SHA-256
`cac93cbb97609a5bf1172c01c3ee0d8c823bff676fc56cda2e47f7058be063d7`.

The replacement's CSI staging record and its driver-created block node
were gone after normal unstage. The test PVC and PV were reclaimed.
The kind cluster, Colima VM, cached test images and volumes, and temporary
certificates, probes and trace fixtures were removed.
