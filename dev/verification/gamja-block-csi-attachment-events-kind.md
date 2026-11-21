# Gamja Block CSI event-driven Kubernetes attachment confirmation

2026-11-21. Five Kubernetes v1.37.0 kind nodes in one Linux arm64
Colima VM with six vCPUs and 10 GiB RAM. Two separate nodes ran independent
COW Block owners and their backing PVCs. Two other nodes ran the
original and replacement workers. The CSI controller and ledger stayed
on a surviving owner node. The replacement used the existing 1-second
kubelet status profile. The existing Redfish failover used a 2-second
regular poll and a 250 ms Off confirmation interval throughout.

The StatefulSet wrote 512 KiB at a 60 KiB offset on a 4 MiB raw Block PVC
using direct I/O and fsync. Both owners acknowledged explicit FLUSH
under the original mTLS writer identity before Docker SIGKILL terminated
the worker. A separate HTTPS Redfish fixture reported Off from real Docker
exit and PID state. Physical BMCs and separate physical hosts were outside
this test.

## Measured boundary and experiment

The existing shared VolumeAttachment informer logged the old object's
deletion and the new object's `attached=true` update on the same
controller-manager clock as the attach/detach success logs. Thus each
confirmation interval starts after Kubernetes has the corresponding
object state in its informer. Separately, the experiment measured the
two owner acknowledgements, new writer grant, direct byte comparison
and Pod readiness.

[Kubernetes v1.37.0](https://github.com/kubernetes/kubernetes/blob/v1.37.0/pkg/volume/csi/csi_attacher.go)
uses a 500 ms initial backoff in both VolumeAttachment confirmation paths.
The [experimental patch](kubernetes-v1.37.0-gamja-attachment-events.patch)
uses the same informer to wake only waiters for the changed Gamja
VolumeAttachment. Waiters register before their first check. A wake is a
hint. A successful detach still requires an authoritative API NotFound
and a successful attach requires a live, attached object. The original
fallback timer and operation deadline remain available.

Both variants used the same controller-manager binary built from the
v1.37.0 source with the patch and the same instrumentation. The
polling baseline used `GAMJA_CSI_EVENT_WAIT=0`. The candidate used
`GAMJA_CSI_EVENT_WAIT=1`. Both used `GAMJA_CSI_EVENT_TRACE=1`.
The binary was installed only in the disposable cluster. This experiment
is a controller-manager patch for clusters where the operator controls
that binary. The Gamja chart does not configure Kubernetes internals.

## Three runs per mode, without phase control

| Interval | Polling | Events |
| --- | ---: | ---: |
| Both owner revokes to informer deletion | 2.6–3.7 ms | 2.4–4.3 ms |
| Informer deletion to detach confirmed | 524–532 ms | 0.64–1.00 ms |
| Detach confirmed to next writer grant | 66–100 ms | 84–91 ms |
| New grant to informer attached status | 2.1–6.9 ms | 1.3–3.1 ms |
| Informer attached status to attach confirmed | 486–532 ms | 0.62–0.87 ms |
| Both owner revokes to Kubernetes attach confirmed | **1.109–1.137 s** | **93–96 ms** |
| Kubernetes attach confirmed to kubelet map entry | 247–258 ms | 297–1,122 ms |
| Worker exit to verified 512 KiB read | 2.41–2.73 s | 2.70–3.40 s |

The time from exit to first Off varied between 74 and 411 ms in the
polling trials and 1.24 and 1.60 seconds in the event trials. Progress
from attach confirmation to the kubelet mapping also varied. These
uncontrolled end-to-end samples do not establish a shorter overall
recovery time. The same-informer measurements isolate the two confirmation
delays and show that the event path removed more than one second of
combined confirmation waiting.

## Pair with aligned power-poll phase

One additional trial per mode injected SIGKILL 1.65 seconds after a
healthy Redfish poll on the original worker. Fault injection timing was
the only extra control. Recovery after each SIGKILL ran automatically.

| Interval | Polling | Events |
| --- | ---: | ---: |
| Worker exit to first Off | 286 ms | 290 ms |
| Informer deletion to detach confirmed | 522 ms | 0.70 ms |
| Informer attached status to attach confirmed | 509 ms | 1.26 ms |
| Both owner revokes to attach confirmed | 1.111 s | 88 ms |
| Attach confirmed to kubelet map entry | 284 ms | 1.084 s |
| Kubelet map entry to verified read | 473 ms | 465 ms |
| Worker exit to verified read | **2.601 s** | **2.337 s** |
| Worker exit to observed Pod Ready | 3.367 s | 2.893 s |

The two controller-manager steps saved about 1.03 seconds in the paired
run. About 0.80 seconds of that difference was offset by the subsequent
wait for kubelet to start mapping. The 264 ms end-to-end improvement is
one matched observation with the same workload and nearly equal
power detection time.

## Fencing, data and cleanup

Each of the eight failovers observed power Off, confirmed Off again
before tainting, and rechecked power in the CSI detach path. Both owner
acknowledgements for revoking generation 1 preceded the generation-2
grant. The StatefulSet recreated the Pod on the replacement worker
using the same PVC UID, PV, volume handle and owner routes. Old-writer
mTLS WRITE and FLUSH were rejected by both owners after reattachment.
The replacement verified all 512 KiB and the digest
`cac93cbb97609a5bf1172c01c3ee0d8c823bff676fc56cda2e47f7058be063d7`.

The patched Linux CSI package tests covered key-scoped notification,
coalescing and cleanup, early success validation, and both event and
fallback wakeups. The Gamja partial two-owner revoke regression test
also passed. The test PVCs, PVs and VolumeAttachments were reclaimed.
The five nodes, isolated VM, temporary images and volumes, local
controller-manager binaries, Redfish fixture and credentials were
removed.
