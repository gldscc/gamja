# Gamja Block CSI kubelet volumesInUse wakeup

2026-11-21. Five Kubernetes v1.37.0 kind nodes in a Linux arm64 6.8.0-117
Colima VM with six vCPUs and 10 GiB RAM. The layout, COW owners and their
separate backing PVCs, 4 MiB raw Block PVC, TLS setup, and 512 KiB direct-I/O
write starting at 60 KiB matched the
[attachment event experiment](gamja-block-csi-attachment-events-kind.md).
The original writer issued fsync and both owners acknowledged explicit
FLUSH. Docker SIGKILL stopped the entire original worker. The independent
HTTPS Redfish fixture verified exited state and PID zero. Physical BMCs
and physical worker separation were outside this test.

The [kubelet experiment](kubernetes-v1.37.0-gamja-volumes-in-use-wake.patch)
applies on Kubernetes v1.37.0 after the existing Gamja attachment events
patch. It instruments the controller-manager Node status response,
the replacement kubelet's own Node informer, its successful volumesInUse
status patch and its existing volume-manager retry logs. Node publish and
watch lines are paired by resource version, with all timestamps taken from
the guest. The API response log may follow the start of watch delivery.
These intervals measure from the publisher's acknowledgement to the
kubelet callback, rather than private API server queue time.

## Cause

The polling control confirmed attach 0.92–0.97 seconds after
`volumesInUse` was already reported. Its confirmation wait overlapped
the kubelet status cycle. With event-driven attach, confirmation
came before the kubelet reported the desired volume in use.

Across the three event-mode baseline trials, attach confirmation preceded
the controller's Node status acknowledgement by 95–97 ms. The matching
watch callback followed in 0.20–0.40 ms. Kubelet then waited 485–537 ms
for its volumesInUse patch acknowledgement and logged six
`volume not marked in-use` precondition retries per run. Kubernetes
retains this gate in the
[kubelet volume reconciler](https://github.com/kubernetes/kubernetes/blob/v1.37.0/pkg/kubelet/volumemanager/reconciler/reconciler_common.go).
The timing explains why making attach confirmation immediate exposes a
wait that previously overlapped the polling. The earlier 800 ms increase
is a prior observation. These trials measured a 736–793 ms total from event
attach confirmation to mapping with the wakeup disabled.

An initial diagnostic used the ordinary CSI polling path because patch
application under the parent checkout skipped the nested source context.
Those trials became the polling control only. The subsequent event-mode
trials ran with the patch applied and verified event completion traces.

## Change

When the existing volume populator records a desired Gamja volume that
the Node has yet to report in use, an optional, coalesced hint wakes
the same kubelet status sync used by the regular loop. The capacity-one
signal avoids blocking the populator, and the extra sync starts at most
once per 100 ms when there are consecutive hints. The normal patch,
retry and mark-as-reported code and the 1-second fallback periodic
calculation are used. Node lease and report intervals and the
controller's attachment verification are retained.

The experiment is opt-in on the replacement kubelet through
`GAMJA_CSI_INUSE_WAKE=1` in the patched binary. The trace is enabled
separately by `GAMJA_CSI_INUSE_TRACE=1`. The controller-manager is held
fixed with `GAMJA_CSI_EVENT_WAIT=1` throughout the event-mode comparison.
These are experimental Kubernetes binaries for operator-managed worker
nodes, rather than a Gamja Helm setting.

## Automatic failover comparison

Each mode used three phase-aligned failures in the same five-node
cluster. Fault injection was scheduled 1.65 seconds after a healthy
Redfish response to align the next detection opportunity. No delay or
manual action was introduced after SIGKILL. The same event-driven
controller-manager, worker profile, workload and readiness probe were
used.

| Interval | 1-second status cycle | Desired volume wakeup |
| --- | ---: | ---: |
| Worker exit to first Off | 245–294 ms | 270–288 ms |
| Desired volume added to volumesInUse acknowledgement | 651–745 ms | 3–9 ms |
| Attach confirmation to matching Node watch callback | 95–97 ms | 69–96 ms |
| Node watch callback to volumesInUse acknowledgement, if pending | 485–537 ms | 0 ms |
| Attach confirmation to kubelet mapping entry | **736–793 ms** | **209–236 ms** |
| In-use precondition retries after attach confirmation | 6 per run | 0 per run |
| Worker exit to verified 512 KiB read | **1.97–2.02 s** | **1.38–1.55 s** |
| Worker exit to observed Pod Ready | 2.35–2.86 s | 1.47–2.02 s |

In the wakeup trials the in-use status acknowledgement arrived 24–70 ms
before the new attachment confirmation. The attach and mapping stages
still followed Kubernetes' standard gates. In particular the event
trigger publishes desired use through the normal Node API and cannot
grant access to a volume.

In every wakeup trial the controller rechecked power after the two Off
observations and both owners durably revoked generation 1 before
generation 2 was granted. The StatefulSet recovered on the other worker
using the same PVC UID, PV, volume handle and owner routes. Both owners
rejected authenticated WRITE and FLUSH from the stale writer. The new
worker read and compared all 512 KiB with the original pattern. Its
SHA-256 matched
`cac93cbb97609a5bf1172c01c3ee0d8c823bff676fc56cda2e47f7058be063d7`.

The Linux kubelet unit test passed for coalescing and for ignoring
other drivers and already reported volumes. Each test PVC, PV and
VolumeAttachment was reclaimed. The kind cluster, VM, images, volumes,
compiled test binaries and TLS fixtures were removed.
