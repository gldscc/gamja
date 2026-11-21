# Gamja Block CSI kubelet attachment handoff

2026-11-21. Kubernetes v1.37.0, five kind nodes in the Linux arm64
6.8.0-117 Colima guest with six vCPUs and 10 GiB RAM. The two COW owners
ran on separate nodes and backing PVCs. The writer and StatefulSet
replacement used two other nodes. Each run used a 4 MiB raw Block PVC,
a 512 KiB direct write at 60 KiB, fsync and explicit FLUSH at both owners,
matching [the prior profile](gamja-block-csi-map-latency-kind.md).

The writer failure was an actual Docker SIGKILL. The HTTPS Redfish fixture
reported Off only when the exited container had PID zero. The kubelet on the
replacement worker watched the actual API as its own identity through a local
TLS trace proxy. An independent API watch recorded matching resource
versions. Kubelet v5 logs recorded the volume-manager gate, status computation
and mapping. A guest sampler recorded wakeup gaps, kubelet thread run-queue
wait and guest steal counters. Physical host scheduling telemetry and hardware
BMC operation were outside this environment.

## Cause and change

The attach/detach controller publishes the attached volume in the replacement
Node. Kubelet also requires that it has reported the volume in
`Node.status.volumesInUse` before verifying attach and staging. The two
status fields serve different steps. The default 10-second kubelet status
calculation loop can dominate the interval between attach confirmation and
NodeStage. During the slow trace, the API watch delivered the Node update,
then kubelet retried with `volume not marked in-use` until its own next
status calculation. This was a precondition loop, with approximately
100 ms between retries.

The optional operator drop-in sets `nodeStatusUpdateFrequency` to 1 second.
It keeps the default `nodeStatusReportFrequency` at 5 minutes for unchanged
status, and leaves kubelet leases and CSI power and writer fencing in place.
The worker pool administrator applies this profile using native kubelet
configuration. No storage daemon change or new application service is
required.

During fixture rearming a restarted kind worker exhausted the VM's shared
inotify instances and its kube-proxy failed to start. The fixture was
recovered before fault injection by setting the disposable VM's inotify
instances to 256 and recreating that worker's kube-proxy. The matched slow
repeats and tuned repeats used this same setting. The first baseline used
the original 128.

## Distinguishing three sources of delay

- In the unmodified timed baseline, the matching Node resource version was
  observed at the two watch endpoints within 10–12 ms of one another.
  The proxy forwarded its message within 0.2 ms. One natural slow run
  then spent 8.017 s from controller confirmation to NodeStage, including
  78 kubelet retries for the in-use status, with Stage starting 170 ms
  after the next status calculation. The guest sampler's largest interval
  was 50 ms, the largest observed kubelet thread run-queue wait in one
  sample was 1.92 ms, and guest steal did not increase.
- Holding the actual Node watch event for 8.001 s in the trace proxy
  gave an 8.245 s handoff. The Node status calculation ran while the
  event was held, and the attach check completed only after delivery.
- Suspending only the replacement kubelet for 8.006 s during delivery
  gave an 8.288 s handoff. The proxy forwarded immediately and the guest
  stayed runnable. The guest saw 399 stopped-process samples and no
  in-use retries in the handoff window. This is a process-stall control,
  not a claim about the source of contention on the physical host.

The two natural slow reproductions timed the SIGKILL relative to the
replacement worker's status cycle. No event or process was held in these
runs. The second reproduction took 8.031 s with 78 in-use retries. Its
Node watch observers agreed within 9 ms, the largest guest sampler
interval was 46 ms, and the largest observed kubelet thread run-queue
wait in one sample was 0.86 ms. Staging started 217 ms after the next
status calculation.

One tuned attempt hit a separate kind limitation after NodeStage. Each
worker death left loop devices in the shared guest, and the replacement
worker's isolated `/dev` only had the initial eight loop nodes. Kubelet
reported a missing loop8 during Pod mapping and entered its mapping
backoff. The fixture populated loop device paths in the consumer
namespaces before subsequent trials. That intervened run is excluded
from the automatic recovery comparison.

## Automatic recovery comparison

| Worker profile and run | Attach confirmation to NodeStage | In-use retries in that interval | Worker exit to verified read | Worker exit to Pod Ready |
| --- | ---: | ---: | ---: | ---: |
| 10 s, initial baseline | 5.350 s | 52 | 11.409 s | 11.994 s |
| 10 s, slow phase 1 | 8.017 s | 78 | 14.163 s | 15.080 s |
| 10 s, repeat | 6.558 s | 63 | 14.178 s | 14.349 s |
| 10 s, slow phase 2 | 8.031 s | 78 | 15.132 s | 15.376 s |
| 1 s, first repeat | 247 ms | 0 | 7.074 s | 7.287 s |
| 1 s, second clean repeat | 168 ms | 0 | 6.785 s | 7.486 s |
| 1 s, third clean repeat | 294 ms | 0 | 7.353 s | 7.518 s |

Kubelet configz confirmed the deployed drop-in's effective values of
1 second for update, 5 minutes for unchanged reporting, and the existing
40-second Lease duration. The tuned worker completed the in-use gate
without a retry in all three clean runs.

In each clean tuned run the controller rechecked power and received
both owner revoke acknowledgements before granting generation 2. The
StatefulSet created the replacement and it read the same PVC UID, PV,
CSI volume handle and routes without intervention after failure. Both
owners rejected the original writer's generation-1 WRITE and FLUSH once
the new volume was attached. All 512 KiB matched the written pattern.
The SHA-256 was
`cac93cbb97609a5bf1172c01c3ee0d8c823bff676fc56cda2e47f7058be063d7`.

Each test PVC and its PV were reclaimed. The cluster, Colima VM, loop
devices, test images and volumes, and temporary TLS and trace fixtures
were removed.
