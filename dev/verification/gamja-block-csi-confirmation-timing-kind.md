# Gamja Block CSI power confirmation and eviction timing

2026-11-21. Kubernetes v1.37.0 on five kind nodes in an isolated Linux arm64
6.8.0-117 VM with six vCPUs and 10 GiB RAM. Two separate nodes ran COW
Block owners with their own backing PVCs. The original writer and
replacement ran on two other nodes. The controller and ledger stayed
available. The replacement kept the 1-second kubelet status profile
from the [prior verification](gamja-block-csi-kubelet-handoff-kind.md).

The StatefulSet used a 4 MiB raw Block PVC. It wrote 512 KiB at 60 KiB
with direct I/O and fsync, and both owners acknowledged explicit FLUSH.
The test then killed the entire old worker container. A separate HTTPS
Redfish fixture ran outside the kind workers and reported Off only when
Docker showed an exited worker with PID zero. The logs record each
independent read of that state. A physical BMC and separate hardware
hosts were outside this test.

The baseline and candidate used the same five-node cluster, 2-second
healthy poll, owner and workload images, node-plugin code, TLS configuration
and readiness probe. The Helm upgrade changed the CSI controller image and
set `powerConfirmMillis` to 250 for the candidate. The default confirmation
delay continues to follow the configured poll interval. After confirmation
and successful taint publication, the candidate revisits opted-in scopes
with a still-pending eviction for a short bounded window. It checks the
Pod's termination state, PVC types, identity and fresh power evidence
before finishing deletion. The detach path independently checks power
and requires durable revoke acknowledgements from both owners before
publishing the next writer generation.

## Timing

The clock starts at Docker's recorded worker exit. Kubernetes attach
and detach confirmation refer to kube-controller-manager completion
events. Application verification is the direct read and byte comparison,
which precedes the observation of Pod Ready.

| Measured interval | Baseline, two runs | Candidate, three runs |
| --- | ---: | ---: |
| Worker exit to first observed Off | 1.14–1.50 s | 0.42–1.88 s |
| First Off to second Off | 2.01–2.04 s | 263–292 ms |
| Second Off to automatic taint completed | 3–8 ms | 3–44 ms |
| Automatic taint to old Pod eviction completed | 2.04 s | 121–156 ms |
| Old Pod eviction to fresh power verification in detach | 59–81 ms | 24–112 ms |
| Fresh detach power verification to both owner revoke acknowledgements | 2.7–2.9 ms | 2.2–4.5 ms |
| Both owner acknowledgements to old attachment confirmation | 494–516 ms | 502–532 ms |
| Old attachment removal to new writer generation | 82–98 ms | 64–99 ms |
| New writer generation to Kubernetes attach confirmation | 518–528 ms | 518–540 ms |
| Attach confirmation to verified application read | 466–718 ms | 696–803 ms |
| Worker exit to verified application read | **6.87–7.48 s** | **2.73–4.23 s** |
| Worker exit to observed Pod Ready | 7.31–8.48 s | 3.73–4.36 s |

The confirmation and Pod eviction intervals saved about 3.6–3.7 seconds
combined. First observation still depends on the phase of the unchanged
2-second scan. The roughly half-second Kubernetes confirmations at either
end of reattachment are consistent with the
[Kubernetes v1.37 CSI polling backoff](https://github.com/kubernetes/kubernetes/blob/v1.37.0/pkg/volume/csi/csi_attacher.go#L440).

## Safety and cleanup

In all candidate runs the two Off observations preceded the taint, the
detach path checked power again, and both owners revoked generation 1
before generation 2 could be issued. The StatefulSet created its
replacement without manual intervention after fault injection. The PVC
UID, PV, volume handle and owner routes matched across recovery. Both
owners rejected the old writer's authenticated WRITE and FLUSH attempts
after the new attachment.

The 512 KiB readback matched the original byte pattern and SHA-256
`cac93cbb97609a5bf1172c01c3ee0d8c823bff676fc56cda2e47f7058be063d7`.
Each test PVC, PV and VolumeAttachment was reclaimed. The kind cluster,
VM, temporary images and volumes, Redfish fixture and its credentials
were removed.
