# Gamja Block CSI recovery before Kubernetes PodGC

2026-11-21. Five kind nodes on Kubernetes v1.37.0 in an isolated Linux
arm64 VM running kernel 6.8.0-117. The two COW Block owners and their
backing PVCs ran on separate nodes. The controller ledger stayed on a
surviving owner node. Two other nodes served as the failed and replacement
workers. The same 4 MiB CSI Block PVC and 512 KiB direct-I/O workload at
offset 60 KiB were used as in the
[previous automatic failover run](gamja-block-csi-autofailover-kind.md).
This run used a StatefulSet to start the replacement automatically.

The HTTPS Redfish fixture obtained power state from Docker outside the
worker containers. Off required an exited container with PID zero.
This test covers real worker-container termination and a Redfish-compatible
fixture. The hardware BMC and independent physical hosts were outside its
scope.

## Safety checks

The workload opted in through its namespace and Pod label. An RBAC check
allowed the controller to delete Pods in the configured namespace and
denied it in the default namespace. The disabled chart omitted those
permissions. An eligibility test excluded active Pods and unsupported
volume sources. The two-owner controller test interrupted the second
owner's revoke and verified that the next writer remained blocked until
the retry succeeded.

Suspending kubelet alone took the old Node to Ready=Unknown while Redfish
still reported On. The controller rejected an explicit detach attempt. The
old Pod retained its UID without a deletion timestamp or out-of-service
taint, and both owners continued to acknowledge FLUSH. The first negative
attempt encountered a transient unavailable response from the fixture and
also refused detach. The repeat ran the Docker observer and HTTPS fixture
on the same VM clock and obtained the expected FailedPrecondition.

After restoring kubelet, both owners acknowledged the original writer's
explicit FLUSH again. The old worker then exited with code 137 after
SIGKILL. No manual taint, Pod removal, reattach or replacement creation
was performed after fault injection. The new Pod had a different UID and
ran on the replacement worker. The PVC UID, PV, volume handle and both
owner routes matched the original. Both owners revoked generation 1 before
generation 2 was granted. An authenticated stale generation-1 probe then
received authorization rejections for WRITE and FLUSH from both owners.

The new Pod compared all 512 KiB of direct readback with the original
pattern before entering Ready. The before and after SHA-256 was
`cac93cbb97609a5bf1172c01c3ee0d8c823bff676fc56cda2e47f7058be063d7`.

## Timing from recorded worker exit

| Event | Elapsed |
| --- | ---: |
| First verified Off | 1.82 s |
| Second Off and automatic out-of-service taint | 3.83 s |
| Old Pod eviction completed | 5.84 s |
| Fresh power confirmation and both owner revocations durable | 5.90 s |
| Kubernetes confirmed old attachment detached | 6.44 s |
| CSI granted generation 2 | 6.51 s |
| Kubernetes confirmed new attachment | 7.03 s |
| New Pod Ready after direct read and byte comparison | **15.13 s** |
| Stale writer and digest checks completed | 16.16 s |

The failed Node still reported Ready=True immediately after the successful
read. The previous run recorded 73.52 seconds to PodGC and 80.17 seconds
to a successful read. The two single runs shared the node layout and I/O
workload, and used different replacement scheduling mechanisms. In this
run, the gap from new attachment confirmation to successful read was
8.10 seconds.

The test PVC, PV and both test VolumeAttachments were removed. The five
kind nodes, Colima VM, cached test images and volumes in that VM, and
temporary TLS and power fixtures were deleted.
