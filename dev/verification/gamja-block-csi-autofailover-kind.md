# Gamja Block CSI automatic worker failover

2026-11-21. Five Kubernetes v1.37.0 kind nodes on Linux arm64
6.8.0-117 in one isolated VM. The two COW Block owners ran on separate
Kubernetes nodes, with a separate backing PVC per owner. The CSI controller
and its ledger stayed on a surviving storage node. The writer and reader
used two other nodes. This repeats the direct-I/O workload from the
[manual-taint run](gamja-block-csi-failover-kind.md).

The test supplied a TLS Redfish ComputerSystem endpoint backed by Docker
runtime state from outside the worker containers. The endpoint reported Off
only for an exited container with PID zero. This exercised the Helm, HTTPS,
Kubernetes and CSI paths using actual worker-container death. Physical worker
hardware and a hardware BMC were outside this run.

## Writer exclusion and data preservation

- A Pod wrote 512 KiB at byte offset 60 KiB with direct I/O and fsync.
  The original worker's mTLS certificate and generation-1 grant received an
  explicit FLUSH acknowledgement from both owners.
- Suspending only kubelet changed Kubernetes Ready to Unknown while the
  independent endpoint still reported On. The out-of-service taint remained
  absent. A direct CSI detach attempt returned FailedPrecondition. Both owners
  still acknowledged the original writer's FLUSH. Kubelet resumed and the
  same grant remained active.
- Docker then killed the entire worker container with SIGKILL and reported
  Running=false, PID zero and exit code 137. The Gamja controller applied
  out-of-service automatically after two Off observations. Kubernetes
  performed eviction and detach through its normal controllers.
- Before submitting the replacement reader, both reachable owners rejected
  WRITE and FLUSH under the original certificate and generation-1 grant.
  The replacement used the same PVC UID, PV, CSI volume handle and routes,
  under generation 2. Both owners continued rejecting the original writer.
- The reader compared all 512 KiB of direct readback with the original
  pattern. The before and after SHA-256 was
  `cac93cbb97609a5bf1172c01c3ee0d8c823bff676fc56cda2e47f7058be063d7`.
- A controller test also interrupted the second owner during revoke and
  verified that the next writer could only attach after revoke succeeded
  on retry.

## Recovery timing

The clock starts at Docker's recorded process exit. Node Ready's transition
timestamp has one-second resolution. The final row includes the external
post-reattach checks. The reader was submitted after the pre-reattach fencing
probe, matching the manual run's sequence.

| Event | Elapsed |
| --- | ---: |
| Docker observer saw Off | 0.21 s |
| First Redfish Off observed by CSI | 1.78 s |
| Second Off and automatic out-of-service publication | 3.80 s |
| Kubernetes Ready transitioned to Unknown | about 53 s |
| Kubernetes PodGC removed the old Pod | 73.52 s |
| CSI confirmed power again and both owners revoked generation 1 | 73.57 s |
| Old VolumeAttachment deletion observed | 73.61 s |
| Direct probe verified both old owner sessions fenced | 73.87 s |
| New generation granted | 74.17 s |
| New Pod ready after direct read and byte comparison | **80.17 s** |
| Post-reattach old-writer and digest checks completed | 80.80 s |

Owner acknowledgements and the ledger update took 6.8 ms from the fresh
power verification. The taint eviction controller began eviction as soon as
the taint was published. Kubernetes PodGC required both the taint and a
non-Ready node, and ran about 20 seconds after Ready became Unknown.
This was the longest recovery stage. The prior manual run observed
about 65 seconds to attachment deletion and about 70 seconds to read
completion. The new observation removed the operator step but took about 10
seconds longer end to end. These are separate single runs and do not measure
the latency effect of enabling the watcher in isolation.

The test PVC and its PV were reclaimed through the Delete StorageClass. The
five-node cluster, isolated Colima VM and its images and volumes, temporary
credentials and test fixtures were removed.
