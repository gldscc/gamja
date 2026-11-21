# Block CSI kind verification

The Linux arm64 test used kernel 6.8 and the ublk module in an isolated VM.
The kind worker and two independent Gamja owner processes shared that VM
and had separate network endpoints. The test mirrored ublk device nodes from
sysfs into kind's private devtmpfs to model a worker with normal host device
discovery.

- Kubernetes created and attached a 1 MiB PVC with `volumeMode: Block`.
- The workload obtained `/dev/gamja-data`. It wrote 8 KiB across the 64 KiB
  stripe boundary with `fsync` and read back both patterns.
- A replacement Pod mounted the same PVC and read back both patterns.
- With the test-only `Delete` policy, deleting the PVC removed its PV and the
  CSI volume attachment.
- The controller regression test also interrupted a two-owner attach, reopened
  the ledger, rejected the old generation on both Pools and returned the
  reservation after deletion.

The test did not use physically separate hosts or measure performance.
