# Linux kernel NFSv4.0 verification

A real Linux kernel client mounted the optional Compose NFS export and completed
file I/O, restart recovery and drain persistence on 2026-11-14. This was an
isolated test deployment, not a production mount or a raw-device/CSI test.

## Environment and isolation

| Item | Verified value |
| --- | --- |
| Docker context / Colima profile | `colima-gamja` / `gamja` |
| VM | Ubuntu 24.04.4, arm64, Linux `6.8.0-117-generic` |
| Client package | nfs-utils / nfs-common `2.6.4` installed inside that VM only |
| Project | `gamja-nfs-runtime-20261114-054534` |
| Private bridge | `172.30.95.0/24`; trusted client bridge IP `172.30.95.1` |
| NFS | VM loopback `127.0.0.1:12049`, explicit `vers=4.0`, TCP, AUTH_SYS |
| Mount | `hard,timeo=20,retrans=2,rsize=65536,wsize=65536` |
| Export | Dataset 1, root squash enabled, owner UID 501 / GID 1000, mode 0755 |
| Server lease | 2 seconds for this disposable test |
| Data | Fresh named volume with an explicitly initialized one-GiB regular image |

The separate parent S3/OIDC test project used bridge `172.30.94.0/24` and different
ports/volumes. Only the NFS project was started/recreated/stopped by this test.
Every Docker command specified `--context colima-gamja`, or used the standalone
Compose binary with `DOCKER_CONTEXT=colima-gamja`. The default Docker context
remained `default`. No host package, host trust store, actual block device or
Kubernetes resource was changed.

## Initial interoperability failure and correction

The original image mounted successfully but a normal UID 501 file OPEN entered
an OPEN/RENEW retry loop. No READ/WRITE RPC completed. A 90-second lease
reproduced the failure, ruling out the short test lease as its cause.

The server had bound every clientid lookup to the UID used for SETCLIENTID.
Linux establishes a machine clientid using root credentials, while ordinary
processes OPEN with their own UID. The fix keeps machine client establishment
separate from per-user open/lock ownership:

- OPEN/lock/replay/share state is bound to `(clientid, opaque owner, AUTH_SYS UID)`.
- Stateid and lock reuse under another UID is rejected before data/sequence changes.
- SETCLIENTID_CONFIRM retains its establishment credential check. RENEW accepts
  that principal or one holding an open; other principals receive ACCESS.
- Planned handoff stores the UID in version `GAMJAH02`; old `GAMJAH01` snapshots
  are rejected instead of inventing ownership.

The independent NFSWolf wire tests exercise root/squashed-machine SETCLIENTID,
UID 501 OPEN/I/O, UID 502 stateid/lock/cached-reply denial, share reservations,
RENEW authorization and principal-preserving handoff. The complete NFS suite had
21 passing tests and Clippy passed with warnings denied.

## Actual kernel results

The full runtime sequence used Linux/arm64 image
`sha256:a64649010ec367c6619fadd4a9f5126e41ccfd61095cb4979399d46315d65e26`.

| Check | Result |
| --- | --- |
| Kernel NFSv4.0 mount | Passed; `/proc/mounts` reported `nfs4`, `vers=4.0`, TCP/12049 |
| Nonroot file I/O | UID 501 / GID 1000 wrote and read 262157 bytes |
| Durability calls | File fsync and directory fsync returned successfully |
| Namespace/data changes | Rename, shrink to 100007, extend to 220123 with zero-fill, cross-64-KiB pwrite passed |
| Initial verified content | 220123 bytes; SHA256 `606179f639242c1912589f96595d6aa26caa173ea369ae19551c8d0939659a35` |
| POSIX attributes | File UID 501, GID 1000, mode 0640; inode 5 |
| Root squash | VM root create denied with errno 13 |
| Mounted-client server restart | Passed; inode 5 survived, new append/fsync/rename succeeded |
| Post-restart content | 220146 bytes; SHA256 `4068178f8d9f54dfd6f67833c797a5fef4d917a35265e8ca037d8a9ea65f8114` |
| Explicit control drain | `ok=true`, phase `drained`; observed 0.044 seconds for this idle I/O phase |
| Owner release | Process exited 0; separate network-disabled `native info` opened the same volume successfully |
| Reopen plus cold remount | Same inode, length and SHA256 as post-restart content |

After the final RENEW denial-status correction, final image
`sha256:331a2eced286ae18c53cc283e17b1924e754b4500266bb716a028a319bd3f1b1`
was also checked by a fresh kernel mount and cold read of that same 220146-byte
file, followed by explicit drain (observed 0.0475 seconds after the read completed and
the mount was cleanly removed). This final pass uses the reusable guarded
[client script](tests/nfs_kernel_client.py); exact output/timing is in the private
report. The correction changes a denied request's status and not the accepted
kernel flow.

## Reproducing the client checks

The test setup uses a separately named Compose project, separate named volumes,
a private environment file and a JSON overlay. The overlay enables NFS on
container port2049 / VM loopback12049, sets the exact bridge peer, explicit export
UID/GID, root squash and lease duration. It uses the existing runtime image and
`restart: no` for controlled shutdown observations. Initialization is explicit
and is never rerun on the preserved image.

Inside the dedicated VM, with the isolated server already healthy:

```sh
sudo install -d -o 501 -g 1000 -m 0755 /mnt/your-isolated-nfs-project
sudo mount -t nfs \
  -o vers=4.0,proto=tcp,port=12049,addr=127.0.0.1,hard,timeo=20,retrans=2,rsize=65536,wsize=65536 \
  127.0.0.1:/ /mnt/your-isolated-nfs-project

# Use a fresh case for prepare; subsequent phases use that same case.
python3 /path/to/deploy/compose/tests/nfs_kernel_client.py \
  /mnt/your-isolated-nfs-project prepare --case fresh-case
# Explicitly restart only that project's owner, wait for readiness, then:
python3 /path/to/deploy/compose/tests/nfs_kernel_client.py \
  /mnt/your-isolated-nfs-project after-restart --case fresh-case
# Drain, reopen the same image and remount cold, then:
python3 /path/to/deploy/compose/tests/nfs_kernel_client.py \
  /mnt/your-isolated-nfs-project after-drain --case fresh-case

sudo umount /mnt/your-isolated-nfs-project
sudo rmdir /mnt/your-isolated-nfs-project
```

The script refuses a local directory, a non-Linux host, or a mount outside the
explicit loopback NFSv4.0/12049 test contract. It never formats, mounts, starts
containers, installs packages or changes Docker contexts itself. Run it under
the intended nonroot UID. Do not use an existing user export as its test target.
The example's two-second lease is a test acceleration setting, not production
tuning advice.

## Evidence and cleanup

Sanitized machine-readable results and detailed private command outputs are in:
`deploy/compose/.runtime/gamja-nfs-runtime-20261114-054534/report.json`.
The `.runtime` parent and project directory are private; the bootstrap secret is
not copied into this document or the report. That directory is excluded from
container build context.

Both passes unmounted normally without forced/lazy unmount and removed the VM
mountpoint. Test containers and their private network were removed with this
project's Compose `down`, without `-v`. Its data, spool, Caddy CA and Caddy config
named volumes were initially retained for inspection/reopen. During the later
load-testing task, the user requested cleanup by default; the parent then removed
this old test project's containers, network and volumes after archiving evidence.
Sanitized host reports and scripts remain. Parent project services/volumes were
not changed by the NFS verification commands themselves.

This proves the listed kernel/client/container combination and operations.
It does not establish all Linux/macOS NFS client compatibility, NFSv4.1,
RPCSEC_GSS, hardware power-loss safety, production fencing, throughput, p99 or
RSS bounds. AUTH_SYS remains restricted to explicitly trusted networks/peers.
The measured drain was after completed file I/O, not an NFS load benchmark.
