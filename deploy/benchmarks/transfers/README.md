# Streaming transfer and cancellation probe

This is an explicit client, intended to run inside the benchmark VM. It never
starts, stops, or changes a Docker service, VM, or storage device. Run each server
profile against a fresh, identically configured pool; server sampling and lifecycle
are managed separately.

```sh
python3 deploy/benchmarks/transfers/run.py \
  --s3-url https://s3.example.test \
  --registry-url https://registry.example.test \
  --ca-file /var/tmp/private/ca.pem \
  --credentials-file /var/tmp/private/credentials.json \
  --username benchmark-role \
  --jwt-file /var/tmp/private/web-identity.jwt \
  --bucket objects --repository test/transfers --namespace transfers \
  --new-output /var/tmp/gamja-transfer-profile-NEW \
  --bytes 67108864 --concurrency 2 --seed 17 --phase all
```

`--phase basic` runs only concurrent S3 PUT/full GET and registry POST/final PUT/full
GET. `all` also checks 4 KiB and one-byte ranges, empty objects, slow download
cancellation, and interrupted uploads. Registry authentication is Basic role alias
plus an external OIDC JWT. S3 credentials use the existing e2e JSON fields
`access_key`, `secret_key`, and `session_token`. Credentials must remain valid for
the run; this tool neither refreshes nor logs them. TLS CA and hostname verification
are mandatory. Upload redirects to another origin are rejected.

The new output directory must have an existing parent. Keep it outside the server
data volume, preferably under `/var/tmp`. It contains one generated file per
worker, `raw.jsonl`, and `report.json`, with private directory/file permissions.
64 MiB × two workers creates 128 MiB of client fixtures. The size cap is 256 MiB
per file and concurrency is restricted to one or two. Fixtures use distinct seeds
per worker, fixed 64 KiB SHAKE256 generator blocks, and SHA256 over exact bytes.
Generation and upload hashing finish before the API windows. Reusing seed and
size gives identical source bytes across server profiles, regardless of either
client or server buffer policy. No full object is loaded into client memory.

Client network/file chunks default to 64 KiB. Numeric CLI options take precedence
over these environment defaults:

| Variable | Default | Bounds |
| --- | ---: | --- |
| `GAMJA_BENCH_TRANSFER_BYTES` | 67108864 | 256 KiB–256 MiB |
| `GAMJA_BENCH_TRANSFER_CONCURRENCY` | 2 | 1–2 |
| `GAMJA_BENCH_TRANSFER_SEED` | 17 | 0–2⁶⁴−2 |
| `GAMJA_BENCH_TRANSFER_CLIENT_BUFFER_BYTES` | 65536 | 4–256 KiB |
| `GAMJA_BENCH_TRANSFER_PAUSE_SECONDS` | 3 | 1–10 |
| `GAMJA_BENCH_TRANSFER_TIMEOUT_SECONDS` | 120 | 5–300 |

Server buffer selection remains independent, for example
`GAMJA_CONFIG__S3__STREAM_BUFFER_BYTES=16384` and `...__STREAM_BUFFER_COUNT=1`
(with corresponding `REGISTRY` fields). This client does not alter those fields.

For each protocol, the slow test opens one or two full downloads, reads one byte,
pauses three seconds with a small requested client receive buffer, then closes the
response and socket. A concurrent 4 KiB range may wait for cancellation when both
server workers are occupied. Another verified range runs after cancellation.
The interrupted upload sends exactly 128 KiB of a larger declared body before
closing; this is a client-sent prefix, not proof that the backend accepted it.
S3 HEAD must remain 404. Registry upload status must retain offset zero, followed
by explicit cancellation. Registry offsets are not retried or silently reset.

`raw.jsonl` records every attempted API, status when available, bytes, verification,
deliberate cancellation, wall time, and Unix nanosecond windows. `report.json`
contains phase windows and fixture identities for external RSS/block-I/O samples.
Download wall time includes streaming SHA256 verification and client work. These
are a few functional transfers, insufficient for p99, IOPS, or SLO claims. Server
RSS, cgroup memory, native requested-byte budgets, and kernel buffers are distinct
measurements; obtain them from the external observer.

Archive sanitized results, then delete generated payload files and temporary
credentials. Retain metrics, not secrets or synthetic server data; perform normal
drain and project-scoped cleanup through the common benchmark procedure.

Focused tests require no network or server:

```sh
/usr/bin/python3 -m unittest discover -s deploy/benchmarks/transfers -p 'test_*.py'
```
