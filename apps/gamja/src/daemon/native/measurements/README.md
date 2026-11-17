# Native idle memory observations

Reproduce from the repository root:

```sh
cargo build --release -p gamja
python3 apps/gamja/src/daemon/native/measurements/sample_rss.py
```

The script explicitly creates a new 512 MiB **regular image** in a private `/tmp` directory, starts the actual native binary, waits until Argon2id bootstrap and listener initialization finish, observes point RSS at readiness/+4s/+10s, and drains the owner. It never formats or writes a block device. The exact TOML is embedded in the script. Features are S3, NFS and initialized local-admin auth, OIDC unconfigured, current-thread Tokio with four blocking workers, default requested Store budget 32 MiB/cache 2 MiB, and two-second NFS lease/grace. One-second identity/filesystem maintenance is active, including resumed orphan maintenance after grace.

| Run | Point RSS ready / +4s / +10s | Darwin physical footprint |
| --- | --- | --- |
| [Initial](2026-11-14-macos-arm64.json) | 26,240 / 6,880 / 6,928 KiB | Not collected |
| [With footprint](2026-11-14-macos-arm64-footprint.json) | 26,192 / 26,320 / 26,400 KiB | 22,626,664 bytes current and reported peak (~21.58 MiB), measured after +10s |

The host was macOS 27.0.1 arm64. Each run used a fresh empty image and exited successfully after drain. Raw JSON retains timestamps, commands, units and the complete `footprint` output. The first run's low late RSS was not reproduced by the second; do not generalize a 6.7 MiB idle requirement from it. macOS `ps` RSS omits compressed pages and is not total physical footprint. `footprint` provides a distinct Darwin accounting measure; its reported peak is retained literally, without claiming that it measures Linux/cgroup charged memory or disk page cache.

These observations are below 30 MB for this empty-image release scenario. They do not establish an allocator/RSS ceiling, capacity independence at 100 million chunks, loaded OIDC/JWKS behavior, concurrent request/Argon memory, Linux raw-device page-cache charging, IOPS, or p99 latency. Those require separate measured workloads and environments. A debug native smoke observation was 34,352 KiB (~33.55 MiB) and exceeded the idle target.
