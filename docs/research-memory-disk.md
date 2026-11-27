# Memory and Disk Bounds: Information-Theoretic Notes

These notes derive the information-theoretic and queueing bounds behind Gamja's disk-resident indexing, short-handle manifests, and bounded-memory admission control. They explain why the `volume::Store` COW B+Tree layout behaves the way it does as chunk counts grow.

## 1. Separating What Scales With `N` vs `R`

```text
N = unique chunks in a dataset
R = total chunk references across all live manifests
U = 2^256 (SHA/BLAKE3 digest universe)

Disk = compressed payloads
     + per-unique-chunk index & locator metadata * N
     + per-reference manifest entry * R
     + namespace / inode / table metadata + WAL / GC headroom

RAM  = runtime + connection / worker pools
     + bounded S3-FIFO page cache + OverlayWal delta
     + active in-flight transfer credits
```

Under high deduplication (`R >> N`), shaving bytes from per-reference manifest entries (`R`) outweighs shaving a few bytes per unique chunk (`N`). Every byte removed from an index entry must also be checked against extra disk I/O pushed onto the read or verification path.

## 2. Information-Theoretic Lower Bound on Exact Digest Sets

Any standalone data structure that distinguishes an arbitrary set of `N` 256-bit digests out of `U = 2^256` possibilities must distinguish `binomial(U, N)` subsets:

```text
log2 binomial(U, N) ≈ N * (log2(U) - log2(N) + log2(e)),  for N << U
```

| Unique Chunks (`N`) | Bits / Key Lower Bound | Minimum Set Representation | Raw 32 B Keys |
| --- | ---: | ---: | ---: |
| `100,000,000` | `230.87 bits ≈ 28.86 B` | `2.886 GB` | `3.20 GB` |
| `1,000,000,000` | `227.55 bits ≈ 28.44 B` | `28.443 GB` | `32.00 GB` |

Random cryptographic digests are incompressible in general (`~10%` theoretical savings at `N = 100M` before storing any physical location, generation, or B+Tree framing). Only prefix compression on sorted keys or offloading full-digest verification onto payload headers trades space without violating the counting bound.

## 3. Why MPHF and Small Global Bloom Filters Are Not Free

- **Minimal Perfect Hash Functions (MPHF)**: Asymptotic function storage approaches `log2(e) ≈ 1.443 bits/key` (`18.03 MB` at `N = 100M`), as in [PTHash](https://arxiv.org/abs/2104.10402) and [RecSplit](https://arxiv.org/abs/1910.06416). However, an MPHF is **not** a membership structure: querying an unknown key still maps to some slot in `[0, N)`, so full keys, values, and dynamic delta updates still must live on disk and be verified.
- **Undersized Global Bloom Filters**: With `m` bits and `k` hash functions, false-positive rate `p ≈ (1 - exp(-kN/m))^k`. At `N = 100M`, a `4 MiB` global Bloom filter yields `p ≈ 94.92%` (`k = 1`), filtering only ~`5%` of non-existent keys. Even a `1%` target needs `114.26 MiB` of raw bit array before partition directories or delta maintenance.
- **On-Disk Partitioned Filters**: If reading a missing filter block costs `1` I/O and a false positive costs another index I/O, expected miss cost becomes `1 + p` I/Os—worse than `1` direct B+Tree leaf read unless hot filter blocks stay pinned in cache.

## 4. Short Internal Chunk Handles (`24 B/ref` Savings)

Separating content deduplication from manifest references isolates `R` from 32-byte hashes:

```text
Content dedup lookup:  (DatasetId, 32 B BLAKE3) -> 8 B ChunkHandle
Manifest reference:    8 B ChunkHandle + 4 B logical length
Physical resolution:   (DatasetId, ChunkHandle) -> Address + codec + generation
```

Replacing 32-byte digests with 8-byte `ChunkHandle`s saves `24 B` per manifest reference (`24 GB` at `R = 1B` references), assuming `ChunkHandle`s are never reused across deleted chunks without bumping physical segment generations.

## 5. Comparison With Classic Storage Engine Literature

| System / Paper | Key Idea | Constraint in Gamja |
| --- | --- | --- |
| [SILT (SOSP 2011)](https://www.pdl.cmu.edu/PDL-FTP/Storage/sosp11_silt.pdf) | Log + compact static entropy-coded trie | `0.7 B/key` still needs `70 MB` at `N = 100M`, and `1.01` average flash reads is not a `p99` bound |
| [Data Domain (FAST 2008)](https://www.usenix.org/legacy/event/fast08/tech/full_papers/zhu/zhu_html/index.html) | Stream locality prefetching + full index fallback | Sequential backup locality breaks down under random NFS/Block/Table writes |
| [Sparse Indexing (FAST 2009)](https://www.usenix.org/legacy/event/fast09/tech/full_papers/lillibridge/lillibridge.pdf) | Sampled segment matching | Trades missed deduplication for smaller RAM; Gamja keeps exact per-dataset deduplication |
| [RUM Conjecture (EDBT 2016)](https://openproceedings.org/2016/conf/edbt/paper-12.pdf) | Read / Update / Memory-Space amplification tradeoff | Frames B+Tree + `OverlayWal` vs LSM compaction tradeoffs |

## 6. Queueing Limits on Tail Latency (`p99`)

Bounded RAM alone does not bound `p99` under unbounded arrival rates. In a simple `M/M/1` queue with service rate `μ` and arrival rate `λ < μ`:

```text
T99 = ln(100) / (μ - λ)
```

At `μ = 100,000 ops/s`, `90%` utilization gives `T99 ≈ 0.46 ms`, while `99%` utilization jumps 10x to `4.61 ms`—before accounting for SSD internal GC, `fsync` stalls, or network retransmits. This is why Gamja bounds admission at the edge via [`CreditGate`](../crates/transport/src/rpc/qos.rs), [`Admission Credits`](../crates/contracts/src/admission.rs), `P0 > P1 > P2` QoS scheduling, and backpressure (`ResourceExhausted` / `SlowDown`), rather than buffering unbounded queues.

## 7. On-Disk Byte Accounting

In `crates/pool/src/blob`:

- **Hash Index entry**: `55 B` key (`14 B` prefix + dataset + BLAKE3) + `8 B` handle + `8 B` inline descriptors = `71 B` leaf payload.
- **Locator entry**: `31 B` key + `66 B` value + `8 B` inline descriptors = `105 B` leaf payload.
- **Total index/locator payload**: `176 B` per unique chunk (excluding B+Tree page headers, internal branch nodes, COW history, and fill factor).
- **Manifest block**: packs up to `16` chunks (`194 B` value + `47 B` key + `8 B` descriptors = `249 B` leaf payload, ~`15.56 B/ref` when full).
- **Online GC mark table (`OnlineMarks`)**: `25 B` key + occupancy tag + `6 B` counter = `32 B` disk slot allocated at `<= 50%` load factor so GC mark state scales on disk while keeping RAM `O(1)`.
