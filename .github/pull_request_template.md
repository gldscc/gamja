## Why

<!-- Describe the problem being solved, supporting evidence, and why the change is needed. -->

## What

<!-- Describe the before/after behavior seen by users or operators and the key changes made. -->

## How

<!-- Explain the implementation approach and any design decisions relevant to review. -->

## Verification

<!-- Record the checks actually run and their results, along with any checks not run and why. -->

## Checklist

<!-- Check only items you have actually verified, and note reasons for any items that are N/A or unverified. All quality and performance checks apply to the files modified or added in this PR. -->

### Architecture & Responsibility Boundaries
- [ ] Identified the protocol, control, storage, and deployment layers involved and the owning component for each responsibility.
- [ ] **Clean Architecture (within modified scope)**: Kept each responsibility inside its owning boundary (`model` → `contracts` → engine/adapters → `apps`), avoided mutating or duplicating internal state, and used explicit contracts across boundaries.
- [ ] Updated generated code and relevant consumers for any contract changes (if applicable).

### Clean Code & SRP (Within Modified Scope)
- [ ] **Clean Code**: Left no duplicated logic, magic values, unnecessary allocations/clones, or lint/`clippy` warnings, and made error handling, boundary conditions, and intent clear.
- [ ] **Single File, Single Function, Single Responsibility (SRP)**: Kept each modified or added file and function focused on a single clear responsibility without creating bloated God files or long God functions.

### Scale-Out Bottleneck Review (Within Modified Scope)
- [ ] **Multi-Core & Multi-Node Bottlenecks**: Verified that modified hot paths do not introduce per-request global `Mutex` serialization, synchronous blocking I/O or `Drop` RPCs on async reactor threads, uncached remote RPC amplification (including N+1 lookups), single-connection-per-peer bottlenecks, or unnecessary large-buffer clones. (If no hot paths were touched, state why.)

### Hard-Cut, SSOT & Storage Invariant Gate (Zero Legacy Residue)
- [ ] **Zero Additive Layering / Dual-Backend Residue**: Physically deleted superseded code paths, legacy config flags/fallbacks, and transitional `Option`/`enum` shims in this PR (zero dead or dual branches left behind).
- [ ] **Capability Sealing & SSOT Reuse**: Reused canonical authorities from `AGENTS.md` (zero local duplicate codecs/verifiers/coordinators), routed durable state mutations through replicated ports (zero raw `volume::Store` bypasses), and added zero operational full-table scans (`ScanReq` / whole-table RAM materialization) or `"__*"` magic-key smuggling.
- [ ] **Multi-Shard (`K >= 4`), Failover & Zero-Residual Proof**: Verified modified stateful paths under multi-shard routing (`K >= 4`), restart/Primary-to-Follower failover, and exact zero residual KV keys / Slab refcounts after delete/drop/TTL/abort (or stated why N/A for pure stateless changes).

### Verification & PR Documentation
- [ ] Recorded actual verification results and any unverified reasons above.
- [ ] PR title and description match the final changes and are written in English.
