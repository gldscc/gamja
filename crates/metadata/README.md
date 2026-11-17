# Metadata decisions and recovery

The operation log and publication ledger retain immutable request/results. They
are not the startup delivery work list. New stores include the required
`decision_outbox_version=1` feature and a `decision_outbox` table. Missing or
unknown features require explicit offline migration; opening an old history
never silently creates an empty recovery queue.

COMMITTED or ABORTED and its outbox entry persist in the same transaction.
The queue holds at most 4096 entries per metadata role. Capacity is checked
before changing a decision or namespace; a full queue returns ResourceExhausted
and preserves the prior state. Idempotent terminal retries ensure an entry,
including after a previous acknowledgement. Pending preparations are not queued.

Storage applies the Blob decision, then acknowledges the matching immutable
decision. Apply or acknowledgement failure is Deferred and leaves recoverable
work. Acknowledgements are idempotent and reject different decisions. Outbox
scans are ordered and limited to 128 decisions. Native Pool open processes only
this bounded queue for user and system metadata roles. The explicit full-history
`Storage::reconcile` API remains available for diagnostics/manual replay.

GC treats queued committed receipts as DecisionReplay references: their body
may already have been retired after namespace replacement. Current namespace
objects remain Live. Aborted queued requests contain no receipt; native pending
and prepared manifests are handled separately by the collector.
