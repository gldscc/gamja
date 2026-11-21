#!/usr/bin/env python3
"""Count observed GJPIPE02/S3 overlap in one shared-primary mixed lab cell."""

import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path


KINDS = {
    "block_pipeline_checkpoint", "block_pipeline_checkpoint_writer", "block_pipeline_reuse",
    "s3_checkpoint_dispatch_probe", "s3_checkpoint_probe",
}
REASONS = {1: "full", 2: "deadline", 3: "retry", 4: "legacy"}


def ordered(*marks):
    if marks[0] <= 0 or any(a > b for a, b in zip(marks, marks[1:])):
        raise ValueError("invalid checkpoint phase order")


def read_events(path):
    with path.open() as source:
        for line in source:
            kind, *tokens = line.split()
            if kind not in KINDS:
                raise ValueError("unexpected checkpoint event")
            fields = dict(token.split("=", 1) for token in tokens)
            if len(fields) != len(tokens):
                raise ValueError("duplicate checkpoint field")
            yield kind, {key: value if key in {"pool", "incarnation", "cause"} else int(value)
                         for key, value in fields.items()}


def summary(samples):
    if not samples:
        return dict(samples=0, total_ns=0)
    values = sorted(samples)
    return dict(samples=len(values), total_ns=sum(values),
                p50_ns=values[(len(values) - 1) // 2],
                p99_ns=values[(99 * len(values) - 1) // 100])


def census(events, control):
    before, after = (control[key] for key in ("before", "after"))
    pool = before["coordination"]["pool_id"]
    if pool != after["coordination"]["pool_id"] or any(
            row.get("block_store") is not None for row in (before, after)):
        raise ValueError("census requires the same shared primary Pool throughout")

    groups = defaultdict(list)
    pids, incarnations = set(), set()
    for kind, row in events:
        pids.add(row["pid"])
        if kind.startswith("block_"):
            if row["pool"] != pool:
                raise ValueError("Block trace belongs to a different Pool")
            incarnations.add(row["incarnation"])
        groups[kind].append(row)
    if len(pids) != 1 or len(incarnations) > 1:
        raise ValueError("census requires one owner process and Block journal incarnation")

    missing, block_causes, block_results = Counter(), Counter(), Counter()
    phases = defaultdict(list)
    raw = defaultdict(list)
    for row in groups["block_pipeline_checkpoint_writer"]:
        raw[row["start"], row["cut"]].append(row)

    block = []
    for row in sorted(groups["block_pipeline_checkpoint"], key=lambda r: r["due_ns"]):
        cause = row["cause"]
        if cause not in {"window", "reuse"} or row["pending"] <= 0 or (
                cause == "window" and row["pending"] + row["needed"] <= 64):
            raise ValueError("invalid Block checkpoint trigger")
        ordered(row["due_ns"], row["done_ns"])
        block_causes[cause] += 1
        block_results["success" if row["ok"] else "error"] += 1
        phases[cause + "_index_held"].append(row["done_ns"] - row["due_ns"])
        if not row["ok"]:
            continue
        if not 0 < row["end"] - row["start"] <= row["pending"]:
            raise ValueError("invalid Block checkpoint cursor advance")
        writers = [writer for writer in raw[row["start"], row["end"]]
                   if writer["ok"] and row["due_ns"] <= writer["writer_request_ns"]
                   <= writer["done_ns"] <= row["done_ns"]]
        if len(writers) > 1:
            raise ValueError("ambiguous Block checkpoint writer")
        if not writers:
            missing["block_success_without_writer"] += 1
            continue
        writer = writers[0]
        requested, acquired, commit, done = (writer[k] for k in
            ("writer_request_ns", "writer_ns", "commit_ns", "done_ns"))
        ordered(requested, acquired, commit, done)
        phases[cause + "_prepare"].append(requested - row["due_ns"])
        phases[cause + "_writer_wait"].append(acquired - requested)
        phases[cause + "_commit_path"].append(done - commit)
        block.append((row["due_ns"], requested, acquired, row["done_ns"]))

    for row in groups["block_pipeline_reuse"]:
        due, drained, scanned, done = (row[key] for key in
                                     ("due_ns", "drained_ns", "scan_done_ns", "done_ns"))
        ordered(due, drained, scanned, done)
        if not row["floor"] < row["through"] <= row["checkpoint"]:
            raise ValueError("invalid Block reuse cursor advance")
        phases["rollover_checkpoint_drain"].append(drained - due)
        phases["rollover_scan_phase"].append(scanned - drained)
        phases["rollover_materialize_and_grant"].append(done - scanned)

    inner = {}
    for row in groups["s3_checkpoint_probe"]:
        key = row["dispatch_ns"]
        if key == 0:
            missing["s3_inner_without_dispatch_identity"] += 1
        elif key in inner:
            raise ValueError("duplicate S3 checkpoint writer")
        else:
            inner[key] = row

    counts = defaultdict(Counter)
    dispatches = set()
    block_done = [done for _, _, _, done in block]
    if any(a[3] > b[0] for a, b in zip(block, block[1:])):
        raise ValueError("Block checkpoint scopes overlap")
    for row in groups["s3_checkpoint_dispatch_probe"]:
        counts_for_reason = counts[REASONS[row["reason"]]]
        counts_for_reason["dispatch"] += 1
        release, dispatch, worker, done = (row[key] for key in
                                           ("release_ns", "dispatch_ns", "worker_ns", "done_ns"))
        ordered(release, dispatch, worker, done)
        if dispatch in dispatches:
            raise ValueError("duplicate S3 checkpoint dispatch")
        dispatches.add(dispatch)
        probe = inner.pop(dispatch, None)
        if not row["ok"] or not row["objects"]:
            counts_for_reason["empty" if row["ok"] else "error"] += 1
            continue
        counts_for_reason["cuts"] += 1
        if probe is None or not probe["ok"]:
            missing["s3_success_without_writer"] += 1
            continue
        ready, acquired = probe["ready_ns"], probe["writer_ns"]
        ordered(worker, ready, acquired, probe["done_ns"], done)
        if probe["objects"] != row["objects"]:
            raise ValueError("S3 checkpoint writer count differs from dispatch")
        counts_for_reason["complete_cuts"] += 1
        begin = bisect_right(block_done, release)
        for position in range(begin, len(block)):
            due, block_ready, block_writer, _ = block[position]
            if due >= done:
                break
            if due <= release:
                counts_for_reason["pairs_s3_released_during_block_index_scope"] += 1
            if max(due, release) < min(block_writer, acquired):
                counts_for_reason["pairs_pre_acquisition_overlap"] += 1
            if max(block_ready, ready) < min(block_writer, acquired):
                counts_for_reason["pairs_both_writer_requests_pending"] += 1

    missing["s3_writer_without_dispatch"] += len(inner)
    return dict(pool=pool, block_causes=block_causes, block_results=block_results,
                block_complete=len(block), s3_by_release_reason=counts,
                incomplete=missing, phase_ns={name: summary(samples) for name, samples in phases.items()},
                basis="For single direct S3 owner with Block-on-S3 joining disabled. Counts are "
                      "observed timing pairs. The Block index is held in its outer scope; "
                      "transaction fit and join feasibility are unmeasured.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("cell", type=Path, help="mixed cell directory with block-checkpoints.log and control.json")
    args = parser.parse_args()
    log, control = (args.cell / name for name in ("block-checkpoints.log", "control.json"))
    try:
        if log.stat().st_size > 8 << 20 or control.stat().st_size > 2 << 20:
            raise ValueError("checkpoint capture exceeds diagnostic bounds")
        result = census(read_events(log), json.loads(control.read_text()))
    except (OSError, KeyError, TypeError, ValueError) as error:
        parser.error(f"invalid checkpoint capture: {error}")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
