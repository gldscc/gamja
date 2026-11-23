#!/usr/bin/env python3
"""Join a kernel trace snapshot to native owner traces from the same capture."""

import argparse
from collections import defaultdict
import json
import re
from pathlib import Path

EVENT = re.compile(r": gamja_block_(request|owner_rpc): (.*)$")
FIELDS = re.compile(r"(\w+)=(\S+)")


def owner_requests(owners):
    # A Pool can restart with the same endpoint and a fresh request counter.
    # Keep multiple records for an ID so ambiguity cannot bind the wrong owner.
    index = defaultdict(list)
    for pool, log in owners.items():
        seen = set()
        with log.open() as stream:
            for line in stream:
                if not line.startswith("io_request "):
                    continue
                fields = dict(FIELDS.findall(line))
                if fields.get("class") != "block" or "id" not in fields or line in seen:
                    continue
                seen.add(line)
                index[(pool, int(fields["id"]))].append(fields)
    return index


def observed_route_overlap(exchanges):
    routes = defaultdict(list)
    for exchange in exchanges:
        routes[(exchange["pool"], exchange["shard"], exchange["op"])].append(exchange)
    summary = []
    for (pool, shard, op), spans in sorted(routes.items()):
        edges = []
        for span in spans:
            begin, elapsed = span["started_ns"], span["elapsed_ns"]
            if elapsed > 0:
                edges.extend(((begin, 1), (begin + elapsed, -1)))
        active = peak = 0
        # Intervals are half-open. Completion sorts before another start at that tick.
        for _, delta in sorted(edges):
            active += delta
            peak = max(peak, active)
        summary.append(dict(pool=pool, shard=shard, wire_op=op, captured_rpcs=len(spans),
                            observed_peak_inflight=peak))
    return summary


def observed_kernel_stages(requests):
    operations = defaultdict(list)
    for request in requests:
        operations[request["op"]].append(request)
    result = {}
    for op, rows in sorted(operations.items()):
        rank = (99 * len(rows) + 99) // 100 - 1
        result[op] = dict(captured_requests=len(rows), **{
            field: sorted(row[field] for row in rows)[rank]
            for field in ("queue_ns", "schedule_ns", "execute_ns", "completion_ns")
        })
    return result


def analyze(trace, owners, wall_offsets=None):
    native = owner_requests(owners)
    requests, exchanges = {}, defaultdict(list)
    matched, ambiguous, missing = 0, 0, 0
    with trace.open() as stream:
        for line in stream:
            event = EVENT.search(line)
            if not event:
                continue
            kind, text = event.groups()
            fields = dict(FIELDS.findall(text))
            cookie = int(fields["cookie"])
            if kind == "request":
                if cookie in requests:
                    raise ValueError("duplicate request cookie in this kernel capture")
                requests[cookie] = {
                    key: val if key in ("dev", "lanes") else int(val)
                    for key, val in fields.items()
                }
                continue
            exchange = {
                key: val if key == "pool" else int(val)
                for key, val in fields.items()
            }
            request = exchange["owner_request"]
            candidates = []
            if request and wall_offsets is not None:
                start = exchange["started_ns"] + wall_offsets[0]
                end = exchange["started_ns"] + exchange["elapsed_ns"] + wall_offsets[1]
                candidates = [
                    row for row in native[(exchange["pool"], request)]
                    if "wall_ns" in row and start <= int(row["wall_ns"]) <= end
                ]
            if len(candidates) == 1:
                owner = candidates[0]
                exchange["owner"] = {
                    key: int(owner[key])
                    for key in (
                        "pid", "id", "wall_ns", "total_us", "slot_wait_us",
                        "storage_queue_us", "storage_us", "commit_queue_us",
                        "journal_queue_us", "approval_queue_us", "device_queue_us", "device_us", "send_us",
                    )
                    if key in owner
                }
                matched += 1
            elif candidates:
                exchange["owner_match"] = "ambiguous"
                ambiguous += 1
            else:
                exchange["owner_match"] = "missing"
                missing += 1
            exchanges[cookie].append(exchange)
    for cookie, request in requests.items():
        request["owner_spans"] = sorted(exchanges.get(cookie, ()), key=lambda row: row["span"])
    multispan = [request for request in requests.values() if len(request["owner_spans"]) > 1]
    return {
        "requests": len(requests),
        "requests_with_multiple_owner_spans": len(multispan),
        "multispan_example": max(multispan, key=lambda row: row["elapsed_ns"], default=None),
        "rpcs": sum(map(len, exchanges.values())),
        "rpcs_without_request_end": sum(len(v) for k, v in exchanges.items() if k not in requests),
        "matched_owner_requests": matched,
        "ambiguous_owner_requests": ambiguous,
        "missing_owner_requests": missing,
        "observed_route_overlap": observed_route_overlap(span for group in exchanges.values() for span in group),
        "captured_kernel_stage_p99_by_op": observed_kernel_stages(requests.values()),
        "slowest": sorted(requests.values(), key=lambda row: row["elapsed_ns"], reverse=True)[:16],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("trace", type=Path)
    parser.add_argument("--owner", metavar="POOL=LOG", action="append", default=[])
    parser.add_argument("--wall-offset-ns", nargs=2, type=int, metavar=("MIN", "MAX"),
                        help="observed lower and upper bounds of owner wall time minus kernel monotonic time")
    args = parser.parse_args()
    owners = {}
    for item in args.owner:
        pool, sep, path = item.partition("=")
        if not sep or not re.fullmatch(r"[0-9a-fA-F]{32}", pool) or pool.lower() in owners:
            parser.error("expected a distinct hexadecimal Pool ID for each owner log")
        owners[pool.lower()] = Path(path)
    if owners and (args.wall_offset_ns is None or args.wall_offset_ns[0] > args.wall_offset_ns[1]):
        parser.error("owner matching requires a calibrated --wall-offset-ns interval")
    print(json.dumps(analyze(args.trace, owners, args.wall_offset_ns), indent=2))


if __name__ == "__main__":
    main()
