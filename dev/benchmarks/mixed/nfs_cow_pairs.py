#!/usr/bin/env python3
"""Count disjoint receive-only COW opportunities in the two-TCP FILE_SYNC fixture."""

import argparse
from bisect import bisect_right
from collections import Counter
from dataclasses import dataclass
import json
from pathlib import Path


XID_MASK = 0xFF000000
OUTCOMES = {"ok", "backpressure", "error", "unknown"}


class CensusError(ValueError):
    """An input contract error with a sanitized message."""


@dataclass(frozen=True)
class Write:
    worker: int
    received: int
    claim: int
    auth: int
    ready: int
    done: int
    sent_floor: int
    cost: tuple[int, int]
    limit: tuple[int, int]


def attempt_index(lines, prefixes):
    attempts = {}
    for line in lines:
        row = json.loads(line)
        if "xid" not in row:
            continue
        xid, worker, result = row["xid"], row["worker"], row["result"]
        if (type(xid) is not int or not 0 < xid <= 0xFFFFFFFF
                or type(worker) is not int or worker not in (0, 1)
                or xid & XID_MASK != prefixes[worker] or result not in OUTCOMES):
            raise CensusError("invalid attempt XID, worker, or outcome")
        if xid in attempts:
            raise CensusError("duplicate attempt XID")
        attempts[xid] = worker, result
    if {worker for worker, _ in attempts.values()} != {0, 1}:
        raise CensusError("attempt manifest must include both TCP workers")
    return attempts


def log_index(lines, attempts):
    requests, probes = {}, {}
    for line in lines:
        if not line.startswith(("io_request ", "nfs_cow_probe ")):
            continue
        kind, *fields = line.split()
        row = dict(field.split("=", 1) for field in fields)
        if kind == "io_request" and row.get("class") == "nfs":
            xid = int(row["xid"])
            if xid in attempts:
                if xid in requests or row["op"] != "write":
                    raise CensusError("ambiguous fixture WRITE trace")
                requests[xid] = row
        elif kind == "nfs_cow_probe" and int(row.get("trace_id", 0)):
            key = int(row["pid"]), int(row["trace_id"])
            probes.setdefault(key, []).append(row)
    if not requests or len({int(row["pid"]) for row in requests.values()}) != 1:
        raise CensusError("capture must contain fixture traces from one owner process")
    keys = {(int(row["pid"]), int(row["id"])) for row in requests.values()}
    if len(keys) != len(requests):
        raise CensusError("duplicate fixture trace ID")
    return requests, probes


def joined_write(worker, request, probe):
    start, received, claim, auth = (int(request[key]) for key in (
        "mono_start_ns", "nfs_body_ready_ns", "nfs_replay_claim_ns", "nfs_write_auth_ns"))
    ready, writer, commit, done = (int(probe[key]) for key in (
        "ready_ns", "writer_ns", "commit_ns", "done_ns"))
    admitted, reply, sent, released = (int(request[key]) for key in (
        "admitted_us", "reply_ready_us", "reply_sent_us", "slot_released_us"))
    if not (0 < start <= received <= claim <= auth <= ready <= writer <= commit <= done
            <= start + reply * 1000 + 999 and 0 <= admitted <= reply <= sent <= released
            and reply > 0 and released > 0 and start + admitted * 1000 <= received):
        raise CensusError("invalid request/COW phase order or missing request credit")
    cost = int(probe["operations"]), int(probe["bytes"])
    limit = int(probe["max_operations"]), int(probe["max_bytes"])
    if any(used <= 0 or used > bound for used, bound in zip(cost, limit)):
        raise CensusError("invalid COW logical cost or limit")
    return Write(worker, received, claim, auth, ready, done, start + sent * 1000, cost, limit)


def count_pairs(writes, by_worker, cutoff, population):
    claims = [[row.claim for row in worker] for worker in by_worker]
    used = set()
    pairs = 0
    logical_fit = 0
    for lead in writes:
        if lead.claim in used:
            continue
        seal = getattr(lead, cutoff)
        peer = 1 - lead.worker
        # The synchronous fixture has at most one complete unclaimed write on that TCP.
        index = bisect_right(claims[peer], seal)
        if index == len(by_worker[peer]):
            continue
        follower = by_worker[peer][index]
        if follower.claim in used or follower.received > seal:
            continue
        used.update((lead.claim, follower.claim))
        pairs += 1
        if lead.limit == follower.limit and all(
                a + b <= limit for a, b, limit in zip(lead.cost, follower.cost, lead.limit)):
            logical_fit += 1
    return {
        "offered_pairs": pairs,
        "offered_members": 2 * pairs,
        "offered_member_fraction": 2 * pairs / population if population else 0,
        "offered_pairs_within_logical_limits": logical_fit,
    }


def census(log, attempt_lines, prefixes):
    attempts = attempt_index(attempt_lines, prefixes)
    requests, probes = log_index(log, attempts)
    counts = Counter({name: 0 for name in (
        "acknowledged", "unacknowledged", "unacknowledged_with_trace", "missing_ack_trace",
        "ack_without_replay_claim", "missing_successful_cow", "joined_successful_cow")})
    writes = []
    for xid, (worker, result) in attempts.items():
        request = requests.get(xid)
        if result != "ok":
            counts["unacknowledged"] += 1
            counts["unacknowledged_with_trace"] += request is not None
            continue
        counts["acknowledged"] += 1
        if request is None:
            counts["missing_ack_trace"] += 1
            continue
        if int(request["status"]) != 0:
            raise CensusError("client ACK disagrees with server WRITE status")
        candidates = probes.get((int(request["pid"]), int(request["id"])), ())
        if not int(request["nfs_replay_claim_ns"]):
            if candidates or int(request["nfs_write_auth_ns"]):
                raise CensusError("unclaimed WRITE has authorization or COW evidence")
            counts["ack_without_replay_claim"] += 1
            continue
        if len(candidates) > 1:
            raise CensusError("ambiguous COW join for a singleton WRITE")
        if not candidates or int(candidates[0]["ok"]) != 1:
            counts["missing_successful_cow"] += 1
            continue
        writes.append(joined_write(worker, request, candidates[0]))
        counts["joined_successful_cow"] += 1

    writes.sort(key=lambda row: row.claim)
    if any(a.done >= b.claim for a, b in zip(writes, writes[1:])):
        raise CensusError("COW WRITE replay claims overlap or have ambiguous order")
    by_worker = [[row for row in writes if row.worker == worker] for worker in range(2)]
    if any(a.sent_floor > b.received for worker in by_worker for a, b in zip(worker, worker[1:])):
        raise CensusError("fixture connection has more than one outstanding WRITE")
    # Missing joins remain in the denominator so incomplete logs cannot inflate coverage.
    population = counts["acknowledged"] - counts["ack_without_replay_claim"]
    return {
        "counts": dict(counts),
        "eligible_ack_denominator": population,
        "coverage_complete": counts["joined_successful_cow"] == population,
        "receive_only_upper_bounds": {
            "at_authorization": count_pairs(writes, by_worker, "auth", population),
            "at_pre_writer": count_pairs(writes, by_worker, "ready", population),
        },
    }


def xid_prefix(text):
    try:
        prefix = int(text, 0)
    except ValueError:
        prefix = 0
    if not 0 < prefix <= XID_MASK or prefix & XID_MASK != prefix:
        raise argparse.ArgumentTypeError("expected one nonzero high-byte prefix such as 0x7d000000")
    return prefix


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server_log", type=Path)
    parser.add_argument("--attempts", required=True, type=Path,
                        help="client JSONL with xid, result and worker for each WRITE")
    parser.add_argument("--xid-prefix", required=True, action="append", type=xid_prefix,
                        help="supply worker 0 then worker 1; the fixture fixes distinct same-owner inodes")
    args = parser.parse_args()
    if len(args.xid_prefix) != 2 or len(set(args.xid_prefix)) != 2:
        parser.error("exactly two distinct worker XID prefixes are required")
    try:
        with args.server_log.open() as log, args.attempts.open() as attempts:
            report = census(log, attempts, args.xid_prefix)
    except OSError:
        raise SystemExit("cannot read census inputs") from None
    except CensusError as error:
        raise SystemExit(str(error)) from None
    except (KeyError, TypeError, ValueError):
        raise SystemExit("invalid census inputs") from None
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
