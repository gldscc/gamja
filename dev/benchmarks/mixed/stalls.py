#!/usr/bin/env python3
"""Align mixed benchmark attempts and bounded guest scheduler samples."""
import argparse
from bisect import bisect_left, bisect_right
from collections import deque
import json
import os
from pathlib import Path
import re
import selectors
import subprocess
import sys
import time

INTERVAL_NS = 20_000_000
FLUSH_HOST_INTERVAL_NS = 2_000_000
LONG_NS = 50_000_000
CPU_FIELDS = ("user", "nice", "system", "idle", "iowait", "irq", "softirq", "steal")
CLOCK_KEYS = ("wall_ns", "monotonic_ns")


def monotonic_ns():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def clocks():
    start = monotonic_ns()
    wall = time.time_ns()
    return {"wall_ns": wall, "monotonic_ns": start,
            "wall_mono_offset_ns": [wall - monotonic_ns(), wall - start]}


def sample_clocks():
    result = clocks()
    if hasattr(time, "CLOCK_BOOTTIME"):
        awake, elapsed = time.CLOCK_MONOTONIC, time.CLOCK_BOOTTIME
    elif hasattr(time, "CLOCK_UPTIME_RAW") and hasattr(time, "CLOCK_MONOTONIC_RAW"):
        awake, elapsed = time.CLOCK_UPTIME_RAW, time.CLOCK_MONOTONIC_RAW
    else:
        return result
    low = time.clock_gettime_ns(awake)
    continuous = time.clock_gettime_ns(elapsed)
    high = time.clock_gettime_ns(awake)
    result["suspend_offset_ns"] = [continuous - high, continuous - low]
    return result


def measure_clock(args):
    process = subprocess.Popen([str(arg) for arg in args], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
    try:
        with selectors.DefaultSelector() as readable:
            readable.register(process.stdout, selectors.EVENT_READ)
            probes = []
            for _ in range(7):
                before = clocks()
                process.stdin.write(b"\n")
                process.stdin.flush()
                if not readable.select(4):
                    raise TimeoutError("guest clock probe did not reply")
                reply = process.stdout.readline()
                after = clocks()
                guest = json.loads(reply)
                if after["wall_ns"] < before["wall_ns"]:
                    continue
                probes.append({
                    "rtt_ns": after["monotonic_ns"] - before["monotonic_ns"],
                    **{key: [guest[key] - after[key], guest[key] - before[key]] for key in CLOCK_KEYS},
                })
            if not probes:
                raise ValueError("no clock probe with an ordered wall interval")
            return min(probes, key=lambda probe: probe["rtt_ns"])
    finally:
        process.stdin.close()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
        process.stdout.close()


def guest_sample(disk=None):
    from observe import pressure_totals

    start = sample_clocks()
    with Path("/proc/stat").open() as stat:
        fields = stat.readline().split()
    if fields[0] != "cpu" or len(fields) < 1 + len(CPU_FIELDS):
        raise ValueError("guest CPU counters missing")
    cpu = dict(zip(CPU_FIELDS, map(int, fields[1:])))
    psi = {kind: pressure_totals(Path("/proc/pressure") / kind) for kind in ("cpu", "io", "memory")}
    backing = {}
    if disk is not None:
        fields = list(map(int, (disk / "stat").read_text().split()))
        backing = dict(reads=fields[0], writes=fields[4], in_flight=fields[8], io_ms=fields[9],
                       weighted_io_ms=fields[10])
        if len(fields) >= 17:
            backing.update(flushes=fields[15], flush_ms=fields[16])
    return dict(start, end_monotonic_ns=monotonic_ns(), cpu_ticks=cpu, pressure_us=psi, disk=backing)


def host_sample(processes):
    """Sample whole-VM process CPU without spawning a tool on each interval."""
    if not processes:
        return sample_clocks
    import ctypes as c

    # Darwin SDK sys/resource.h, RUSAGE_INFO_V0.
    class Rusage(c.Structure):
        _fields_ = [("uuid", c.c_uint8 * 16)] + [
            (key, c.c_uint64) for key in ("user", "system", "idle_wakes", "interrupt_wakes",
                                         "pageins", "wired", "rss", "footprint", "started", "exited")
        ]

    proc_rusage = c.CDLL("/usr/lib/libproc.dylib").proc_pid_rusage
    proc_rusage.argtypes = (c.c_int, c.c_int, c.POINTER(Rusage))
    proc_rusage.restype = c.c_int
    timebase = (c.c_uint32 * 2)()
    if c.CDLL(None).mach_timebase_info(c.byref(timebase)) != 0 or not timebase[1]:
        raise RuntimeError("Darwin timebase is unavailable")
    usage = Rusage()
    identities = {}

    def sample():
        start = sample_clocks()
        cpu = {}
        for role, pid in processes.items():
            if proc_rusage(pid, 0, c.byref(usage)) != 0:
                continue
            if identities.setdefault(role, usage.started) == usage.started:
                cpu[role] = (usage.user + usage.system) * timebase[0] // timebase[1]
        return dict(start, end_monotonic_ns=monotonic_ns(), vm_cpu_ns=cpu)

    return sample


def triggered(path):
    try:
        return path.is_file()
    except PermissionError:
        # A host-shared marker may be temporarily inaccessible as it appears.
        return False


def sample_loop(seconds, sample, trigger=None, *, interval_ns=INTERVAL_NS):
    next_sample = monotonic_ns()
    deadline = next_sample + int(seconds * 1e9)
    pending = deque(maxlen=256)
    if trigger is not None:
        print('{"ring_ready":true}', flush=True)

    def dump():
        for item in pending:
            print(json.dumps(item, separators=(",", ":")))
        sys.stdout.flush()

    with selectors.DefaultSelector() as stop:
        stop.register(sys.stdin, selectors.EVENT_READ)
        while next_sample < deadline:
            row = sample()
            if trigger is None:
                print(json.dumps(row, separators=(",", ":")), flush=True)
            else:
                pending.append(row)
                if triggered(trigger):
                    dump()
                    return
            now = monotonic_ns()
            next_sample = max(next_sample + interval_ns, now)
            if stop.select((next_sample - now) / 1e9):
                break
    if trigger is not None and triggered(trigger):
        dump()


def clock_envelope(before, after):
    return {key: [min(before[key][0], after[key][0]), max(before[key][1], after[key][1])]
            for key in CLOCK_KEYS}


def read_rows(path):
    with path.open() as stream:
        for line in stream:
            row = json.loads(line)
            if not row.get("ring_ready"):
                yield row


def clock_statistics(rows):
    skew = [row["wall_ns"] - row["monotonic_ns"] for row in rows]
    gaps = [current["monotonic_ns"] - previous["monotonic_ns"] for previous, current in zip(rows, rows[1:])]
    if not gaps or min(gaps) <= 0:
        raise ValueError("missing or non-increasing stall-sampler timestamps")
    return {"samples": len(rows), "max_gap_ns": max(gaps), "median_gap_ns": sorted(gaps)[len(gaps)//2],
            "wall_minus_monotonic_span_ns": max(skew) - min(skew),
            "max_collection_ns": max(row.get("end_monotonic_ns", row["monotonic_ns"]) - row["monotonic_ns"]
                                     for row in rows)}


def clock_step(previous, current, key):
    if key not in previous or key not in current:
        return None
    return [current[key][0] - previous[key][1], current[key][1] - previous[key][0]]


def cpu_delta(previous, current):
    before = previous.get("vm_cpu_ns", {})
    return {role: now - before[role] for role, now in current.get("vm_cpu_ns", {}).items()
            if role in before and now >= before[role]}


def gap_events(rows):
    events = []
    origin = rows[0]["monotonic_ns"]
    for previous, current in zip(rows, rows[1:]):
        start = previous["monotonic_ns"]
        gap = current["monotonic_ns"] - start
        if gap < LONG_NS:
            continue
        collection = previous.get("end_monotonic_ns", start) - start
        events.append({
            "start_since_sampler_ns": start - origin, "gap_ns": gap,
            "previous_collection_ns": collection, "between_collections_ns": gap - collection,
            "wall_step_ns": clock_step(previous, current, "wall_mono_offset_ns"),
            "suspend_step_ns": clock_step(previous, current, "suspend_offset_ns"),
            "vm_cpu_delta_ns": cpu_delta(previous, current),
        })
    return {"count": len(events),
            "largest": sorted(events, key=lambda event: event["gap_ns"], reverse=True)[:8]}


def sampled_vm_cpu(rows):
    totals = {}
    for row in rows:
        for role, value in row.get("vm_cpu_ns", {}).items():
            total = totals.setdefault(role, {"samples": 0, "cpu_ns": 0, "first": value})
            total["samples"] += 1
            total["cpu_ns"] = value - total["first"]
    return {role: {key: value for key, value in total.items() if key != "first"}
            for role, total in totals.items()}


def host_cpu_during(rows, bounds, guest_start, guest_end, *, role="server"):
    """Use only CPU observations wholly inside the guest call at every clock offset."""
    low, high = bounds["monotonic_ns"]
    since, until = guest_start - low, guest_end - high
    enclosed = [row for row in rows if since <= row["monotonic_ns"]
                and row["end_monotonic_ns"] <= until]
    result = dict(samples=len(enclosed), usable_intervals=0, process_cpu_ns=0,
                  covered_ns=0, longest_flat_cpu_span_ns=0)
    flat_since = None
    for previous, current in zip(enclosed, enclosed[1:]):
        cpu = cpu_delta(previous, current).get(role)
        between = current["monotonic_ns"] - previous["end_monotonic_ns"]
        if cpu is None or between < 0:
            flat_since = None
            continue
        result["usable_intervals"] += 1
        result["covered_ns"] += between
        result["process_cpu_ns"] += cpu
        if cpu:
            flat_since = None
        else:
            if flat_since is None:
                flat_since = previous["end_monotonic_ns"]
            result["longest_flat_cpu_span_ns"] = max(
                result["longest_flat_cpu_span_ns"], current["monotonic_ns"] - flat_since)
    return result


def align_gap_cpu(gaps, origin, bounds, host):
    host_times = [row["monotonic_ns"] for row in host]
    offset_low, offset_high = bounds["monotonic_ns"]
    for gap in gaps:
        # Only use host samples inside the guest gap for the entire endpoint offset envelope.
        local_start = origin + gap["start_since_sampler_ns"]
        begin = bisect_left(host_times, local_start - offset_low)
        end = bisect_right(host_times, local_start + gap["gap_ns"] - offset_high) - 1
        if end > begin:
            cpu = cpu_delta(host[begin], host[end])
            if cpu:
                gap["aligned_host_vm_cpu_ns"] = cpu
                gap["aligned_host_interval_ns"] = host_times[end] - host_times[begin]


def shared_stall(dest, clock_bounds, grant=None, *, paired_guest="server"):
    attempts = []
    roles = [("block", "server"), ("files", "client")]
    if (dest / "s3.jsonl").is_file():
        roles.append(("s3", "client"))
    if (dest / "paired.jsonl").is_file():
        roles.append(("paired", paired_guest))
    for role, guest in roles:
        source = dest / f"{role}.jsonl"
        if not source.is_file():
            continue
        low, high = clock_bounds[guest]["monotonic_ns"]
        for ordinal, row in enumerate(read_rows(source), 1):
            if row["ns"] < LONG_NS:
                continue
            start = row["start_monotonic_ns"]
            end = row["end_monotonic_ns"]
            attempts.append({
                "protocol": row["kind"].split("_", 1)[0], "role_attempt": ordinal,
                "guest": guest, "operation": row["kind"], "outcome": row["result"],
                "start_range_ns": [start - high, start - low],
                "end_range_ns": [end - high, end - low],
                "latency_ns": row["ns"],
                **{key: row[key] for key in ("write_ns", "flush_ns") if key in row},
            })
    ordered = sorted(attempts, key=lambda row: row["start_range_ns"][1])
    active = []
    best = (0, None, ())
    triplet = (0, None, ())
    cross_guest = 0
    for row in ordered:
        start = row["start_range_ns"][1]
        active = [other for other in active if other["end_range_ns"][0] > start]
        by_protocol = {}
        for other in active:
            if other["protocol"] != row["protocol"]:
                end = min(row["end_range_ns"][0], other["end_range_ns"][0])
                if end - start > best[0]:
                    best = (end - start, start, (row, other))
                if other["guest"] != row["guest"]:
                    cross_guest = max(cross_guest, end - start)
                previous = by_protocol.get(other["protocol"])
                if previous is None or previous["end_range_ns"][0] < other["end_range_ns"][0]:
                    by_protocol[other["protocol"]] = other
        if len(by_protocol) == 2:
            members = (row, *by_protocol.values())
            end = min(member["end_range_ns"][0] for member in members)
            if end - start > triplet[0]:
                triplet = (end - start, start, members)
        active.append(row)
    result = {"long_attempts": len(attempts), "max_conservative_cross_protocol_overlap_ns": best[0],
              "max_conservative_three_protocol_overlap_ns": triplet[0],
              "max_conservative_cross_guest_overlap_ns": cross_guest}
    samples = {guest: list(read_rows(dest / f"{guest}-stall.jsonl")) for guest in (*clock_bounds, "host")}
    result["sampler_clocks"] = {guest: clock_statistics(rows) for guest, rows in samples.items()}
    result["sampler_gaps"] = {guest: gap_events(rows) for guest, rows in samples.items()}
    result["host_vm_cpu_sampling"] = sampled_vm_cpu(samples["host"])
    for guest, bounds in clock_bounds.items():
        align_gap_cpu(result["sampler_gaps"][guest]["largest"],
                      samples[guest][0]["monotonic_ns"], bounds, samples["host"])
    result["guest_cpu_ticks_per_second"] = {guest: rows[0]["cpu_tick_hz"] for guest, rows in samples.items()
                                            if guest != "host"}
    if grant and grant["grants_since_open"]:
        result["last_grant"] = {key: grant[key] for key in ("retired_through", "grants_since_open",
                                                           "last_elapsed_ns", "last_moved_pages")}
        low, high = clock_bounds["server"]["monotonic_ns"]
        wall_offsets = [row["wall_ns"] - row["monotonic_ns"] for row in samples["server"]]
        start = grant["last_start_unix_ns"]
        grant_start = (start - max(wall_offsets) - high, start - min(wall_offsets) - low)
        origin = samples["host"][0]["monotonic_ns"]
        result["last_grant"]["start_since_host_sampler_ns"] = [stamp - origin for stamp in grant_start]
    if best[0] < LONG_NS:
        return result

    span, origin, members = triplet if triplet[0] >= LONG_NS else best
    result["excerpt_overlap_ns"] = span
    surrounding = [row for row in ordered if row["start_range_ns"][0] <= origin + span
                   and row["end_range_ns"][1] >= origin]
    result["aligned_attempts"] = []
    nearby = sorted((row for row in surrounding if row not in members), key=lambda row: row["latency_ns"], reverse=True)
    for row in (*members, *nearby[:12-len(members)]):
        for key in ("start_range_ns", "end_range_ns"):
            row[key] = [bound - origin for bound in row[key]]
        result["aligned_attempts"].append(row)
    result["guest_samples"] = {}
    for guest, rows in samples.items():
        low, high = clock_bounds[guest]["monotonic_ns"] if guest != "host" else (0, 0)
        selected = []
        for row in rows:
            stamp = row["monotonic_ns"]
            if origin - 2 * INTERVAL_NS <= stamp - low and stamp - high <= origin + span + 2 * INTERVAL_NS:
                selected.append(dict(row, monotonic_ns=[stamp - high - origin, stamp - low - origin],
                                     sample_ns=row.get("end_monotonic_ns", stamp) - stamp))
        # Report deltas from the first selected sample and retain no absolute clocks/counters.
        if selected:
            if len(selected) > 80:
                selected = selected[:40] + selected[-40:]
            base = selected[0]
            result["guest_samples"][guest] = [
                dict(time_range_ns=row["monotonic_ns"], sample_ns=row["sample_ns"],
                     vm_cpu_delta_ns=cpu_delta(base, row),
                     cpu_ticks={k: v - base["cpu_ticks"][k] for k, v in row.get("cpu_ticks", {}).items()},
                     pressure_us={kind: {k: v - base["pressure_us"][kind][k] for k, v in values.items()}
                                  for kind, values in row.get("pressure_us", {}).items()},
                     disk={k: v if k == "in_flight" else v - base["disk"][k]
                           for k, v in row.get("disk", {}).items()}) for row in selected
            ]
    if "last_grant" in result:
        result["last_grant"]["start_range_ns"] = [stamp - origin for stamp in grant_start]
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=("clock", "sample", "host-timer"))
    p.add_argument("--seconds", type=float)
    p.add_argument("--vm-process", action="append", default=[], type=vm_process)
    p.add_argument("--trigger-file", type=Path)
    p.add_argument("--flush-host-cadence", action="store_true",
                   help="sample the VM process every 2 ms around a Block FLUSH tail")
    p.add_argument("--disk", metavar="MAJOR:MINOR")
    args = p.parse_args()
    if args.disk is not None and (args.mode != "sample" or not re.fullmatch(r"[0-9]+:[0-9]+", args.disk)):
        p.error("--disk requires a Linux guest sample and numeric major:minor")
    if args.flush_host_cadence and (args.mode != "host-timer" or not args.vm_process or not args.trigger_file):
        p.error("--flush-host-cadence requires a host VM process and a rolling trigger")
    if args.mode == "clock":
        for line in sys.stdin:
            print(json.dumps(clocks()), flush=True)
    elif args.seconds and 0 < args.seconds <= 72:
        if args.mode == "sample":
            sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "common"))
            tick_hz = os.sysconf("SC_CLK_TCK")
            disk = (Path("/sys/dev/block") / args.disk).resolve(strict=True) if args.disk is not None else None
            sample_loop(args.seconds, lambda: dict(guest_sample(disk), cpu_tick_hz=tick_hz), args.trigger_file)
        else:
            interval = FLUSH_HOST_INTERVAL_NS if args.flush_host_cadence else INTERVAL_NS
            sample_loop(args.seconds, host_sample(dict(args.vm_process)), args.trigger_file, interval_ns=interval)
    else:
        p.error("sample requires a positive duration of at most 72s")


def vm_process(value):
    role, _, pid = value.partition("=")
    if role not in ("server", "client") or not pid.isascii() or not pid.isdecimal() or not 1 < int(pid) < 2**31:
        raise argparse.ArgumentTypeError("expected server=PID or client=PID")
    return role, int(pid)


if __name__ == "__main__":
    main()
