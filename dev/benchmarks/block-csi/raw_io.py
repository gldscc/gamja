#!/usr/bin/env python3
"""Pace direct writes to a disposable Kubernetes raw Block PVC."""
import argparse
from collections import Counter, deque
import hashlib
import json
import math
import mmap
import os
import threading
import time

PAGE = 4096
REGION = 16 * 1024 * 1024
SENTINEL = 52 * 1024 * 1024 + 60 * 1024
PATH = "/dev/gamja-data"
MARKER = b"\xc7" * PAGE + b"\x36" * PAGE


def seed(fd):
    with mmap.mmap(-1, 128 * 1024) as body:
        body[:] = b"\x4d" * len(body)
        for offset in range(0, 2 * REGION, len(body)):
            if os.pwrite(fd, body, offset) != len(body):
                raise OSError("short seed write")
    with mmap.mmap(-1, len(MARKER)) as body:
        body[:] = MARKER
        if os.pwrite(fd, body, SENTINEL) != len(body):
            raise OSError("short marker write")
    os.fsync(fd)


def verify(fd):
    with mmap.mmap(-1, len(MARKER)) as body:
        if os.preadv(fd, [body], SENTINEL) != len(body) or body[:] != MARKER:
            raise OSError("raw PVC marker differs")
        return {"offset": SENTINEL, "length": len(body), "sha256": hashlib.sha256(body).hexdigest()}


def trial(mode, workers, rate, seconds, color, tail_ns=None):
    target = rate * seconds
    interval = 10**9 // rate
    per_region = REGION // PAGE
    passes = math.ceil(target / per_region)
    if mode == "change" and (color < 0 or color + passes > 256 or color <= 0x4d < color + passes):
        raise ValueError("changed-write colors must be unique and distinct from the seed")
    samples = [[] for _ in range(workers)]
    pacing = [{} for _ in range(workers)]
    tail_lock = threading.Lock() if tail_ns is not None else None
    tail_saved = False
    start_at = time.monotonic_ns() + 500_000_000
    deadline = start_at + target * interval
    wall_start_ns = time.time_ns() + (start_at - time.monotonic_ns())

    def drive(worker):
        nonlocal tail_saved
        fd = os.open(PATH, os.O_RDWR | os.O_DIRECT)
        buffers = []
        preceding_begin = preceding_end = 0
        missed_busy = missed_dispatch = missed_deadline = late_starts = 0
        history = deque(maxlen=16) if tail_lock is not None else None
        try:
            for byte in ([0x4d] if mode == "repeat" else range(color, color + passes)):
                body = mmap.mmap(-1, PAGE)
                body[:] = bytes([byte]) * PAGE
                buffers.append(body)
            slots = range(worker, target, workers)
            for index, slot in enumerate(slots):
                due = start_at + slot * interval
                cutoff = due + workers * interval
                now = time.monotonic_ns()
                if now > cutoff:
                    if preceding_begin <= cutoff < preceding_end:
                        missed_busy += 1
                    else:
                        missed_dispatch += 1
                    continue
                if now < due:
                    time.sleep((due-now) / 1e9)
                begin = time.monotonic_ns()
                if begin >= deadline:
                    missed_deadline = len(slots) - index
                    break
                late_starts += begin > cutoff
                offset = slot % per_region * PAGE
                body = buffers[0]
                if mode == "change":
                    offset += REGION
                    body = buffers[slot // per_region]
                error = 0
                write_end = None
                try:
                    if os.pwrite(fd, body, offset) != PAGE:
                        raise OSError("short write")
                    if history is not None:
                        write_end = time.monotonic_ns()
                    os.fsync(fd)
                except OSError as failure:
                    error = failure.errno or 5
                end = time.monotonic_ns()
                preceding_begin = begin
                preceding_end = end
                samples[worker].append((end-begin, error, end > deadline))
                if history is not None and not tail_saved:
                    history.append(dict(slot=slot, offset=offset, due_ns=due, begin_ns=begin,
                                        write_end_ns=write_end, end_ns=end, errno=error))
                    if not error and begin >= start_at + 1_000_000_000 and end - begin >= tail_ns:
                        with tail_lock:
                            if not tail_saved:
                                tail_saved = True
                                print(json.dumps(dict(kind="tail", pid=os.getpid(), worker=worker,
                                                      history=list(history))), flush=True)
            pacing[worker] = dict(missed_busy=missed_busy, missed_dispatch=missed_dispatch,
                                  missed_deadline=missed_deadline, late_starts=late_starts)
        finally:
            os.close(fd)
            for body in buffers:
                body.close()

    cpu = time.process_time_ns()
    jobs = [threading.Thread(target=drive, args=(worker,)) for worker in range(workers)]
    for job in jobs:
        job.start()
    for job in jobs:
        job.join()
    cpu = time.process_time_ns() - cpu

    rows = [row for group in samples for row in group]
    dispatch = sum((Counter(worker) for worker in pacing), Counter())
    if sum(dispatch[key] for key in ("missed_busy", "missed_dispatch", "missed_deadline")) != target - len(rows):
        raise RuntimeError("incomplete paced writer accounting")
    durations = sorted(elapsed for elapsed, error, _ in rows if not error)
    if not durations:
        raise RuntimeError("no successful writes")
    return dict(mode=mode, workers=workers, offered_ops_s=rate, scheduled=target, attempts=len(rows),
                successes=len(durations), success_ops_s=len(durations)/seconds, missed=target-len(rows),
                missed_busy=dispatch["missed_busy"], missed_dispatch=dispatch["missed_dispatch"],
                missed_deadline=dispatch["missed_deadline"], late_starts=dispatch["late_starts"],
                tail_captured=tail_saved,
                late_completions=sum(late for _,_,late in rows), requested_bytes=PAGE,
                errors=dict(Counter(error for _,error,_ in rows if error)), client_cpu_ns=cpu,
                p50_ns=durations[math.ceil(.5*len(durations))-1],
                p99_ns=durations[math.ceil(.99*len(durations))-1], max_ns=durations[-1],
                monotonic_start_ns=start_at, monotonic_deadline_ns=deadline, wall_start_ns=wall_start_ns)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("seed", "check", "repeat", "change"))
    parser.add_argument("--workers", type=int, default=16)
    parser.add_argument("--rate", type=int, default=4500)
    parser.add_argument("--seconds", type=int, default=8)
    parser.add_argument("--color", type=int, default=16)
    parser.add_argument("--tail-ms", type=int, help="emit one bounded syscall timeline before the final summary")
    args = parser.parse_args()
    if args.mode in ("seed", "check"):
        fd = os.open(PATH, (os.O_RDWR if args.mode=="seed" else os.O_RDONLY) | os.O_DIRECT)
        try:
            if args.mode=="seed":
                seed(fd)
            print(json.dumps(verify(fd)))
        finally:
            os.close(fd)
    else:
        if not (0 < args.workers <= 32 and 0 < args.rate <= 10000 and 0 < args.seconds <= 60):
            parser.error("writers, offered rate or duration outside the fixture range")
        if args.tail_ms is not None and not 1 <= args.tail_ms <= 10_000:
            parser.error("tail threshold must be between 1 and 10000 ms")
        tail_ns = args.tail_ms * 1_000_000 if args.tail_ms is not None else None
        print(json.dumps(trial(args.mode, args.workers, args.rate, args.seconds, args.color, tail_ns)))
