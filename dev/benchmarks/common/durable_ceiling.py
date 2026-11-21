#!/usr/bin/env python3
"""Measure single-stream positional I/O and durability on a disposable Linux file."""

import argparse
from array import array
import json
import mmap
import os
from pathlib import Path
import random
import tempfile
import time


PAGE = 4096
FILE_BYTES = 64 * 1024 * 1024
MAX_SAMPLES = 262_144


def measure(operation, seconds, stride=PAGE):
    samples = array("Q")
    rng = random.Random(97251)
    cpu_start = time.thread_time_ns()
    start = time.perf_counter_ns()
    deadline = start + int(seconds * 1e9)
    stopped = start
    while stopped < deadline and len(samples) < MAX_SAMPLES:
        offset = stride * rng.randrange(FILE_BYTES // stride)
        began = time.perf_counter_ns()
        operation(offset, len(samples))
        stopped = time.perf_counter_ns()
        samples.append(stopped - began)
    elapsed = stopped - start
    cpu = time.thread_time_ns() - cpu_start
    ordered = sorted(samples)
    return {
        "samples": len(ordered),
        "sample_cap_reached": len(ordered) == MAX_SAMPLES,
        "duration_ns": elapsed,
        "thread_cpu_ns": cpu,
        "ops_s": len(ordered) * 1e9 / elapsed,
        "mean_us": sum(ordered) / len(ordered) / 1000,
        "p50_us": ordered[(len(ordered) - 1) // 2] / 1000,
        "p99_us": ordered[(len(ordered) * 99 - 1) // 100] / 1000,
    }


def probe(directory, seconds):
    with tempfile.TemporaryDirectory(prefix="gamja-ceiling-", dir=directory) as temporary:
        path = Path(temporary) / "data"
        fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            # Write every extent before measuring random reads.
            data = os.urandom(1024 * 1024)
            for offset in range(0, FILE_BYTES, len(data)):
                if os.pwrite(fd, data, offset) != len(data):
                    raise OSError("short fixture write")
            os.fdatasync(fd)
            with mmap.mmap(-1, PAGE) as page, memoryview(page) as view:
                view[:] = data[:PAGE]

                def write(offset, ordinal, flags=0):
                    view[:8] = ordinal.to_bytes(8, "little")
                    if os.pwritev(fd, [view], offset, flags) != PAGE:
                        raise OSError("short position write")
                    if flags == 0:
                        os.fdatasync(fd)

                sync = measure(write, seconds)
                dsync = measure(lambda offset, ordinal: write(offset, ordinal, os.RWF_DSYNC), seconds)
                # Time the physical shape of a data page plus two independent proof pages.
                # These buffers do not implement a crash-recoverable record format.
                proof = data[PAGE:2 * PAGE]

                def record(offset, ordinal, separate_data_sync):
                    view[:8] = ordinal.to_bytes(8, "little")
                    if separate_data_sync:
                        if os.pwritev(fd, [view], offset) != PAGE:
                            raise OSError("short record data write")
                        os.fdatasync(fd)
                        parts, offset = [proof, proof], offset + PAGE
                    else:
                        parts = [view, proof, proof]
                    if os.pwritev(fd, parts, offset, os.RWF_DSYNC) != len(parts) * PAGE:
                        raise OSError("short record write")

                record_one = measure(lambda at, seq: record(at, seq, False), seconds, 3 * PAGE)
                record_two = measure(lambda at, seq: record(at, seq, True), seconds, 3 * PAGE)
                direct_fd = os.open(path, os.O_RDONLY | os.O_DIRECT)
                try:
                    def direct(offset, _):
                        if os.preadv(direct_fd, [view], offset) != PAGE:
                            raise OSError("short direct read")
                    read = measure(direct, seconds)
                finally:
                    os.close(direct_fd)
        finally:
            os.close(fd)

    return {
        "bytes_per_operation": PAGE,
        "bytes_per_record": 3 * PAGE,
        "file_bytes": FILE_BYTES,
        "guest_filesystem_device": os.stat(directory).st_dev,
        "single_stream": {
            "pwrite_fdatasync": sync,
            "pwritev_rwf_dsync": dsync,
            "data_twins_one_barrier": record_one,
            "data_twins_two_barriers": record_two,
            "pread_o_direct": read,
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="directory on the server's data filesystem")
    parser.add_argument("--seconds", type=float, default=3)
    args = parser.parse_args()
    if not 1 <= args.seconds <= 30:
        parser.error("seconds must be between 1 and 30")
    if not hasattr(os, "O_DIRECT") or not hasattr(os, "RWF_DSYNC"):
        parser.error("Linux O_DIRECT and RWF_DSYNC are required")
    print(json.dumps(probe(args.directory, args.seconds), sort_keys=True))


if __name__ == "__main__":
    main()
