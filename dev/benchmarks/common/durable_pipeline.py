#!/usr/bin/env python3
"""Measure ordered data and witness barriers on one disposable Linux file."""

import argparse
from array import array
import json
import os
from pathlib import Path
import struct
import tempfile
import time


PAGE = 4096
RECORD = 3 * PAGE


def write(fd, offset, buffers):
    expected = sum(len(part) for part in buffers)
    written = os.pwritev(fd, buffers, offset, os.RWF_DSYNC)
    if written != expected:
        raise OSError(f"short synchronous write ({written} of {expected} bytes)")


def run(directory, count, pipeline):
    payload = bytearray(os.urandom(PAGE))
    witness = bytearray(os.urandom(PAGE))
    samples = array("Q")
    with tempfile.TemporaryDirectory(prefix="gamja-barrier-", dir=directory) as temporary:
        fd = os.open(Path(temporary) / "data", os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.posix_fallocate(fd, 0, count * RECORD + PAGE)
            start = time.perf_counter_ns()
            if pipeline:
                struct.pack_into("<Q", payload, 0, 0)
                write(fd, 0, [payload])
            for index in range(count):
                began = time.perf_counter_ns()
                offset = index * RECORD
                struct.pack_into("<Q", witness, 0, index)
                if pipeline:
                    # This witness describes the data stabilized by the preceding write.
                    struct.pack_into("<Q", payload, 0, index + 1)
                    write(fd, offset + PAGE, [witness, witness, payload])
                else:
                    struct.pack_into("<Q", payload, 0, index)
                    write(fd, offset, [payload])
                    write(fd, offset + PAGE, [witness, witness])
                samples.append(time.perf_counter_ns() - began)
            total = time.perf_counter_ns() - start
            for index in (0, count // 2, count - 1):
                struct.pack_into("<Q", payload, 0, index)
                struct.pack_into("<Q", witness, 0, index)
                expected = payload + witness + witness
                if os.pread(fd, RECORD, index * RECORD) != expected:
                    raise OSError("data or witness readback differs")
            if pipeline:
                struct.pack_into("<Q", payload, 0, count)
                if os.pread(fd, PAGE, count * RECORD) != payload:
                    raise OSError("unpublished lookahead data differs")
        finally:
            os.close(fd)
    ordered = sorted(samples)
    return {
        "mode": "pipelined" if pipeline else "separate",
        "successful_records": count,
        "sync_writes": count + 1 if pipeline else 2 * count,
        "records_s": count * 1e9 / total,
        "elapsed_ns": total,
        "p50_us": ordered[(count - 1) // 2] / 1000,
        "p99_us": ordered[(count * 99 - 1) // 100] / 1000,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--records", type=int, default=32768)
    args = parser.parse_args()
    if not 1024 <= args.records <= 65536:
        parser.error("records must be between 1,024 and 65,536")
    if not hasattr(os, "RWF_DSYNC"):
        parser.error("Linux RWF_DSYNC is required")
    trials = [run(args.directory, args.records, pipeline)
              for pipeline in (False, True, True, False)]
    print(json.dumps({
        "kernel": os.uname().release,
        "filesystem_device": os.stat(args.directory).st_dev,
        "scope": "raw ordered write pattern with one ready lookahead and readback",
        "trials": trials,
    }))


if __name__ == "__main__":
    main()
