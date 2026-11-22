#!/usr/bin/env python3
"""Pause one verified disposable Colima VZ process on a fixed host schedule."""

import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import time


def verify_target(pid, profile):
    backing = Path.home() / ".colima" / "_lima" / "_disks" / f"colima-{profile}" / "datadisk"
    pids = subprocess.check_output(["lsof", "-t", str(backing)], text=True).splitlines()
    process = subprocess.check_output(["ps", "-p", str(pid), "-o", "comm="], text=True)
    if str(pid) not in pids or "com.apple.Virtualization.VirtualMachine.xpc/" not in process:
        raise ValueError("pause target must be the VZ process holding the selected Colima data disk")


def stop(*_):
    raise SystemExit(0)


def monotonic_ns():
    # Use the same Darwin clock as the guest-offset sampler.
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pid", type=int)
    parser.add_argument("profile")
    parser.add_argument("milliseconds", type=int, choices=range(1, 251), metavar="1-250")
    parser.add_argument("cell_seconds", type=float)
    args = parser.parse_args()
    if args.pid <= 1:
        parser.error("invalid VZ PID")
    if not 2 <= args.cell_seconds <= 30:
        parser.error("cell duration must be between 2 and 30 seconds")
    verify_target(args.pid, args.profile)
    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    print(json.dumps({"kind": "ready"}), flush=True)
    if not input().startswith("go "):
        return
    # Trigger independent of request phase, at one-second intervals after the gate.
    start = monotonic_ns()
    for i in range(1, int(args.cell_seconds)):
        scheduled = start + i * 1_000_000_000
        time.sleep(max(0, scheduled - monotonic_ns()) / 1e9)
        paused = monotonic_ns()
        try:
            os.kill(args.pid, signal.SIGSTOP)
            time.sleep(args.milliseconds / 1000)
        finally:
            os.kill(args.pid, signal.SIGCONT)
        print(json.dumps({"kind": "pause", "scheduled_ns": scheduled,
            "stop_ns": paused, "continue_ns": monotonic_ns()}), flush=True)


if __name__ == "__main__":
    main()
