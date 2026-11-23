#!/usr/bin/env python3
"""Run the mixed cell with Block and S3/NFS on two Pools on one SSD."""

import argparse
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import sys
import time

from lab import (CAPACITY, CELLS, DATA, LEASE_SECONDS, OBSERVE, PORTS, SOCKET,
                 VOLUME, WRITER, Lab, aggregate_sampling, command, commit_deltas, diagnostic_args,
                 stop_child, write_json)

SCRIPT = Path(__file__).resolve()
BLOCK_CONFIG = "/etc/gamja/split-block.toml"
BLOCK_SOCKET = "/run/gamja/block.sock"
BLOCK_AUTH = 19446
BLOCK_HEALTH = 19002
MIB = 1024 * 1024


class SplitLab(Lab):
    def __init__(self, args):
        super().__init__(args)
        self.block_config = self.directory / "block-native.toml"
        self.block_process = None
        self.starts = 0
        self.backing = None

    def native_config(self, coordinated):
        super().native_config(coordinated)
        files, block = self.container_config.read_text().split("\n[block]\n", 1)
        # The OIDC/SigV4 workload uses no local recovery administrator. Creating
        # one requires a 20 MiB Argon2 lease even when no clients are connected.
        files = files.replace('bootstrap_admin_password_env = "GAMJA_ADMIN_BOOTSTRAP_PASSWORD"\n', "")
        common = files.split("\n[s3]\n", 1)[0]

        def split_limits(contents, slots, workers):
            return (contents.replace("memory_bytes = 33554432", f"memory_bytes = {16 * MIB}")
                    .replace("cache_bytes = 2097152", f"cache_bytes = {MIB}")
                    .replace("max_blocking_workers = 4", f"max_blocking_workers = {workers}")
                    .replace("max_read_views = 16", f"max_read_views = {slots}")
                    .replace("max_write_waiters = 16", f"max_write_waiters = {slots}"))

        # S3 has two storage workers and requires another slot for checkpoint progress.
        self.container_config.write_text(split_limits(files, 12, 3) + "\n")
        owner = split_limits(common, 4, 1)
        owner = (owner.replace(DATA + "/pool.img", DATA + "/block.img")
                 .replace(SOCKET, BLOCK_SOCKET)
                 .replace("journaled_puts = true", "journaled_puts = false")
                 .replace(f":{PORTS['auth']}", f":{BLOCK_AUTH}")
                 .replace(f":{PORTS['health']}", f":{BLOCK_HEALTH}"))
        self.block_config.write_text(owner + "\n[block]\n" + block)
        self.owner.write_text(f'devices = ["{DATA}/block.img"]\nshard = 0\n')

    def provision(self, volume):
        super().provision(volume, provision_block=False)
        common = ("run", "--rm", "--network", "none", "--label", self.label, "-v", f"{volume}:{DATA}",
                  "--mount", f"type=bind,source={self.owner},target=/etc/gamja/owner.toml,readonly",
                  self.args.image, "native")
        self.docker(*common, "create-image", DATA + "/block.img", 17179869184)
        self.docker(*common, "block", "create-volume", "/etc/gamja/owner.toml", VOLUME, 1, CAPACITY)
        self.docker(*common, "block", "attach", "/etc/gamja/owner.toml", VOLUME, 1, 1, WRITER)

    def docker(self, *args, **kwargs):
        # Keep the standard container invocation and run both owners in its cgroup.
        if args[0] == "run" and args[-3:] == ("native", "serve", "/etc/gamja/mixed.toml"):
            bind = f"type=bind,source={self.block_config},target={BLOCK_CONFIG},readonly"
            args = (*args[:-4], "--mount", bind, *args[-4:])
        return super().docker(*args, **kwargs)

    def start(self, volume):
        super().start(volume)
        images = self.docker("exec", self.server, "stat", "-c", "%d:%i",
                             DATA + "/pool.img", DATA + "/block.img").splitlines()
        (files_device, files_inode), (block_device, block_inode) = (row.split(":") for row in images)
        if files_device != block_device or files_inode == block_inode:
            raise ValueError("split requires two different files on the same mounted filesystem")
        self.backing = {"filesystem_device": int(files_device), "files_inode": int(files_inode),
                        "block_inode": int(block_inode)}
        self.starts += 1
        log = self.directory / f"block-owner-{self.starts}.log"
        with log.open("w") as output:
            self.block_process = subprocess.Popen([str(a) for a in self.docker_args(
                "exec", self.server, "gamja", "native", "serve", BLOCK_CONFIG)],
                stdout=output, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.block_process.poll() is not None:
                break
            health = command(self.docker_args("exec", self.server, "gamja", "native", "probe",
                             f"http://127.0.0.1:{BLOCK_HEALTH}/readyz"), check=False)
            if health.returncode == 0 and self.block_pid() is not None:
                return
            time.sleep(.25)
        raise RuntimeError("split Block owner readiness failed: " + log.read_text())

    def block_pid(self):
        rows = self.docker("top", self.server, "-eo", "pid,args").splitlines()[1:]
        processes = [row.split() for row in rows]
        matches = [int(fields[0]) for fields in processes if len(fields) == 5
                   and Path(fields[1]).name == "gamja" and fields[2:] == ["native", "serve", BLOCK_CONFIG]]
        if len(matches) > 1:
            raise ValueError("multiple processes matched the split Block owner")
        return next(iter(matches), None)

    def block_control(self, verb):
        return command(self.docker_args("exec", self.server, "gamja", "native", "control",
                                        BLOCK_SOCKET, verb), timeout=65)

    def metrics(self):
        files = super().metrics()
        files["block_owner"] = json.loads(self.block_control("commit-metrics").stdout)["commit_metrics"]
        if "coordination" not in files["block_owner"]:
            raise ValueError("missing split Block coordination telemetry")
        return files

    def observe_args(self, dest, seconds):
        files, data_path = self.observer_target()
        block = self.block_pid()
        if block is None:
            raise ValueError("split Block owner process disappeared")
        return self.guest_args("sudo", "env", "PYTHONDONTWRITEBYTECODE=1", "python3", SCRIPT, "--observe",
                               files, block, seconds, dest / "stop-observer", data_path)

    def cell(self, trial, name, protocols):
        result = super().cell(trial, name, protocols)
        result["commit_stage_deltas"]["block_owner"] = commit_deltas({
            side: snapshot["block_owner"] for side, snapshot in result["control"].items()
        })
        return result

    def trial(self):
        trial = self.directory / "1-SPLIT"
        trial.mkdir()
        volume = self.tag + "-split"
        self.native_config(True)
        self.provision(volume)
        self.start(volume)
        command(self.driver_args("prepare", "files"))
        idle = trial / "idle.jsonl"
        with idle.open("w") as output:
            subprocess.run([str(a) for a in self.observe_args(trial, 1.5)], stdout=output,
                           stderr=subprocess.STDOUT, check=True, timeout=7)
        result = {
            "variant": "SPLIT", "evidence": "same_filesystem_independent_owners", "coordinated_io": True,
            "backing": self.backing, "cgroup_caps": json.loads(idle.read_text().splitlines()[0])["caps"],
            "idle": aggregate_sampling(idle), "cells": {"mixed": self.cell(trial, "mixed", CELLS["mixed"])},
        }
        roles = ("block", "files")
        result["acknowledged_before_kill"] = {role: json.loads(command(self.driver_args("sentinel-write", role)).stdout)
                                               for role in roles}
        self.unmount()
        self.docker("kill", "--signal", "KILL", self.server)
        result["crash_exit"] = int(self.docker("wait", self.server))
        result["block_owner_crash_exit"] = self.block_process.wait(timeout=10)
        if result["crash_exit"] != 137:
            raise RuntimeError("expected a SIGKILL exit")
        write_json(trial / "summary.json", result)
        self.docker("rm", self.server)
        self.start(volume)
        time.sleep(LEASE_SECONDS + 1.2)
        result["verified_after_reopen"] = {role: json.loads(command(self.driver_args("sentinel-verify", role)).stdout)
                                            for role in roles}
        self.unmount()
        self.block_control("drain")
        result["block_owner_drain_exit"] = self.block_process.wait(timeout=65)
        if result["block_owner_drain_exit"]:
            raise RuntimeError("split Block owner drain failed")
        self.control("drain")
        result["drain_exit"] = int(self.docker("wait", self.server, timeout=65))
        if result["drain_exit"]:
            raise RuntimeError("files owner drain failed")
        write_json(trial / "summary.json", result)
        self.docker("rm", self.server)
        self.docker("volume", "rm", volume)
        return result

    def cleanup(self):
        try:
            super().cleanup()
        finally:
            if self.block_process is not None:
                stop_child(self.block_process)


def observe(files_pid, block_pid, seconds, stop_file, data_path):
    spec = importlib.util.spec_from_file_location("gamja_observer", OBSERVE)
    observer = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(observer)
    files, block = (Path("/proc") / str(pid) for pid in (files_pid, block_pid))
    members = [(proc / "cgroup").read_text().strip() for proc in (files, block)]
    if members[0] != members[1] or not members[0].startswith("0::/"):
        raise ValueError("owners must share one cgroup v2")
    cgroup = Path("/sys/fs/cgroup") / members[0][4:]
    memory = int((cgroup / "memory.max").read_text())
    quota, period = map(int, (cgroup / "cpu.max").read_text().split())
    if memory != 256 * MIB or quota != 4 * period:
        raise ValueError("owners must share the standard 256 MiB cgroup and four CPU quota")
    swap = int((cgroup / "memory.swap.max").read_text())
    if swap != 0:
        raise ValueError("test expects both processes to share a cgroup with swap disabled")
    disk = observer.disk_for_data_path(data_path)
    print(json.dumps({"kind": "header", "guest_data_device": observer.disk_identity(disk),
                      "caps": {"memory_max": memory, "cpu_max_quota_us": quota,
                      "cpu_max_period_us": period, "memory_swap_max": swap}}), flush=True)
    rss_line = re.compile(r"^VmRSS:\s+(\d+)\s+kB$", re.M)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline and not stop_file.exists():
        row = observer.sample(files_pid, cgroup, disk)
        rss = rss_line.search((block / "status").read_text())
        if rss is None:
            raise ValueError("missing Block owner RSS")
        row["owner_rss_bytes"] = {"files": row["process"]["VmRSS"], "block": int(rss[1]) * 1024}
        row["process"]["VmRSS"] = sum(row["owner_rss_bytes"].values())
        print(json.dumps(row, separators=(",", ":")), flush=True)
        time.sleep(.1)


def main():
    if sys.argv[1:2] == ["--observe"]:
        _, _, files, block, seconds, stop, data_path = sys.argv
        observe(int(files), int(block), float(seconds), Path(stop), Path(data_path))
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--name", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--context", default="colima-gamja")
    parser.add_argument("--server-profile", default="gamja")
    parser.add_argument("--client-profile", required=True)
    parser.add_argument("--server-ip", required=True)
    parser.add_argument("--client-ip", required=True)
    parser.add_argument("--oidc-image", default="python:3.13-alpine")
    parser.add_argument("--seconds", type=float, default=5)
    parser.add_argument("--block-workers", type=int, choices=(1, 2), default=2)
    parser.add_argument("--s3-workers", type=int, choices=range(1, 5), default=4)
    parser.add_argument("--nfs-read-workers", type=int, choices=range(1, 5), default=2)
    parser.add_argument("--nfs-write-workers", type=int, choices=range(1, 5), default=2)
    diagnostic_args(parser)
    args = parser.parse_args()
    if not re.fullmatch(r"gamja-mixed-[a-z0-9-]{1,32}", args.name) or not 2 <= args.seconds <= 30:
        parser.error("use an isolated gamja-mixed-* prefix and a 2–30 second cell")
    args.directory.mkdir(parents=True)
    lab = SplitLab(args)
    args.image = lab.docker("image", "inspect", "--format", "{{.Id}}", args.image)
    try:
        lab.fixture()
        result = {"image_id": args.image, "seconds_per_cell": args.seconds, "order": "SPLIT",
                  "combined_store_memory_bytes": 32 * MIB, "combined_cache_bytes": 2 * MIB,
                  "combined_cgroup_memory_bytes": 256 * MIB, "combined_cgroup_cpu_quota": 4,
                  "workers": {"block": args.block_workers, "s3": args.s3_workers,
                              "nfs_read": args.nfs_read_workers, "nfs_write": args.nfs_write_workers},
                  "scope": "two native processes and two image files on the same mounted filesystem",
                  "differences": {"store_memory_mib_each": 16, "cache_mib_each": 1,
                                  "blocking_workers_files_block": [3, 1],
                                  "views_and_waiters_files_block": [12, 4],
                                  "unused_local_admin_bootstrap": "disabled; OIDC and SigV4 unchanged",
                                  "queues": "process-local per-owner admission and device queues",
                                  "rss": "sum of resident pages, including pages shared by the processes",
                                  "physical_isolation": False},
                  "trials": [lab.trial()]}
        write_json(args.directory / "summary.json", result)
    finally:
        lab.cleanup()


if __name__ == "__main__":
    main()
