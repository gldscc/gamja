#!/usr/bin/env python3
"""Run paired real-protocol trials on two existing Linux Colima guests."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import stalls
from host_pause import verify_target as verify_vm_process
from journal_phases import watch_block_flush

ROOT = Path(__file__).resolve().parents[3]
DRIVER = ROOT / "dev/benchmarks/mixed/run.py"
OBSERVE = ROOT / "dev/benchmarks/common/observe.py"
NFS_WIRE = ROOT / "dev/benchmarks/mixed/nfs_wire.py"
STALLS = ROOT / "dev/benchmarks/mixed/stalls.py"
HOST_PAUSE = ROOT / "dev/benchmarks/mixed/host_pause.py"
PROOF_KERNEL = ROOT / "dev/benchmarks/mixed/proof_kernel.py"
DATA = "/var/lib/gamja/data"
MIB = 1 << 20
POOL_IMAGE_BYTES = 16 << 30
BLOCK_JOURNAL_ENV = f"GAMJA_CONFIG__BLOCK__JOURNAL_DIRECTORY={DATA}/block-journal"
BLOCK_PIPELINE_ENV = "GAMJA_CONFIG__BLOCK__PIPELINE_JOURNAL=true"
DISABLE_FILES_JOURNAL = "GAMJA_CONFIG__STORAGE__JOURNALED_FILE_WRITES=false"
SOCKET = "/run/gamja/control/native.sock"
VOLUME = "0102030405060708090a0b0c0d0e0f10"
PEER_VOLUME = "0102030405060708090a0b0c0d0e0f11"
WRITER = "a1a2a3a4a5a6a7a8a9aaabacadaeafb0"
CAPACITY = 16777216
NFS_DATASET = 1
LEASE_SECONDS = 5
PORTS = {"s3": 19000, "health": 19001, "nfs": 12049, "block": 19080, "auth": 19445, "oidc": 19090}
CELLS = {"block": ("block",), "s3": ("s3",), "nfs": ("nfs",), "mixed": ("block", "s3", "nfs")}
COVERAGE_CELLS = {
    "block-reads": ("block-read",), "block-flushes": ("block-flush",),
    "block-random": ("block-random",),
    "s3": ("s3",), "s3-gets": ("s3-get",),
    "nfs": ("nfs",), "nfs-renames": ("nfs-rename",),
    "mixed-random": ("block-random", "s3", "nfs"),
}


def fixed_offered_rates(args):
    nonblock = {"s3_put": getattr(args, "s3_offered_rate", 0),
                "s3_get": getattr(args, "s3_offered_rate", 0),
                "nfs_read": getattr(args, "nfs_read_offered_rate", 0),
                "nfs_write_flush": getattr(args, "nfs_write_offered_rate", 0)}
    block = getattr(args, "block_offered_rate", 0)
    read_cells = getattr(args, "block_reads", False) or getattr(args, "mixed_reads_only", False)
    if not any(nonblock.values()) and not (block and read_cells):
        return {}
    return {kind: rate for kind, rate in
            dict(nonblock, block_write_flush=block, block_read=block if read_cells else 0).items() if rate}


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def unintended_image_alias(args, image_id, candidate_id):
    return (args.candidate_image is not None
            and args.candidate_image != args.image
            and image_id == candidate_id
            and not (args.candidate_env or args.candidate_write_and_flush
                     or args.banked_baseline or args.embedded_block_pool))


def validate_block_placement(snapshot, embedded):
    files = snapshot["coordination"]
    block_store = snapshot.get("block_store")
    if bool(block_store) != embedded or files["block_pipeline_reuses"] is None:
        raise ValueError("expected the configured Block pipeline placement")
    if not re.fullmatch(r"[0-9a-f]{32}", files["pool_id"]):
        raise ValueError("expected the Files Pool identity")
    if (files["node"]["max_requests"], files["node"]["max_bytes"]) != (4, 32 * MIB):
        raise ValueError("expected one node credit budget of four requests and 32 MiB")

    def limits(coordinator):
        budget = coordinator["memory"]
        return tuple(budget[key] for key in ("limit_bytes", "cache_limit_bytes", "max_read_views",
                                             "max_write_waiters", "max_result_bytes"))

    def queue(coordinator):
        device, = coordinator["device"]
        domain = device["domain"]
        if not re.fullmatch(r"\d+:\d+", domain):
            raise ValueError("Block placement needs a known Linux backing domain")
        return tuple(device[key] for key in ("domain", "max_inflight", "max_inflight_bytes", "max_transfer_bytes"))

    original_queue = queue(files)
    if not embedded:
        if limits(files) != (32 * MIB, 2 * MIB, 16, 16, 16 * MIB):
            raise ValueError("shared Pool limits differ")
        return
    block = block_store["coordination"]
    if (not re.fullmatch(r"[0-9a-f]{32}", block["pool_id"])
            or files["pool_id"] == block["pool_id"] or block["node"] is not None):
        raise ValueError("expected distinct Files/Block Pools with one node credit budget")
    if limits(files) != (24 * MIB, 3 * MIB // 2, 12, 12, 12 * MIB) or limits(block) != (8 * MIB, MIB // 2, 4, 4, 4 * MIB):
        raise ValueError("split Pool limits differ")
    if queue(block) != original_queue:
        raise ValueError("Files and Block Pools must share one Linux device queue")


def command(args, check=True, timeout=35):
    result = subprocess.run([str(a) for a in args], text=True, capture_output=True, timeout=timeout)
    if check and result.returncode:
        raise RuntimeError(f"{args[0]} {args[1]} exit={result.returncode}: {result.stderr.strip()}")
    return result


class Lab:
    cells = CELLS
    pool_image_bytes = POOL_IMAGE_BYTES

    def __init__(self, args):
        self.args = args
        self.directory = args.directory.resolve()
        self.tag = args.name
        self.label = "task=" + self.tag
        self.server = self.tag + "-server"
        self.oidc = self.tag + "-oidc"
        self.mount = "/mnt/" + self.tag
        self.secret = "/var/tmp/" + self.tag + "-secrets"
        self.guest_address = args.server_ip
        self.client_address = args.client_ip
        self.oidc_fixture = self.directory / "oidc"
        self.token = self.directory / "block.token"
        self.credentials = self.directory / "credentials.private.json"
        self.owner = self.directory / "block-owner.toml"
        self.config = self.directory / "client.json"
        self.container_config = self.directory / "native.toml"
        self.pool_devices = [f"{DATA}/pool.img"] + [
            f"{DATA}/idle-{index}.img" for index in range(getattr(args, "idle_group_members", 0))
        ]
        self.mounted = False
        self.mount_created = False
        self.secret_created = False
        self.oidc_fixture_created = False
        self.claimed = False
        self.server_env = args.server_env
        self.files_journal = getattr(args, "files_journal", False)
        self.compare_block_placement = getattr(args, "embedded_block_pool", False)
        self.embedded_block = False
        self.banked = False
        self.block_volumes = (VOLUME, PEER_VOLUME) if getattr(args, "block_volume_per_worker", False) else (VOLUME,)

    def docker_args(self, *args):
        return ("docker", "--context", self.args.context, *args)

    def guest_args(self, *args, client=False):
        profile = self.args.client_profile if client else self.args.server_profile
        return ("colima", "--profile", profile, "ssh", "--", *args)

    def docker(self, *args, **kwargs):
        return command(self.docker_args(*args), **kwargs).stdout.strip()

    def binary_sha256(self, image):
        output = self.docker(
            "run", "--rm", "--network", "none", "--read-only",
            "--entrypoint", "sha256sum", image, "/usr/local/bin/gamja",
        )
        digest, *_ = output.split()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("invalid Gamja binary checksum")
        return digest

    def guest(self, *args, client=False, **kwargs):
        return command(self.guest_args(*args, client=client), **kwargs).stdout.strip()

    def fixture(self):
        # Claim empty names before starting shared-host-network services.
        if (self.docker("ps", "-aq", "--filter", f"name=^/{self.server}$")
                or self.docker("ps", "-aq", "--filter", f"name=^/{self.oidc}$")
                or self.docker("ps", "-aq", "--filter", f"label={self.label}")
                or self.docker("volume", "ls", "-q", "--filter", f"label={self.label}")):
            raise ValueError("fixture container name or label already exists")
        self.claimed = True
        self.guest("sudo", "mkdir", "--mode=0711", self.secret)
        self.secret_created = True
        self.guest("sudo", "mkdir", self.mount, client=True)
        self.mount_created = True
        os.umask(0o077)
        self.token.write_text(secrets.token_urlsafe(36) + "\n")
        admin = self.directory / "admin.source"
        admin.write_text(secrets.token_urlsafe(42) + "\n")
        try:
            for source, name in ((admin, "admin"), (self.token, "block")):
                self.guest("sudo", "install", "-o", 10001, "-g", 10001, "-m", "0400",
                           source, self.secret + "/" + name)
        finally:
            admin.unlink()
        os.umask(0o022)
        s3_url = f"http://{self.guest_address}:{PORTS['s3']}"
        if not self.oidc_fixture.exists():
            self.oidc_fixture_created = True
            self.guest("env", "PYTHONDONTWRITEBYTECODE=1", "python3", ROOT / "dev/compose/tests/e2e.py",
                       "prepare", "--fixtures-dir", self.oidc_fixture, "--auth-url",
                       f"http://127.0.0.1:{PORTS['auth']}", "--s3-url", s3_url)
        self.docker("run", "-d", "--name", self.oidc, "--label", self.label, "--network", "host",
                    "--read-only", "--cap-drop", "ALL", "--pids-limit", 16, "--memory", "48m",
                    "--env", "PYTHONDONTWRITEBYTECODE=1", "--mount",
                    f"type=bind,source={self.oidc_fixture}/public,target=/fixtures,readonly",
                    self.args.oidc_image, "python", "/fixtures/oidc_fixture.py", "--directory", "/fixtures")
        self.owner.write_text(f'devices = ["{DATA}/pool.img"]\nshard = 0\n')
        client = dict(nfs_mount=self.mount, s3_url=s3_url, s3_credentials_file=str(self.credentials),
                      block_token_file=str(self.token), block_port=PORTS["block"], shard=0, volume=VOLUME,
                      writer=WRITER, epoch=1, block_capacity=CAPACITY, block_workers=self.args.block_workers,
                      s3_workers=self.args.s3_workers, nfs_read_workers=self.args.nfs_read_workers,
                      nfs_write_workers=self.args.nfs_write_workers, block_bytes=4096, s3_bytes=1048576,
                      nfs_bytes=65536)
        if len(self.block_volumes) > 1:
            client["block_volumes"] = self.block_volumes
        if self.files_journal:
            client["files_journal"] = True
            if self.args.nfs_repeat_percent:
                client["nfs_repeat_percent"] = self.args.nfs_repeat_percent
            if getattr(self.args, "nfs_hot_overwrites", False):
                client["nfs_hot_overwrites"] = True
            if getattr(self.args, "nfs_paired_writes", False):
                client.update(nfs_paired_writes=True, nfs_server=self.guest_address, nfs_port=PORTS["nfs"])
        if getattr(self.args, "block_rollover_prefill", False):
            client["block_rollover_prefill"] = True
            client["block_rollover_live_prefix"] = getattr(self.args, "block_rollover_live_prefix", 0)
        if pause := getattr(self.args, "s3_body_pause_ms", 0):
            client["s3_body_pause_ms"] = pause
        if tail := getattr(self.args, "nfs_write_tail_ms", 0):
            client["nfs_write_tail_ms"] = tail
        if getattr(self.args, "block_offered_rate", 0):
            client["block_offered_rate"] = self.args.block_offered_rate
        if rates := fixed_offered_rates(self.args):
            client["offered_rates"] = rates
        if getattr(self.args, "stall_trace", False):
            client["stall_trace"] = True
        if getattr(self.args, "s3_repeat_puts", False):
            client["s3_repeat_puts"] = True
        write_json(self.config, client)

    def native_config(self, coordinated, online_files=False):
        block = f"""
[block]
bind = "127.0.0.1:{PORTS['block']}"
shard = 0
writer = "{WRITER}"
token_file = "/test-secrets/block"
"""
        journal = f"journaled_file_writes = {str(online_files).lower()}\n" if self.files_journal else ""
        bootstrap = "" if self.compare_block_placement else 'bootstrap_admin_password_env = "GAMJA_ADMIN_BOOTSTRAP_PASSWORD"\n'
        if self.embedded_block:
            block += f'\n[block.pool]\ndevices = ["{DATA}/block.img"]\nmemory_bytes = {8 * MIB}\n'
        peers = [self.client_address]
        if (getattr(self.args, "nfs_paired_writes", False)
                and not getattr(self.args, "nfs_paired_remote", False)):
            peers.append(self.guest_address)
        self.container_config.write_text(f"""
devices = {json.dumps(self.pool_devices)}
control_socket = "{SOCKET}"
max_blocking_workers = 4
drain_timeout_seconds = 60

[limits]
memory_bytes = 33554432
cache_bytes = 2097152
max_read_views = 16
max_write_waiters = 16
max_write_operations = 512
max_write_bytes = 4194304
max_result_bytes = 16777216
max_transfer_bytes = 1048576

[storage]
journaled_puts = true
{journal}coordinated_io = {str(coordinated).lower()}

[auth]
bind = "127.0.0.1:{PORTS['auth']}"
public_origin = "http://127.0.0.1:{PORTS['auth']}"
allow_insecure_loopback = true
{bootstrap}mapping_files = ["/test-fixtures/mapping.json"]
trusted_proxy_ips = []

[auth.oidc]
issuer = "http://127.0.0.1:{PORTS['oidc']}"
client_id = "gamja-compose-e2e"
allowed_algorithms = ["EdDSA"]

[health]
bind = "127.0.0.1:{PORTS['health']}"

[console]
enabled = false

[s3]
bind = "{self.guest_address}:{PORTS['s3']}"
buckets = {{ objects = 2 }}
work_directory = "{DATA}/spool"
max_connections = 16
max_active_requests = 4
storage_workers = 2
read_workers = 2
request_timeout_seconds = 15
stream_buffer_bytes = 65536
stream_buffer_count = 2

[nfs]
bind = "{self.guest_address}:{PORTS['nfs']}"
dataset = {NFS_DATASET}
create = true
root_squash = true
root_mode = 493
root_uid = {self.guest("id", "-u", client=True)}
root_gid = {self.guest("id", "-g", client=True)}
allowed_peers = {json.dumps(peers)}
max_io_bytes = 65536
lease_seconds = {LEASE_SECONDS}
{block}
""".lstrip())

    def provision(self, volume, *, provision_block=True):
        if self.docker("volume", "ls", "-q", "--filter", f"name=^{volume}$"):
            raise ValueError("trial volume already exists")
        self.docker("volume", "create", "--label", self.label, volume)
        data_root = self.docker("volume", "inspect", "--format", "{{.Mountpoint}}", volume)
        self.guest("sudo", "chown", "10001:10001", data_root)
        self.guest("sudo", "install", "-d", "-o", 10001, "-g", 10001, data_root + "/spool")
        owner = self.directory / f"{volume}-block.toml" if self.compare_block_placement else self.owner
        block_device = DATA + "/block.img" if self.embedded_block else self.pool_devices[0]
        block_devices = [block_device] if self.embedded_block else self.pool_devices
        if provision_block:
            journal = f'journal_directory = "{DATA}/block-journal"\n' if BLOCK_JOURNAL_ENV in self.server_env else ""
            if BLOCK_PIPELINE_ENV in self.server_env:
                journal += "pipeline_journal = true\n"
            config = f'devices = {json.dumps(block_devices)}\nshard = 0\n{journal}'
            owner.write_text(config)
            if self.compare_block_placement and self.guest("cat", owner) != config.strip():
                raise RuntimeError("guest Block provisioning configuration differs")
        common = ("run", "--rm", "--network", "none", "--label", self.label, "-v", f"{volume}:{DATA}",
                  "--mount", f"type=bind,source={owner},target=/etc/gamja/owner.toml,readonly",
                  self.args.image, "native")
        layout = ("--banked-witnesses",) if self.banked else ()
        self.docker(*common, "create-image", self.pool_devices[0], self.pool_image_bytes, *layout)
        if len(self.pool_devices) > 1:
            config = self.container_config.read_text().splitlines(keepends=True)
            with TemporaryDirectory(prefix="join-", dir=self.directory) as temporary:
                settings = Path(temporary) / "native.toml"
                mount = f"type=bind,source={settings},target=/etc/gamja/join.toml,readonly"
                for index, member in enumerate(self.pool_devices[1:], 1):
                    settings.write_text(f"devices = {json.dumps(self.pool_devices[:index])}\n" +
                                        "".join(config[1:]))
                    self.docker(*common[:-2], "--mount", mount, *common[-2:],
                                "join-image", "/etc/gamja/join.toml", member, 16 * MIB)
        if self.embedded_block:
            self.docker(*common, "create-image", block_device, POOL_IMAGE_BYTES, *layout)
        if provision_block:
            for block_volume in self.block_volumes:
                self.docker(*common, "block", "create-volume", "/etc/gamja/owner.toml", block_volume, 1, CAPACITY)
                self.docker(*common, "block", "attach", "/etc/gamja/owner.toml", block_volume, 1, 1, WRITER)

    def group_member_stats(self):
        rows = self.docker("exec", self.server, "stat", "-c", "%d %i %b %B %y", *self.pool_devices)
        info = [line.split(maxsplit=4) for line in rows.splitlines()]
        if len(info) != len(self.pool_devices) or len({row[0] for row in info}) != 1:
            raise RuntimeError("fixture requires one guest device for every Group member")
        return [{"inode": int(inode), "allocated_bytes": int(blocks) * int(block_size), "mtime": mtime}
                for _, inode, blocks, block_size, mtime in info]

    def start(self, volume):
        self.docker("run", "-d", "--name", self.server, "--label", self.label, "--network", "host",
                    *(("--pid", "host") if (
                        getattr(self.args, "block_sched_trace", False) or
                        getattr(self.args, "proof_kernel_trace", False)) else ()),
                    "--cpus", 4, "--memory", "256m", "--memory-swap", "256m", "--pids-limit", 64,
                    "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true",
                    "-v", f"{volume}:{DATA}", "--mount",
                    f"type=bind,source={self.container_config},target=/etc/gamja/mixed.toml,readonly",
                    "--mount", f"type=bind,source={self.oidc_fixture}/public,target=/test-fixtures,readonly",
                    "--mount", f"type=bind,source={self.secret},target=/test-secrets,readonly",
                    "-e", "GAMJA_ADMIN_BOOTSTRAP_PASSWORD_FILE=/test-secrets/admin",
                    *(flag for value in self.server_env for flag in ("-e", value)),
                    "--tmpfs", "/run/gamja:rw,noexec,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=0700",
                    "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,uid=10001,gid=10001,mode=0700",
                    self.args.image, "native", "serve", "/etc/gamja/mixed.toml")
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.docker("inspect", "--format", "{{.State.Running}}", self.server) != "true":
                logs = command(self.docker_args("logs", self.server))
                raise RuntimeError(f"native owner stopped: {logs.stdout.strip()} {logs.stderr.strip()}")
            health = command(self.docker_args("exec", self.server, "gamja", "native", "probe",
                         f"http://127.0.0.1:{PORTS['health']}/readyz"), check=False)
            issuer = command(self.guest_args("curl", "-fsS", f"http://127.0.0.1:{PORTS['oidc']}/jwks"),
                             check=False)
            if health.returncode == 0 and issuer.returncode == 0:
                break
            time.sleep(.5)
        else:
            raise TimeoutError("fixture readiness")
        self.refresh_credentials()
        self.guest("sudo", "mount", "-t", "nfs4", "-o",
                   f"vers=4.0,port={PORTS['nfs']},proto=tcp,nconnect=1,soft,timeo=30,retrans=2,rsize=65536,wsize=65536",
                   f"{self.guest_address}:/", self.mount, client=True)
        self.mounted = True

    def refresh_credentials(self):
        command(self.guest_args("env", "PYTHONDONTWRITEBYTECODE=1", "python3", DRIVER, "credentials",
                                "--config", self.config, "--oidc-fixture", self.oidc_fixture))

    def unmount(self):
        if self.mounted:
            self.guest("sudo", "umount", self.mount, client=True)
            self.mounted = False

    def drain(self):
        self.unmount()
        self.control("drain")
        code = int(self.docker("wait", self.server, timeout=65))
        if code:
            raise RuntimeError(f"drain failed with exit code {code}")
        return code

    def driver_args(self, mode, role, *args):
        paired_remote = role == "paired" and getattr(self.args, "nfs_paired_remote", False)
        return self.guest_args("env", "PYTHONDONTWRITEBYTECODE=1", "python3", DRIVER, mode,
                               "--config", self.config, "--role", role, *args,
                               client=role in ("files", "s3") or paired_remote)

    def prepare_files_journal(self, trial, volume, coordinated):
        with TemporaryDirectory(prefix="activation-", dir=trial) as temporary:
            seed = Path(temporary)
            prepared = json.loads(command(self.driver_args("prepare", "files", "--directory", seed)).stdout)
            self.drain()
            self.docker("rm", self.server)
            config = "/etc/gamja/mixed.toml"
            common = ("run", "--rm", "--network", "none", "--label", self.label, "-v", f"{volume}:{DATA}",
                      "--mount", f"type=bind,source={self.container_config},target={config},readonly",
                      self.args.image, "native")
            self.docker(*common, "provision-file-journal", config, NFS_DATASET)
            activation = "/activation-64k"
            seed_mount = f"type=bind,source={seed / 'activation-64k'},target={activation},readonly"
            self.docker(*common[:-2], "--mount", seed_mount, *common[-2:],
                        "approve-file-overwrite", config, prepared["inode"], 0, activation)
        self.native_config(coordinated, online_files=True)
        self.start(volume)
        # A new Linux OPEN must wait out recovery grace if the first run left clients to reclaim.
        time.sleep(LEASE_SECONDS + 1.2)
        command(self.driver_args("verify-files-seed", "files"))
        return prepared

    def files_journal_digest(self):
        return self.docker("exec", self.server, "sha256sum", DATA + "/pool.img.files-journal/publication").split()[0]

    def control(self, verb, check=True):
        return command(self.docker_args("exec", self.server, "gamja", "native", "control", SOCKET, verb),
                       check=check, timeout=65)

    def metrics(self):
        snapshot = json.loads(self.control("commit-metrics").stdout)["commit_metrics"]
        if "coordination" not in snapshot:
            raise ValueError("same-image comparison requires coordination telemetry")
        if self.compare_block_placement:
            validate_block_placement(snapshot, self.embedded_block)
        return snapshot

    def observer_target(self):
        inspect = '{{.State.Pid}} {{range .Mounts}}{{if eq .Destination "%s"}}{{.Source}}{{end}}{{end}}' % DATA
        return self.docker("inspect", "--format", inspect, self.server).split(maxsplit=1)

    def observe_args(self, dest, seconds):
        pid, data_path = self.observer_target()
        return self.guest_args("sudo", "python3", OBSERVE, "--pid", pid, "--data-path", data_path, "--interval", 0.1,
                               "--duration", seconds, "--stop-file", dest / "stop-observer")

    def capture_nfs(self, stack, dest):
        route = self.guest("ip", "-4", "route", "get", self.guest_address, client=True).split()
        interface = route[route.index("dev") + 1]
        capture = dest / "nfs.private.pcap"
        stack.callback(capture.unlink, missing_ok=True)
        output = stack.enter_context(capture.open("wb"))
        log = dest / "tcpdump.log"
        stderr = stack.enter_context(log.open("wb"))
        capture_args = self.guest_args(
            "sudo", "timeout", "--preserve-status", "-s", "INT", "-k", "1", self.args.seconds + 3,
            "tcpdump", "-i", interface, "-s", "320", "-U", "-w", "-", f"tcp port {PORTS['nfs']}", client=True)
        child = subprocess.Popen([str(arg) for arg in capture_args], stdout=output, stderr=stderr)
        stack.callback(stop_child, child)
        limit = time.monotonic() + 5
        while b"listening on" not in log.read_bytes():
            if child.poll() is not None or time.monotonic() >= limit:
                raise RuntimeError(f"NFS capture readiness failed in {log}")
            time.sleep(.02)
        return child

    def save_nfs_replies(self, child, dest, start_ns, finish_ns):
        if child.wait(timeout=self.args.seconds + 5):
            raise RuntimeError(f"NFS capture failed in {dest}/tcpdump.log")
        replies = self.guest("python3", NFS_WIRE, dest / "nfs.private.pcap", start_ns, finish_ns,
                             client=True)
        write_json(dest / "nfs-wire.json", json.loads(replies))

    def cell(self, trial, name, protocols):
        dest = trial / name
        dest.mkdir()
        flush_tail_ms = self.args.block_flush_tail_ms
        trigger = None
        if flush_tail_ms:
            trigger = dest / "block-flush-tail.json"
        elif self.args.nfs_write_tail_ms:
            trigger = dest / "nfs-write-tail.json"
        roles = ["block"] if any(p.startswith("block") for p in protocols) else []
        split_s3 = getattr(self.args, "separate_s3_driver", False) and "s3" in protocols
        files_protocols = tuple(p for p in protocols if not split_s3 or p != "s3")
        if any(not p.startswith("block") for p in files_protocols):
            roles.append("files")
        if split_s3:
            roles.append("s3")
        if "nfs" in protocols and getattr(self.args, "nfs_paired_writes", False):
            roles.append("paired")
        with ExitStack() as stack:
            def launch(args, path, *, stop_on_eof=False):
                output = stack.enter_context(path.open("w"))
                child = subprocess.Popen([str(a) for a in args], stdin=subprocess.PIPE if stop_on_eof else None,
                                         stdout=output, stderr=subprocess.STDOUT)
                stack.callback(stop_child, child)
                if stop_on_eof:
                    stack.callback(child.stdin.close)
                return child

            def clock_probes():
                return {
                    guest: stalls.measure_clock(self.guest_args("python3", STALLS, "clock", client=guest == "client"))
                    for guest in ("server", "client")
                }
            workers = {role: launch(self.driver_args("cell", role, "--cell", name, "--directory", dest,
                       "--protocols", "s3" if role == "s3" else ",".join(files_protocols),
                       "--seconds", self.args.seconds), dest / f"{role}.log")
                       for role in roles}
            until = time.monotonic() + 35
            while not all((dest / f"{role}.ready").exists() for role in roles):
                if time.monotonic() > until or any(p.poll() is not None for p in workers.values()):
                    raise RuntimeError(f"workload readiness failed in {dest}")
                time.sleep(.02)
            collect_nfs_batches = bool({"nfs", "nfs-rename"}.intersection(protocols))
            if collect_nfs_batches:
                before_nfs = json.loads(self.control("nfs-batching").stdout)["nfs_batching"]
            initial_start_ns = time.monotonic_ns()
            initial = self.metrics()
            initial_end_ns = time.monotonic_ns()
            obs = launch(self.observe_args(dest, self.args.seconds + 40), dest / "server.jsonl")
            while (dest / "server.jsonl").stat().st_size == 0:
                if obs.poll() is not None or time.monotonic() > until:
                    raise RuntimeError(f"observer readiness failed in {dest}")
                time.sleep(.02)
            capture = None
            if {"nfs", "nfs-rename"}.intersection(protocols) and self.args.nfs_wire:
                capture = self.capture_nfs(stack, dest)
            sampled = {}
            fast_flush_host = flush_tail_ms and any(arg.startswith("server=") for arg in self.args.stall_host_vm)
            host_interval_ns = stalls.FLUSH_HOST_INTERVAL_NS if fast_flush_host else stalls.INTERVAL_NS
            trace = getattr(self.args, "stall_trace", False)
            if trace:
                before_clocks = clock_probes()
                with (dest / "server.jsonl").open() as samples:
                    data_device = json.loads(samples.readline()).get("guest_data_device")
                for guest in (*before_clocks, "host"):
                    mode = "host-timer" if guest == "host" else "sample"
                    command_args = ("python3", STALLS, mode, "--seconds", self.args.seconds + 40)
                    if trigger is not None:
                        command_args += ("--trigger-file", trigger)
                    if guest == "host":
                        command_args += tuple(arg for process in self.args.stall_host_vm
                                              for arg in ("--vm-process", process))
                        if fast_flush_host:
                            command_args += ("--flush-host-cadence",)
                    elif guest == "server" and data_device is not None:
                        command_args += ("--disk", data_device["major_minor"])
                    args = (sys.executable, *command_args[1:]) if guest == "host" else self.guest_args(
                        "env", "PYTHONDONTWRITEBYTECODE=1", *command_args, client=guest == "client")
                    path = dest / f"{guest}-stall.jsonl"
                    sampled[guest] = (path, launch(args, path, stop_on_eof=True))
                while any(path.stat().st_size == 0 for path, _ in sampled.values()):
                    if time.monotonic() >= until or any(child.poll() is not None for _, child in sampled.values()):
                        raise RuntimeError(f"stall sampler readiness failed in {dest}")
                    time.sleep(.01)
            kernel = client_kernel = None
            kernel_watch = None
            client_kernel_watch = None
            if getattr(self.args, "proof_kernel_trace", False):
                owner_pid, data_path = self.observer_target()
                pool_inode = self.docker("exec", self.server, "stat", "-c", "%i",
                                         f"{DATA}/pool.img").strip()
                journal = ("--owner-pid", owner_pid)
                if getattr(self.args, "block_rollover_prefill", False):
                    inode = self.docker("exec", self.server, "stat", "-c", "%i",
                                         f"{DATA}/block-journal/pipeline").strip()
                    journal = ("--journal-inode", inode)
                kernel = ("sudo", "python3", PROOF_KERNEL, self.tag)
                rolling = ("--rolling",) if trigger is not None else ()
                self.guest(*kernel, "start", data_path, pool_inode, *journal, *rolling)
                stack.callback(self.guest, *kernel, "discard")
                if trigger is not None:
                    kernel_watch = launch(self.guest_args(*kernel, "watch", trigger),
                                          dest / "kernel-freeze.log")
                    if self.args.nfs_write_tail_ms:
                        client_kernel = (*kernel[:-1], self.tag + "-client")
                        self.guest(*client_kernel, "start-client", client=True)
                        stack.callback(self.guest, *client_kernel, "discard", client=True)
                        client_kernel_watch = launch(self.guest_args(*client_kernel, "watch", trigger, client=True),
                                                     dest / "client-kernel-freeze.log")
            elif getattr(self.args, "block_sched_trace", False):
                kernel = ("sudo", "python3", PROOF_KERNEL, self.tag)
                backing = ()
                if "GAMJA_IO_JOURNAL_PHASE_PROBE=1" in self.server_env:
                    _, data_path = self.observer_target()
                    backing = (data_path,)
                self.guest(*kernel, "start-block-scheduler", *backing)
                stack.callback(self.guest, *kernel, "discard")
            pause_child = None
            if pause := getattr(self.args, "host_server_pause_ms", 0):
                pid = next(value.split("=", 1)[1] for value in self.args.stall_host_vm
                           if value.startswith("server="))
                path = dest / "host-pauses.jsonl"
                pause_child = launch((sys.executable, HOST_PAUSE, pid, self.args.server_profile,
                                      pause, self.args.seconds), path, stop_on_eof=True)
                while b'"kind": "ready"' not in path.read_bytes():
                    if pause_child.poll() is not None or time.monotonic() >= until:
                        raise RuntimeError(f"host pause readiness failed in {path}")
                    time.sleep(.01)
            follower = flush_watch = None
            if flush_tail_ms:
                executor = stack.enter_context(ThreadPoolExecutor(max_workers=1))
                follower = stack.enter_context(subprocess.Popen(
                    self.docker_args("logs", "--follow", "--tail", "0", self.server),
                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                ))
                stack.callback(stop_child, follower)
                flush_watch = executor.submit(watch_block_flush, follower.stdout, dest / "go",
                                              trigger, flush_tail_ms * 1_000_000)
            host_start = stalls.sample_clocks()
            local_start = host_start["wall_ns"]
            (dest / "go").touch()
            if pause_child is not None:
                pause_child.stdin.write(b"go now\n")
                pause_child.stdin.flush()
            for role, proc in workers.items():
                if proc.wait(timeout=self.args.seconds + 30):
                    raise RuntimeError(f"workload failed in {dest}/{role}.log")
            host_finish = stalls.sample_clocks()
            local_finish = host_finish["wall_ns"]
            if flush_watch is not None:
                stop_child(follower)
                flush_watch.result()
            captured_tail = trigger is not None and trigger.is_file()
            if pause_child is not None and pause_child.wait(timeout=2):
                raise RuntimeError("host pause controller failed")
            (dest / "stop-observer").touch()
            for _, child in sampled.values():
                child.stdin.close()
            if kernel is not None:
                if trigger is None or captured_tail:
                    if kernel_watch is not None and kernel_watch.wait(timeout=4):
                        raise RuntimeError("kernel tail watcher failed")
                    filename = "block-scheduler.log" if getattr(self.args, "block_sched_trace", False) else "proof-kernel.log"
                    self.guest(*kernel, "stop", dest / filename)
                    if client_kernel_watch is not None:
                        if client_kernel_watch.wait(timeout=4):
                            raise RuntimeError("client kernel tail watcher failed")
                        self.guest(*client_kernel, "stop", dest / "client-kernel.log", client=True)
                else:
                    self.guest(*kernel, "discard")
                    if client_kernel is not None:
                        self.guest(*client_kernel, "discard", client=True)
            if obs.wait(timeout=5):
                raise RuntimeError(f"observer failed in {dest}/server.jsonl")
            for path, child in sampled.values():
                if child.wait(timeout=5):
                    raise RuntimeError(f"stall sampler failed in {path}")
                if trigger is not None and not captured_tail:
                    path.unlink()
            if capture is not None:
                self.save_nfs_replies(capture, dest, local_start, local_finish)
            result = {role: json.loads((dest / f"{role}.json").read_text()) for role in roles}
            final_start_ns = time.monotonic_ns()
            final = self.metrics()
            final_end_ns = time.monotonic_ns()
            nfs_batches = {}
            if collect_nfs_batches:
                after_nfs = json.loads(self.control("nfs-batching").stdout)["nfs_batching"]
                counters = (
                    "groups_committed", "write_requests_committed", "groups_failed",
                    "cross_inode_groups_committed",
                )
                if getattr(self.args, "nfs_paired_writes", False):
                    counters = tuple(key for key, value in before_nfs.items()
                                     if isinstance(value, int) and not key.startswith("max_") and not key.endswith("_max"))
                nfs_batches = {key: after_nfs[key] - before_nfs[key] for key in counters
                               if key in before_nfs and key in after_nfs}
            metrics = {"before": initial, "after": final}
            write_json(dest / "control.json", metrics)
            if "block" in result:
                # The Block driver and device observer share the server guest's clock.
                block_window = result["block"]
                stats = aggregate_sampling(dest / "server.jsonl",
                    block_window["start_monotonic_ns"], block_window["finish_monotonic_ns"],
                    clock="monotonic_ns")
            else:
                stats = aggregate_sampling(dest / "server.jsonl", local_start, local_finish)
            stages = commit_deltas(metrics)
            acknowledged_bytes = sum(operation["success_bytes"] for row in result.values()
                                     for name, operation in row["metrics"].items() if name in {"nfs_write_flush", "s3_put", "block_write_flush"})
            disk_write_bytes = stats["guest_data_disk_delta"].get("write_bytes")
            if acknowledged_bytes and disk_write_bytes is not None:
                stats["observed_guest_write_bytes_per_ack_byte"] = disk_write_bytes / acknowledged_bytes
            requests = any(value in ("GAMJA_IO_REQUEST_TRACE=1", "GAMJA_NFS_SPLIT_TRACE=1")
                           or value.startswith("GAMJA_IO_REQUEST_TAIL_US=")
                           for value in self.server_env)
            joint_probe = "GAMJA_IO_JOINT_COW_PROBE=1" in self.server_env
            files_probe = self.files_journal and joint_probe
            journal_probe = "GAMJA_IO_JOURNAL_PHASE_PROBE=1" in self.server_env
            s3_probe = "GAMJA_S3_PUT_TRACE=1" in self.server_env
            retain = trigger is None or captured_tail
            if retain and (requests or joint_probe or journal_probe or s3_probe):
                since, until = (f"{stamp // 10**9}.{stamp % 10**9:09d}"
                                for stamp in (local_start, local_finish))
                logs = command(self.docker_args("logs", "--since", since, "--until", until, self.server))
                lines = (logs.stdout + "\n" + logs.stderr).splitlines()
                if requests:
                    (dest / "requests.log").write_text("".join(
                        line + "\n" for line in lines
                        if line.startswith(("io_request ", "io_request_tail ", "nfs_backend_delay ",
                                            "journal_slot_timeout ", "journal_slot_wait ", "journal_slot_holder "))))
                if s3_probe:
                    (dest / "s3-put.log").write_text("".join(
                        line + "\n" for line in lines if line.startswith(("s3_journal put ", "s3_wire prepared ", "s3_wire receive "))))
                if journal_probe:
                    (dest / "journal-phases.log").write_text("".join(
                        line + "\n" for line in lines if line.startswith("journal_durable_phase ")))
                    (dest / "commit-writers.log").write_text("".join(
                        line + "\n" for line in lines if line.startswith("commit_writer ")))
                if joint_probe:
                    (dest / "s3-checkpoints.log").write_text("".join(
                        line + "\n" for line in lines
                        if line.startswith(("s3_checkpoint_probe ", "s3_checkpoint_dispatch_probe "))))
                    if "block" in result:
                        (dest / "block-cow-pairs.log").write_text("".join(
                            line + "\n" for line in lines if line.startswith("block_cow_pair ")))
                if files_probe:
                    (dest / "files-journal.log").write_text("".join(
                        line + "\n" for line in lines if line.startswith((
                            "files_approval ", "files_checkpoint ", "files_joint_checkpoint ",
                            "files_admission_refusal ", "files_s3_preempt ", "files_capacity_wait ",
                        ))))
            if retain and "block" in result and joint_probe:
                block = result["block"]
                begin = block["start_wall_ns"]
                end = begin + round(block["seconds"] * 10**9)
                since, until = (f"{stamp // 10**9}.{stamp % 10**9:09d}"
                                for stamp in (begin, end))
                logs = command(self.docker_args("logs", "--since", since, "--until", until, self.server))
                prefixes = (
                    "block_pipeline_checkpoint ", "block_pipeline_checkpoint_writer ",
                    "block_pipeline_reuse ",
                )
                lines = (logs.stdout + "\n" + logs.stderr).splitlines()
                (dest / "block-checkpoints.log").write_text("".join(
                    line + "\n" for line in lines if line.startswith(prefixes)))
                (dest / "block-pressure.log").write_text("".join(
                    line + "\n" for line in lines
                    if line.startswith("block_pipeline_checkpoint_pressure ")
                    or (line.startswith("block_pipeline_checkpoint_writer ")
                        and " background=1 " in line)))
            devices = device_deltas(metrics, final_start_ns - initial_end_ns,
                                    final_end_ns - initial_start_ns)
            outcome = dict(roles=result, server=stats, control=metrics, commit_stage_deltas=stages,
                           device_stage_deltas=devices, nfs_batch_deltas=nfs_batches)
            outcome["host_clock_steps_ns"] = {
                "wall": stalls.clock_step(host_start, host_finish, "wall_mono_offset_ns"),
                "suspend": stalls.clock_step(host_start, host_finish, "suspend_offset_ns"),
            }
            if collect_nfs_batches and getattr(self.args, "nfs_paired_writes", False):
                outcome["nfs_batch_counters_before_after"] = {"before": before_nfs, "after": after_nfs}
            if self.embedded_block:
                outcome["block_commit_stage_deltas"] = commit_deltas({
                    side: value["block_store"] for side, value in metrics.items()
                })
            if trigger is not None:
                key = "block_flush_tail" if flush_tail_ms else "nfs_write_tail"
                outcome[key] = json.loads(trigger.read_text()) if captured_tail else None
            if trace and retain:
                after_clocks = clock_probes()
                bounds = {guest: stalls.clock_envelope(before, after_clocks[guest])
                          for guest, before in before_clocks.items()}
                grant = final["coordination"].get("block_pipeline_reuse")
                paired_guest = "client" if getattr(self.args, "nfs_paired_remote", False) else "server"
                outcome["stall_trace"] = dict(before_clocks=before_clocks, after_clocks=after_clocks,
                                             bounds=bounds, sample_interval_ns=stalls.INTERVAL_NS,
                                             host_sample_interval_ns=host_interval_ns,
                                             **stalls.shared_stall(dest, bounds, grant, paired_guest=paired_guest))
                if fast_flush_host and (flush := outcome.get("block_flush_tail")):
                    outcome["stall_trace"]["host_cpu_during_flush"] = stalls.host_cpu_during(
                        stalls.read_rows(dest / "host-stall.jsonl"), bounds["server"],
                        flush["guest_start_ns"], flush["guest_end_ns"])
            return outcome

    def trial(self, number, variant, coordinated):
        self.embedded_block = self.compare_block_placement and variant == "B"
        self.banked = getattr(self.args, "banked_baseline", False) and variant == "A"
        trial = self.directory / f"{number}-{variant}"
        trial.mkdir()
        volume = self.tag + "-" + trial.name.lower()
        self.native_config(coordinated)
        self.provision(volume)
        self.start(volume)
        repeat_puts = getattr(self.args, "s3_repeat_puts", False)
        repeat_seed = None
        if repeat_puts:
            repeat_seed = json.loads(command(self.driver_args("prepare-s3-repeat", "files")).stdout)
        if self.files_journal:
            prepared = self.prepare_files_journal(trial, volume, coordinated)
        else:
            command(self.driver_args("prepare", "files"))
            if repeat_puts:
                self.drain()
                self.docker("rm", self.server)
                self.start(volume)
                time.sleep(LEASE_SECONDS + 1.2)
        if repeat_seed is not None:
            reopened = json.loads(command(self.driver_args("verify-s3-repeat-seed", "files")).stdout)
            if (repeat_seed["bytes"], repeat_seed["sha256"]) != (reopened["bytes"], reopened["sha256"]):
                raise RuntimeError("reopened S3 repeat seed differs from its acknowledged fixture")
            repeat_seed.update(reopened)
        if self.args.coverage:
            command(self.driver_args("prepare", "block"))
        placement = None
        if self.compare_block_placement:
            paths = (DATA + "/pool.img", DATA + ("/block.img" if self.embedded_block else "/pool.img"),
                     DATA + "/block-journal/pipeline")
            files, block, journal = [line.split(":") for line in self.docker(
                "exec", self.server, "stat", "-c", "%d:%i", *paths).splitlines()]
            if len({files[0], block[0], journal[0]}) != 1 or (files[1] != block[1]) != self.embedded_block:
                raise RuntimeError("Block placement differs from the expected single filesystem backing")
            memory, swap, quota, period = map(int, self.docker("exec", self.server, "cat",
                "/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory.swap.max", "/sys/fs/cgroup/cpu.max").split())
            if (memory, swap, quota) != (256 * MIB, 0, 4 * period):
                raise RuntimeError("Block placement fixture cgroup limits differ")
            placement = {"block_pool_embedded": self.embedded_block, "one_filesystem_device": True,
                         "distinct_pool_image_inodes": files[1] != block[1], "memory_max": memory,
                         "swap_max": swap, "cpu_quota": quota, "cpu_period": period}
        prefill = None
        if getattr(self.args, "block_rollover_prefill", False):
            magic = None
            if BLOCK_PIPELINE_ENV in self.server_env:
                magic = self.docker("exec", self.server, "head", "-c", "8", f"{DATA}/block-journal/pipeline")
                if magic not in ("GJPIPE02", "GJPIPE03"):
                    raise RuntimeError("rollover prefill requires the grouped Block layout")
            try:
                prefill = json.loads(command(self.driver_args("prefill-block-rollover", "block"), timeout=150).stdout)
                if magic is not None:
                    prefill["journal_format"] = magic
            except (RuntimeError, subprocess.TimeoutExpired) as error:
                state = self.docker("inspect", "--format", "{{.State.Status}} {{.State.ExitCode}} {{.State.OOMKilled}}",
                                    self.server)
                raise RuntimeError(f"Block prefill failed (owner state, exit, OOM: {state})") from error
        idle_path = trial / "idle.jsonl"
        with idle_path.open("w") as output:
            command(self.guest_args("true"))
            subprocess.run([str(a) for a in self.observe_args(trial, 1.5)], stdout=output,
                           stderr=subprocess.STDOUT, check=True, timeout=7)
        cases = COVERAGE_CELLS if self.args.coverage else self.cells
        if self.args.block_reads:
            cases = {
                **cases,
                "block-reads": ("block-read",),
                "mixed-reads": ("block-read", "s3", "nfs"),
            }
        if self.args.mixed_reads_only:
            cases = {"mixed-reads": ("block-read", "s3", "nfs")}
        elif self.args.nfs_only:
            # The journal's hot files were prepared with the shared mixed cell label.
            cases = {"mixed" if self.files_journal else "nfs": CELLS["nfs"]}
        elif self.args.standalone:
            cases = {"block-reads": ("block-read",)} if self.args.block_reads else {
                "mixed": CELLS[self.args.standalone],
            }
        elif self.args.mixed_only:
            mixed = "mixed-random" if self.args.coverage else "mixed"
            cases = {name: protocols for name, protocols in cases.items()
                     if name in (mixed, "mixed-reads")}
        res = dict(variant=variant, coordinated_io=coordinated, evidence="paired",
                   idle=aggregate_sampling(idle_path), cells={})
        if placement is not None:
            res["block_placement"] = placement
        if repeat_seed is not None:
            res["s3_repeat_seed"] = repeat_seed
        if prefill is not None:
            res["block_rollover_prefill"] = prefill
        if self.files_journal:
            res["files_journal_seed"] = prepared
            journal_before = self.files_journal_digest()
        if len(self.pool_devices) > 1:
            before = self.group_member_stats()
        for cell, protocols in cases.items():
            if (self.args.block_reads or self.args.mixed_reads_only) and "block-read" in protocols:
                command(self.driver_args("prepare", "block"))
            res["cells"][cell] = self.cell(trial, cell, protocols)
            if getattr(self.args, "nfs_paired_writes", False):
                measured = res["cells"][cell]
                batches = measured["nfs_batch_deltas"]
                successful = measured["roles"]["paired"]["metrics"]["nfs_write_flush"]["ok"]
                grouped = batches["write_requests_committed"]
                observation = self.args.nfs_paired_observation
                if (not successful or batches["cross_inode_groups_committed"] * 2 != grouped
                        or (grouped * 2 < successful and not observation)):
                    write_json(trial / "summary.json", res)
                    raise RuntimeError(f"paired NFS fixture grouped {grouped} of {successful} successful writes")
            if prefill is not None:
                metrics = res["cells"][cell]["control"]
                reuses = [metrics[side]["coordination"].get("block_pipeline_reuses")
                          for side in ("before", "after")]
                expected = [0, 1] if BLOCK_PIPELINE_ENV in self.server_env else [None, None]
                if reuses != expected:
                    raise RuntimeError(f"expected Block reuse counters {expected}, got {reuses}")
                res["block_rollover_prefill"]["reuse_counters"] = reuses
            print(f"{trial.name} {cell} complete", flush=True)
            write_json(trial / "summary.json", res)
        if self.files_journal:
            expected_online = DISABLE_FILES_JOURNAL not in self.server_env
            expected_change = expected_online and any("nfs" in protocols for protocols in cases.values())
            changed = self.files_journal_digest() != journal_before
            if changed != expected_change:
                raise RuntimeError("Files publication changed unexpectedly or no journal approvals occurred")
            res["files_journal"] = {"expected_online": expected_online, "publication_changed": changed}
        if BLOCK_PIPELINE_ENV in self.server_env:
            pipeline = f"{DATA}/block-journal/pipeline"
            allocated, block_size, logical = map(int, self.docker(
                "exec", self.server, "stat", "-c", "%b %B %s", pipeline
            ).split())
            magic = self.docker("exec", self.server, "head", "-c", "8", pipeline)
            if magic not in ("GJPIPE01", "GJPIPE02", "GJPIPE03"):
                raise RuntimeError("unexpected Block pipeline format")
            res["block_journal_format"] = magic
            res["block_journal_payload_bytes"] = allocated * block_size
            res["block_journal_address_bytes"] = logical
            res["block_journal_segments"] = 1
        elif BLOCK_JOURNAL_ENV in self.server_env:
            sizes = self.docker("exec", self.server, "find", f"{DATA}/block-journal",
                                "-name", "payload-*", "-type", "f", "-printf", "%s\n")
            res["block_journal_payload_bytes"] = (sum(map(int, sizes.splitlines())) if sizes else
                int(self.docker("exec", self.server, "stat", "-c", "%s", f"{DATA}/block-journal/payload")))
            res["block_journal_segments"] = len(sizes.splitlines())
        if len(self.pool_devices) > 1:
            after = self.group_member_stats()
            if before[1:] != after[1:]:
                raise RuntimeError("idle Group member changed during the timed workload")
            res["group_devices"] = {"same_guest_device": True, "count": len(after),
                                    "before": before, "after": after}
        roles = ("block", "files")
        self.refresh_credentials()
        res["acknowledged_before_kill"] = {role: json.loads(command(self.driver_args("sentinel-write", role)).stdout)
                                           for role in roles}
        if not self.files_journal:
            self.unmount()
        self.docker("kill", "--signal", "KILL", self.server)
        res["crash_exit"] = int(self.docker("wait", self.server))
        if res["crash_exit"] != 137:
            raise RuntimeError("expected a SIGKILL exit")
        if self.files_journal:
            self.unmount()
        write_json(trial / "summary.json", res)
        self.docker("rm", self.server)
        self.start(volume)
        # Let the fixture's restart grace pass before a new Linux OPEN.
        time.sleep(LEASE_SECONDS + 1.2)
        self.refresh_credentials()
        res["verified_after_reopen"] = {role: json.loads(command(self.driver_args("sentinel-verify", role)).stdout)
                                        for role in roles}
        if repeat_puts:
            res["s3_repeat_recovery"] = json.loads(command(self.driver_args(
                "verify-s3-repeat-acks", "files", "--directory", trial / "mixed")).stdout)
        if getattr(self.args, "nfs_hot_overwrites", False):
            res["nfs_hot_recovery"] = json.loads(command(self.driver_args(
                "verify-hot-overwrites", "files", "--cell", "mixed", "--directory", trial / "mixed")).stdout)
        if placement is not None:
            def ids(snapshot):
                stores = (snapshot, snapshot["block_store"]) if self.embedded_block else (snapshot,)
                return [store["coordination"]["pool_id"] for store in stores]

            before = res["cells"]["mixed"]["control"]["before"]
            if ids(self.metrics()) != ids(before):
                raise RuntimeError("Pool identities changed across Block placement restart")
            placement["pool_ids_verified_after_reopen"] = True
        res["drain_exit"] = self.drain()
        write_json(trial / "summary.json", res)
        self.docker("rm", self.server)
        self.docker("volume", "rm", volume)
        return res

    def cleanup(self):
        failures = []
        for cleaner in (self.clean_mount, self.clean_docker, self.remove_mount_dir, self.remove_secrets):
            try:
                cleaner()
            except (RuntimeError, OSError, subprocess.TimeoutExpired) as e:
                failures.append(str(e))
        self.token.unlink(missing_ok=True)
        self.credentials.unlink(missing_ok=True)
        write_json(self.directory / "cleanup.json", {
            "label": self.label, "failures": failures,
            "task_containers_remaining": len(self.docker("ps", "-aq", "--filter", f"label={self.label}").splitlines()),
            "task_volumes_remaining": len(self.docker("volume", "ls", "-q", "--filter", f"label={self.label}").splitlines()),
        })
        if failures:
            raise RuntimeError("fixture cleanup failed: " + "; ".join(failures))

    def clean_mount(self):
        if self.mounted:
            try:
                self.unmount()
            except (RuntimeError, subprocess.TimeoutExpired):
                self.guest("sudo", "umount", "-l", "--", self.mount, client=True)
                self.mounted = False

    def clean_docker(self):
        if not self.claimed:
            return
        for container in self.docker("ps", "-aq", "--filter", f"label={self.label}").splitlines():
            self.docker("rm", "-f", container)
        for volume in self.docker("volume", "ls", "-q", "--filter", f"label={self.label}").splitlines():
            self.docker("volume", "rm", volume)
        if self.oidc_fixture_created and self.oidc_fixture.exists():
            public = self.oidc_fixture / "public"
            if public.exists():
                public.chmod(0o755)
            shutil.rmtree(self.oidc_fixture)

    def remove_mount_dir(self):
        if self.mount_created:
            self.guest("sudo", "rmdir", self.mount, client=True)

    def remove_secrets(self):
        if self.secret_created:
            self.guest("sudo", "rm", "-f", self.secret + "/admin", self.secret + "/block")
            self.guest("sudo", "rmdir", self.secret)


def stop_child(proc):
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def aggregate_sampling(path, start=None, finish=None, *, clock="wall_ns"):
    records = [json.loads(line) for line in path.read_text().splitlines()]
    header = next((row for row in records if row.get("kind") == "header"), {})
    rows = [row for row in records if "wall_ns" in row]
    selected = [row for row in rows if (start is None or row[clock] >= start)
                and (finish is None or row[clock] <= finish)]
    if len(selected) < 2:
        raise ValueError(f"insufficient observation samples in {path}")
    first, last = selected[0], selected[-1]
    elapsed = (last["monotonic_ns"] - first["monotonic_ns"]) / 1e9
    disk = {key: value - first["guest_data_disk"][key] for key, value in last.get("guest_data_disk", {}).items()
            if key in first.get("guest_data_disk", {})}
    pressure = {group: {kind: {name: value - first["pressure_totals_us"][group][kind][name]
                for name, value in states.items() if name in first["pressure_totals_us"].get(group, {}).get(kind, {})}
                for kind, states in by_kind.items()} for group, by_kind in last.get("pressure_totals_us", {}).items()}
    r = {"samples": len(selected), "seconds": elapsed, "selection_clock": clock,
         "rss_peak_bytes": max(s["process"]["VmRSS"] for s in selected),
         "cgroup_current_peak_bytes": max(s["memory_current"] for s in selected),
         "cgroup_stat_peaks_bytes": {key: max(s.get("memory_stat", {}).get(key, 0) for s in selected)
                                      for key in ("anon", "file", "kernel", "sock", "file_dirty", "file_writeback")},
         "cgroup_oom_kills": last["memory_events"].get("oom_kill", 0) - first["memory_events"].get("oom_kill", 0),
         "guest_data_device": header.get("guest_data_device"), "guest_data_disk_delta": disk, "pressure_delta_us": pressure,
         "cpu_delta": {k: v - first["cpu_stat"][k] for k, v in last["cpu_stat"].items() if k in first["cpu_stat"]}}
    if disk:
        r["guest_data_disk_iops"] = (disk["read_ops"] + disk["write_ops"]) / elapsed
        r["guest_data_disk_mib_s"] = (disk["read_bytes"] + disk["write_bytes"]) / (1048576 * elapsed)
    return r


def commit_deltas(metrics):
    before, after = (metrics[side] for side in ("before", "after"))
    initial = {row["phase"]: row for row in before.get("phases", [])}
    stages = {}
    for current in after.get("phases", []):
        name = current["phase"]
        base = initial.get(name, {})
        results = {key: current[key] - base.get(key, 0) for key in ("count", "errors", "total_ns")}
        if results["count"]:
            results["mean_ns"] = results["total_ns"] / results["count"]
        stages[name] = results
    return stages


def device_deltas(metrics, window_min_ns, window_max_ns):
    """Use one counter stream per device and bracket the snapshot interval."""
    before = metrics["before"].get("coordination", {})
    after = metrics["after"].get("coordination", {})
    ops = after.get("device_op_order")
    if not ops:
        return {}
    initial = {device["domain"]: device for device in before["device"]}
    result = {}
    for device in after["device"]:
        domain = device["domain"]
        if domain not in initial:
            continue
        by_op = {}
        start_device = initial[domain]
        if len(ops) != len(start_device["by_op"]) or len(ops) != len(device["by_op"]):
            raise ValueError(f"device counter schema changed for {domain}")
        for name, start, end in zip(ops, start_device["by_op"], device["by_op"]):
            by_op[name] = {key: end[key] - start[key] for key in
                           ("operations", "completed_bytes", "failures", "wait_ns", "service_ns")}
        durable_ns = sum(by_op[name]["service_ns"] for name in ("flush", "durable_write"))
        result[domain] = {
            "by_op": by_op,
            "snapshot_window_ns": [window_min_ns, window_max_ns],
            "durable_service_ratio": [durable_ns / window_max_ns, durable_ns / window_min_ns],
        }
        if "durable_busy_ns" in start_device and "durable_busy_ns" in device:
            busy_ns = device["durable_busy_ns"] - start_device["durable_busy_ns"]
            result[domain]["durable_busy_ratio"] = [busy_ns / window_max_ns, busy_ns / window_min_ns]
            result[domain]["durable_busy_ns"] = busy_ns
        if "by_class" in start_device and "by_class" in device:
            result[domain]["wait_by_class"] = {
                kind: {key: end[key] - start[key] for key in
                       ("waited", "wakeups", "reparks", "blocked_by_durable", "wait_ns")
                       if key in start and key in end}
                for kind, start, end in zip(after["class_order"], start_device["by_class"], device["by_class"])
            }
        if "durable_by_class" in device:
            classes = after["class_order"]
            durable_ops = after["device_durable_op_order"]
            fields = after["device_durable_fields"]
            result[domain]["durable_by_class"] = {
                kind: {
                    op: {field: end - start for field, start, end in zip(fields, previous, current)}
                    for op, previous, current in zip(durable_ops, start_class, end_class)
                }
                for kind, start_class, end_class in zip(
                    classes, start_device["durable_by_class"], device["durable_by_class"])
            }
    return result


def bench_env(value):
    if value == "GAMJA_S3_PUT_TRACE=1":
        return value
    if re.fullmatch(r"GAMJA_CONFIG__BLOCK__COLD__(?:FRAME_BYTES|MIN_IDLE_SECONDS)=[0-9]+", value):
        return value
    if value in (BLOCK_JOURNAL_ENV, DISABLE_FILES_JOURNAL, "GAMJA_CONFIG__NFS__CROSS_INODE_WRITE_GROUPS=true",
                 "GAMJA_CONFIG__NFS__CROSS_INODE_WRITE_GROUPS=false",
                 "GAMJA_CONFIG__S3__STAGED_CREDITS=true",
                 "GAMJA_CONFIG__S3__STAGED_CREDITS=false",
                 "GAMJA_CONFIG__BLOCK__SHARE_READY_EXECUTION=true",
                 "GAMJA_CONFIG__BLOCK__SHARE_READY_EXECUTION=false",
                 "GAMJA_CONFIG__STORAGE__REUSE_FILES_OVERWRITE_PAYLOAD=true",
                 "GAMJA_CONFIG__STORAGE__REUSE_FILES_OVERWRITE_PAYLOAD=false",
                 "GAMJA_CONFIG__STORAGE__INLINE_S3_REUSE_DESCRIPTORS=true",
                 "GAMJA_CONFIG__STORAGE__INLINE_S3_REUSE_DESCRIPTORS=false") or re.fullmatch(
        r"GAMJA_CONFIG__STORAGE__JOURNAL_WAIT_MS=[0-9]+", value
    ):
        return value
    if not re.fullmatch(r"GAMJA_(?:IO|NFS)_[A-Z0-9_]+=[0-9]+|GAMJA_CONFIG__BLOCK__(?:COALESCE_WRITES|BACKGROUND_CHECKPOINT|PIPELINE_JOURNAL)=(?:true|false)", value):
        raise argparse.ArgumentTypeError("unsupported benchmark server setting")
    return value


def diagnostic_args(parser):
    parser.add_argument("--server-env", type=bench_env, action="append", default=[],
                        help="numeric server diagnostic setting, repeatable")
    parser.add_argument("--nfs-wire", action="store_true",
                        help="save sanitized NFS reply status and XID statistics in a diagnostic run")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--directory", type=Path, required=True)
    p.add_argument("--image", required=True)
    p.add_argument("--name", required=True, help="unique, disposable resource prefix and label")
    p.add_argument("--context", default="colima-gamja")
    p.add_argument("--server-profile", default="gamja")
    p.add_argument("--client-profile", required=True)
    p.add_argument("--server-ip", required=True)
    p.add_argument("--client-ip", required=True)
    p.add_argument("--oidc-image", default="python:3.13-alpine")
    p.add_argument("--order", choices=("A", "B", "AB", "ABBA", "BA", "BAAB"), default="ABBA")
    p.add_argument("--candidate-image", help="compare an explicit before and after image with coordination on in both")
    p.add_argument("--candidate-env", type=bench_env, action="append", default=[],
                   help="numeric setting scoped to the candidate trials")
    p.add_argument("--candidate-write-and-flush", action="store_true",
                   help="submit the B trial's Block write and barrier in one owner RPC")
    p.add_argument("--block-write-and-flush", action="store_true",
                   help="submit Block writes and barriers in one owner RPC in both trials")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--mixed-only", action="store_true", help="exercise only the mixed cell, for attribution")
    mode.add_argument("--nfs-only", action="store_true", help="exercise only kernel NFS READ and WRITE")
    mode.add_argument("--standalone", choices=("block", "s3", "nfs"),
                      help="exercise one protocol on the same storage fixture as the mixed cell")
    mode.add_argument("--mixed-reads-only", action="store_true",
                      help="exercise mixed Block READ, S3 PUT and NFS on a fresh Pool")
    p.add_argument("--coverage", action="store_true", help="add missing reads and metadata, using random Block writes")
    p.add_argument("--block-reads", action="store_true",
                   help="add verified Block READ alone and alongside S3 PUT and NFS read/write")
    p.add_argument("--seconds", type=float, default=5)
    p.add_argument("--idle-group-members", type=int, choices=range(5), default=0,
                  help="join additional unused member images on the same guest device")
    p.add_argument("--block-workers", type=int, choices=range(1, 4), default=2)
    p.add_argument("--block-volume-per-worker", action="store_true",
                   help="use two Block volumes on the same Pool, one per existing worker")
    p.add_argument("--block-offered-rate", type=int, default=0, metavar="OPS_PER_SECOND",
                   help="pace Block requests across existing workers, skipping missed slots")
    p.add_argument("--s3-workers", type=int, choices=range(1, 5), default=4)
    p.add_argument("--nfs-read-workers", type=int, choices=range(1, 5), default=2)
    p.add_argument("--nfs-write-workers", type=int, choices=range(1, 5), default=2)
    p.add_argument("--s3-offered-rate", type=int, default=0, metavar="OPS_PER_SECOND",
                   help="fixed S3 request rate per active method, staggered across workers")
    p.add_argument("--nfs-read-offered-rate", type=int, default=0, metavar="OPS_PER_SECOND",
                   help="fixed NFS read rate across existing read workers")
    p.add_argument("--nfs-write-offered-rate", type=int, default=0, metavar="OPS_PER_SECOND",
                   help="fixed NFS write rate across existing independent write workers")
    p.add_argument("--files-journal", action="store_true",
                   help="run the mixed cell on pre-seeded 64 KiB Files journal overwrites")
    p.add_argument("--nfs-repeat-percent", type=int, default=0, metavar="PERCENT",
                   help="repeat the pre-seeded Files body on this percentage of writes per worker")
    p.add_argument("--s3-repeat-puts", action="store_true",
                   help="reuse one pre-seeded 1 MiB S3 body across distinct timed PUT keys")
    p.add_argument("--nfs-hot-overwrites", action="store_true",
                   help="overwrite the seeded block at offset zero in each worker's own NFS file")
    p.add_argument("--nfs-paired-writes", action="store_true",
                   help="send FILE_SYNC writes to both hot files in one TCP burst for real cross-inode grouping")
    p.add_argument("--nfs-paired-observation", action="store_true",
                   help="record a paired workload even if few RPCs actually group")
    p.add_argument("--nfs-paired-remote", action="store_true",
                   help="send the paired NFS writes from the separate Linux client guest")
    p.add_argument("--block-rollover-prefill", action="store_true",
                   help="prefill both arms and leave 128 slots before a grouped Block rollover")
    p.add_argument("--block-rollover-live-prefix", type=int, default=0, metavar="PAGES",
                   help="keep this many early-cycle payload pages live beyond the timed write range")
    p.add_argument("--banked-baseline", action="store_true",
                   help="format trial A with Banked witnesses instead of the image default")
    p.add_argument("--stall-trace", action="store_true",
                   help="align mixed I/O attempts with bounded 20 ms samples from both Linux guests")
    p.add_argument("--block-sched-trace", action="store_true",
                   help="capture Block owner runnable and running intervals in the server guest")
    p.add_argument("--stall-host-vm", action="append", default=[], metavar="ROLE=PID",
                   help="sample cumulative CPU for an identified Darwin VM process (server/client)")
    p.add_argument("--host-server-pause-ms", type=int, default=0,
                   help="pause the identified server VZ process once per second during the cell")
    p.add_argument("--s3-body-pause-ms", type=int, default=0,
                   help="pause midway through every other S3 PUT body per worker")
    p.add_argument("--separate-s3-driver", action="store_true",
                   help="run S3 and NFS load in separate processes on the same client VM")
    tail = p.add_mutually_exclusive_group()
    tail.add_argument("--nfs-write-tail-ms", type=int, default=0,
                      help="retain rolling traces after an NFS WRITE plus FLUSH exceeds this threshold")
    tail.add_argument("--block-flush-tail-ms", type=int, default=0,
                      help="retain rolling traces after a Block device FLUSH exceeds this threshold")
    p.add_argument("--proof-kernel-trace", action="store_true",
                   help="trace guest durability and scheduling for Block rollover, Files mixed load or standalone NFS")
    p.add_argument("--embedded-block-pool", action="store_true",
                   help="compare one shared 32 MiB Pool with an embedded 8 MiB Block Pool")
    diagnostic_args(p)
    args = p.parse_args()
    if args.nfs_write_tail_ms and (args.nfs_write_tail_ms < 1 or not args.proof_kernel_trace
                                   or args.nfs_paired_writes or args.host_server_pause_ms):
        p.error("--nfs-write-tail-ms requires a kernel trace and ordinary NFS writes without a host pause")
    if args.block_flush_tail_ms and (args.block_flush_tail_ms < 1 or not args.proof_kernel_trace
                                     or not (args.mixed_only or args.standalone == "block")
                                     or "GAMJA_IO_JOURNAL_PHASE_PROBE=1" not in args.server_env):
        p.error("--block-flush-tail-ms requires proof-kernel trace and the journal phase probe on a Block workload")
    if args.separate_s3_driver and (not args.mixed_only or args.coverage or args.block_reads):
        p.error("--separate-s3-driver requires the standard mixed cell")
    if not 0 <= args.s3_body_pause_ms <= 250 or not 0 <= args.host_server_pause_ms <= 250:
        p.error("injected pauses must be in 0–250 ms")
    if args.host_server_pause_ms and (not args.stall_trace or not any(
            value.startswith("server=") for value in args.stall_host_vm)):
        p.error("host pauses require --stall-trace and an identified server VZ PID")
    if args.host_server_pause_ms and args.s3_body_pause_ms:
        p.error("measure host and body-only pauses in separate cells")
    pipeline_rollover = args.block_rollover_prefill and BLOCK_PIPELINE_ENV in args.server_env
    files_mixed = args.mixed_only and args.files_journal
    if args.proof_kernel_trace and (not args.stall_trace or not (pipeline_rollover or files_mixed or args.standalone == "nfs")):
        p.error("--proof-kernel-trace requires --stall-trace with Block pipeline rollover, Files mixed load or --standalone nfs")
    if args.block_sched_trace and not (args.stall_trace and (args.mixed_reads_only or args.mixed_only) and
            any(value.startswith("GAMJA_IO_REQUEST_TAIL_US=") for value in args.server_env)):
        p.error("--block-sched-trace requires a mixed cell, --stall-trace and a request tail threshold")
    if args.banked_baseline and args.candidate_image is None:
        p.error("--banked-baseline requires --candidate-image to keep I/O coordination enabled in both arms")
    if args.block_volume_per_worker and (not args.mixed_only or args.block_workers != 2
            or args.block_rollover_prefill):
        p.error("--block-volume-per-worker requires a two-worker mixed write cell without rollover prefill")
    if args.block_offered_rate < 0 or (args.block_offered_rate and args.nfs_only):
        p.error("--block-offered-rate requires a nonnegative rate and a Block workload")
    if min(args.s3_offered_rate, args.nfs_read_offered_rate, args.nfs_write_offered_rate) < 0:
        p.error("fixed offered rates must be nonnegative")
    if args.nfs_write_offered_rate and args.nfs_paired_writes:
        p.error("--nfs-write-offered-rate cannot pace the two-WRITE paired generator")
    if args.s3_offered_rate and args.nfs_only:
        p.error("--s3-offered-rate requires an S3 workload")
    if not re.fullmatch(r"gamja-mixed-[a-z0-9-]{1,32}", args.name) or not 2 <= args.seconds <= 30:
        p.error("use an isolated gamja-mixed-* prefix and a 2–30 second cell")
    if args.standalone and (args.coverage or (args.block_reads and args.standalone != "block")):
        p.error("--standalone only combines with --block-reads for standalone Block")
    if args.coverage and args.mixed_reads_only:
        p.error("--mixed-reads-only cannot run the coverage matrix")
    if args.s3_repeat_puts and (not (args.mixed_only or args.standalone == "s3")
                               or args.coverage or args.block_reads):
        p.error("--s3-repeat-puts requires the standard --mixed-only cell or --standalone s3")
    if args.stall_trace and (not (args.mixed_only or args.mixed_reads_only or args.standalone)
                             or args.coverage or args.block_reads):
        p.error("--stall-trace requires a standard mixed or standalone cell")
    if args.stall_host_vm:
        if not args.stall_trace or sys.platform != "darwin":
            p.error("--stall-host-vm requires --stall-trace on Darwin")
        try:
            processes = [stalls.vm_process(value) for value in args.stall_host_vm]
        except argparse.ArgumentTypeError as error:
            p.error(str(error))
        if len(dict(processes)) != len(processes) or len({pid for _, pid in processes}) != len(processes):
            p.error("--stall-host-vm requires a distinct role and PID for each VM")
        for role, pid in processes:
            profile = args.server_profile if role == "server" else args.client_profile
            try:
                verify_vm_process(pid, profile)
            except (OSError, subprocess.CalledProcessError, ValueError) as error:
                p.error(f"--stall-host-vm {role}={pid}: {error}")
    paired_nfs_only = args.nfs_only and args.nfs_paired_writes and args.nfs_paired_observation
    if args.files_journal and (not (args.mixed_only or args.standalone or paired_nfs_only)
                               or args.coverage or args.block_reads):
        p.error("--files-journal requires a mixed cell, standalone protocol, or paired NFS-only diagnostic")
    if not 0 <= args.nfs_repeat_percent <= 100 or (args.nfs_repeat_percent and not args.files_journal):
        p.error("--nfs-repeat-percent must be between 0 and 100 and requires --files-journal when positive")
    if args.nfs_hot_overwrites and not args.files_journal:
        p.error("--nfs-hot-overwrites requires --files-journal and the standard mixed cell")
    if args.nfs_paired_writes and (not args.nfs_hot_overwrites or args.nfs_write_workers != 2
            or "GAMJA_CONFIG__NFS__CROSS_INODE_WRITE_GROUPS=true" not in args.server_env):
        p.error("--nfs-paired-writes requires two hot writers and shared cross-inode grouping")
    if args.nfs_paired_observation and not args.nfs_paired_writes:
        p.error("--nfs-paired-observation requires --nfs-paired-writes")
    if args.nfs_paired_remote and not args.nfs_paired_writes:
        p.error("--nfs-paired-remote requires --nfs-paired-writes")
    cold_prefix_max = max(0, (CAPACITY - 4 * MIB * args.block_workers) // 4096 - 2)
    if not 0 <= args.block_rollover_live_prefix <= cold_prefix_max or (
            args.block_rollover_live_prefix and not args.block_rollover_prefill):
        p.error("--block-rollover-live-prefix requires a prefill and a disjoint range before the sentinels")
    if args.block_rollover_prefill:
        pipeline = {BLOCK_PIPELINE_ENV, BLOCK_JOURNAL_ENV}
        baseline = pipeline.intersection(args.server_env)
        candidate = baseline.union(pipeline.intersection(args.candidate_env))
        if (not args.files_journal or args.candidate_image is None or args.standalone in ("s3", "nfs")
                or baseline not in (set(), pipeline) or candidate != pipeline):
            p.error("--block-rollover-prefill requires Files mixed A/B with a Block pipeline in B or both arms")
    if args.embedded_block_pool and (not args.files_journal or args.candidate_env
            or args.candidate_write_and_flush or args.candidate_image not in (None, args.image)
            or not {BLOCK_PIPELINE_ENV, BLOCK_JOURNAL_ENV}.issubset(args.server_env)
            or DISABLE_FILES_JOURNAL in args.server_env):
        p.error("--embedded-block-pool requires one image, online Files and the same Block pipeline in both arms")
    if args.idle_group_members and args.embedded_block_pool:
        p.error("--idle-group-members requires one Group shared by the benchmark protocols")
    lab = Lab(args)
    image_id = lab.docker("image", "inspect", "--format", "{{.Id}}", args.image)
    candidate = lab.docker("image", "inspect", "--format", "{{.Id}}", args.candidate_image) \
        if args.candidate_image is not None else image_id
    if unintended_image_alias(args, image_id, candidate):
        p.error("baseline and candidate tags resolve to the same image; use the same reference for an intentional A/A run")
    binary_a = lab.binary_sha256(image_id)
    binary_b = binary_a if candidate == image_id else lab.binary_sha256(candidate)
    if candidate != image_id and binary_a == binary_b:
        print("Both images contain the same Gamja binary; only runtime or configuration can differ.", flush=True)
    args.directory.mkdir(parents=True)
    images = {"A": image_id, "B": candidate}
    result = {"image_id": image_id, "images": images, "order": args.order,
              "binary_sha256": {"A": binary_a, "B": binary_b},
              "seconds_per_cell": args.seconds, "coverage": args.coverage, "block_reads": args.block_reads,
              "mixed_reads_only": args.mixed_reads_only,
              "nfs_only": args.nfs_only,
              "candidate_write_and_flush": args.candidate_write_and_flush,
              "block_write_and_flush": args.block_write_and_flush,
              "workers": {"block": args.block_workers, "s3": args.s3_workers,
                          "nfs_read": args.nfs_read_workers, "nfs_write": args.nfs_write_workers}, "trials": []}
    if args.nfs_repeat_percent or args.nfs_hot_overwrites:
        result["nfs_repeat_percent"] = args.nfs_repeat_percent
    if args.standalone:
        result["standalone"] = args.standalone
    if args.s3_body_pause_ms or args.host_server_pause_ms:
        result["injection"] = {"s3_body_pause_ms": args.s3_body_pause_ms,
                               "host_server_pause_ms": args.host_server_pause_ms}
    if args.separate_s3_driver:
        result["separate_s3_driver"] = True
    if args.banked_baseline:
        result["banked_baseline"] = True
    if args.block_offered_rate:
        result["block_offered_rate"] = args.block_offered_rate
    if rates := fixed_offered_rates(args):
        result["offered_rates"] = rates
    if args.block_volume_per_worker:
        result["block_volume_count"] = len(lab.block_volumes)
    if args.s3_repeat_puts:
        result["s3_repeat_puts"] = True
    if args.nfs_hot_overwrites:
        result["nfs_hot_overwrites"] = True
    if args.nfs_paired_writes:
        result["nfs_paired_writes"] = True
        result["nfs_paired_observation"] = args.nfs_paired_observation
        result["nfs_paired_writer_guest"] = "client" if args.nfs_paired_remote else "server"
    if args.embedded_block_pool:
        result["embedded_block_pool_comparison"] = {"total_store_bytes": 32 * MIB, "embedded_block_bytes": 8 * MIB,
                                                   "same_device": True, "local_admin_bootstrap": False}
    try:
        lab.fixture()
        for i, variant in enumerate(args.order, 1):
            args.image = images[variant]
            lab.server_env = args.server_env + (args.candidate_env if variant == "B" else [])
            client = json.loads(lab.config.read_text())
            client["block_write_and_flush"] = args.block_write_and_flush or (
                args.candidate_write_and_flush and variant == "B")
            write_json(lab.config, client)
            coordinated = args.candidate_image is not None or args.embedded_block_pool or variant == "B"
            result["trials"].append(lab.trial(i, variant, coordinated))
            write_json(args.directory / "summary.json", result)
    finally:
        lab.cleanup()


if __name__ == "__main__":
    main()
