#!/usr/bin/env python3
"""Same-device mixed I/O with Cold conversion and an optional detached Block move."""
import os
import time
from concurrent.futures import ThreadPoolExecutor

import lab

MOVE = os.environ.get("GAMJA_BENCH_COLD_MOVE") == "1"
MOVE_VOLUME = "02030405060708090a0b0c0d0e0f1020"
MOVE_PORT = 19082
COLD_START = 64 * lab.MIB
FRAME = 65536
MOVE_BYTES = 4 * lab.MIB
SEED_BYTES = 4 * lab.MIB

# The cold corpus occupies a different logical segment from the hot workload.
lab.CAPACITY = 2 * COLD_START
DATA = lab.DATA
ROOT = lab.ROOT / "dev/benchmarks/mixed"

TRANSFER_SEED = """import pathlib, sys
sys.path.insert(0, sys.argv[1])
from block import Block

port, name, start, size = int(sys.argv[2]), sys.argv[3], int(sys.argv[6]), int(sys.argv[7])
client = Block(port, pathlib.Path(sys.argv[4]).read_text().strip(),
               bytes.fromhex(name), 0, 1, bytes.fromhex(sys.argv[5]))
try:
    for index in range(size // 65536):
        client.write(start + index * 65536, bytes([1 + index % 251]) * 65536)
    client.flush()
finally:
    client.close()
"""

class ColdLab(lab.Lab):
    def __init__(self, args):
        super().__init__(args)
        self.seeded = set()

    def native(self, *args, **kwargs):
        return self.docker("exec", self.server, "gamja", "native", *args, **kwargs)

    def seed_block(self, port, volume, offset, size):
        self.guest("env", "PYTHONDONTWRITEBYTECODE=1", "python3", "-c", TRANSFER_SEED,
                   ROOT, port, volume, self.token, lab.WRITER, offset, size, timeout=60)

    def start(self, volume):
        super().start(volume)
        if volume in self.seeded:
            return
        self.seed_block(lab.PORTS["block"], lab.VOLUME, COLD_START, SEED_BYTES)
        if MOVE:
            self.prepare_move()
        self.seeded.add(volume)

    def prepare_move(self):
        source, target = (f"{DATA}/reloc-{which}.img" for which in ("source", "target"))
        for name, path in (("source", source), ("target", target)):
            self.native("create-image", path, 1 << 30)
            configuration = self.directory / f"reloc-{name}.toml"
            configuration.write_text(f"""devices = ["{path}"]
shard = 0
[rpc]
bind = "127.0.0.1:{MOVE_PORT}"
token_file = "/test-secrets/block"
[rpc.security]
mode = "loopback"
writer = "{lab.WRITER}"
""")
            self.docker("cp", configuration, f"{self.server}:{DATA}/reloc-{name}.toml")
        config = f"{DATA}/reloc-source.toml"
        self.native("block", "create-volume", config, MOVE_VOLUME, 1, MOVE_BYTES)
        self.native("block", "attach", config, MOVE_VOLUME, 1, 1, lab.WRITER)
        self.docker("exec", "-d", self.server, "sh", "-ec",
                    'echo "$$" >/run/gamja/reloc.pid; exec gamja native block serve "$1"', "sh", config)
        # Wait for the auxiliary owner before sending the deterministic source payload.
        self.guest("python3", "-c", """import socket, sys, time
deadline = time.monotonic() + 10
while True:
    try:
        socket.create_connection(('127.0.0.1', int(sys.argv[1])), .25).close()
        break
    except OSError:
        if time.monotonic() >= deadline:
            raise
        time.sleep(.05)
""", MOVE_PORT)
        self.seed_block(MOVE_PORT, MOVE_VOLUME, 0, MOVE_BYTES)
        self.docker("exec", self.server, "sh", "-ec", 'kill -TERM "$(cat /run/gamja/reloc.pid)"')
        deadline = time.monotonic() + 10
        while True:
            args = self.docker_args("exec", self.server, "gamja", "native", "block",
                                    "detach", config, MOVE_VOLUME, 1, 1, lab.WRITER)
            detached = lab.command(args, check=False)
            if detached.returncode == 0:
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(detached.stderr)
            time.sleep(.1)

    def cell(self, trial, name, protocols):
        if not MOVE:
            return super().cell(trial, name, protocols)
        def transfer():
            go = trial / name / "go"
            deadline = time.monotonic() + 60
            while not go.exists():
                if time.monotonic() >= deadline:
                    raise TimeoutError("mixed workload did not start")
                time.sleep(.01)
            started = time.time_ns()
            epoch = int(self.native("block", "move-volume", f"{DATA}/reloc-source.toml",
                                    f"{DATA}/reloc-target.toml", MOVE_VOLUME, 1, timeout=90))
            return {"start_ns": started, "finish_ns": time.time_ns(), "copied_bytes": MOVE_BYTES,
                    "successor_epoch": epoch}
        with ThreadPoolExecutor(max_workers=1) as tasks:
            job = tasks.submit(transfer)
            result = super().cell(trial, name, protocols)
            result["detached_block_move"] = job.result()
        if result["detached_block_move"]["successor_epoch"] != 2:
            raise RuntimeError("wrong successor epoch for mixed Block relocation")
        return result

if __name__ == "__main__":
    lab.Lab = ColdLab
    lab.main()
