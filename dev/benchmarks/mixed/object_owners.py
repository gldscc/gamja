#!/usr/bin/env python3
"""Compare shared and embedded S3 owners on one Linux filesystem."""

import json
import os
import lab
from lab import DATA, MIB, POOL_IMAGE_BYTES, Lab, write_json


class ObjectOwnersLab(Lab):
    def __init__(self, args):
        super().__init__(args)
        if (args.image != args.candidate_image or args.candidate_env or args.candidate_write_and_flush
                or args.files_journal or args.smoke or args.coverage or args.nfs_only
                or args.mixed_reads_only or args.block_reads):
            raise ValueError("object-owner comparison requires one image and the standard S3 or mixed fixture")
        self.cells = {"mixed": lab.CELLS["mixed"]} if args.mixed_only else {"s3": lab.CELLS["s3"]}
        self.owner_range = os.environ.get("GAMJA_BENCH_S3_OWNER_RANGE", "both")
        if (self.owner_range not in ("left", "right", "both")
                or (self.owner_range != "both" and (args.order != "B" or args.mixed_only))):
            raise ValueError("a single owner range requires the S3-only fixture and --order B")

    def fixture(self):
        super().fixture()
        if self.args.mixed_only:
            return
        client = json.loads(self.config.read_text())
        client["s3_owner_ranges"] = True
        client["s3_owner_range"] = self.owner_range
        write_json(self.config, client)

    def trial(self, number, variant, coordinated):
        self.embedded = variant == "B"
        self.pool_image_bytes = POOL_IMAGE_BYTES // 2 if self.embedded and self.args.mixed_only else POOL_IMAGE_BYTES
        result = super().trial(number, variant, coordinated)
        result["placement"] = self.placement
        if self.args.mixed_only:
            result["s3_placement"] = "embedded-cow" if self.embedded else "shared-cow"
        else:
            result["s3_owner_range"] = self.owner_range
        return result

    def native_config(self, coordinated):
        super().native_config(coordinated)
        config = self.container_config.read_text().replace(
            'bootstrap_admin_password_env = "GAMJA_ADMIN_BOOTSTRAP_PASSWORD"\n', "")
        if self.args.mixed_only:
            config = config.replace("journaled_puts = true", "journaled_puts = false")
        if self.embedded or self.args.mixed_only:
            config += """
[object_routing]
epoch = 1
"""
            if self.embedded:
                config += f"""\
[[object_routing.pools]]
shard = 1
devices = ["{DATA}/objects.img"]
memory_bytes = {16 * MIB}
"""
            config += """\
[[object_routing.datasets]]
dataset = 2
[[object_routing.datasets.ranges]]
start = ""
"""
            if not self.args.mixed_only:
                config += """\
shard = 0
[[object_routing.datasets.ranges]]
start = "m"
"""
            config += "shard = 1\n"
        self.container_config.write_text(config)

    def provision(self, volume):
        super().provision(volume)
        if self.embedded:
            self.docker("run", "--rm", "--network", "none", "--label", self.label,
                        "-v", f"{volume}:{DATA}", self.args.image, "native",
                        "create-image", f"{DATA}/objects.img", self.pool_image_bytes)
        root = self.docker("volume", "inspect", volume, "--format", "{{.Mountpoint}}")
        dev, inode = map(int, self.guest("sudo", "stat", "-c", "%d:%i", root+"/pool.img").split(":"))
        other = inode
        if self.embedded:
            other_dev, other = map(int, self.guest(
                "sudo", "stat", "-c", "%d:%i", root+"/objects.img").split(":"))
            if other_dev != dev or other == inode:
                raise RuntimeError("object owners must use distinct images on the same filesystem")
        self.placement = {"filesystem_device": dev, "primary_inode": inode, "second_inode": other}

    def start(self, volume):
        super().start(volume)
        if self.args.mixed_only:
            memory, swap, quota, period = map(int, self.docker(
                "exec", self.server, "cat", "/sys/fs/cgroup/memory.max",
                "/sys/fs/cgroup/memory.swap.max", "/sys/fs/cgroup/cpu.max").split())
            if (memory, swap, quota) != (256 << 20, 0, 4 * period):
                raise RuntimeError("mixed object-owner cgroup limits differ")
            self.placement.update(memory_max=memory, swap_max=swap, cpu_quota=quota, cpu_period=period,
                                  pool_image_bytes=self.pool_image_bytes)

    def metrics(self):
        metrics = super().metrics()
        embedded = metrics.get("object_stores", {})
        coordination = metrics["coordination"]
        primary_limit = coordination["memory"]["limit_bytes"]
        if self.embedded:
            if (set(embedded) != {"1"} or primary_limit != 16 << 20
                    or embedded["1"]["memory_limit_bytes"] != 16 << 20):
                raise RuntimeError("expected two independent 16 MiB object owner Stores")
        elif embedded or primary_limit != 32 << 20:
            raise RuntimeError("expected one 32 MiB Store")
        if self.args.mixed_only:
            node = coordination["node"]
            if (node["max_requests"], node["max_bytes"]) != (4, 32 << 20):
                raise RuntimeError("mixed object-owner node limits differ")
            if metrics.get("s3_journal_lanes"):
                raise RuntimeError("mixed object-owner comparison requires ordinary COW S3")
        return metrics


if __name__ == "__main__":
    lab.Lab = ObjectOwnersLab
    lab.main()
