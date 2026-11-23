import os
from pathlib import Path
import tempfile
import unittest

from merge import join
from observe import disk_counters, disk_for_data_path


class ObserverTests(unittest.TestCase):
    def test_data_mount_partition_resolves_to_the_disk_with_flush_counters(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            data = root / "pool.img"
            data.touch()
            device = data.stat().st_dev
            disk = root / "vda"
            partition = disk / "vda1"
            partition.mkdir(parents=True)
            (partition / "partition").write_text("1")
            (root / f"{os.major(device)}:{os.minor(device)}").symlink_to(partition)
            (disk / "stat").write_text("2 0 8 0 3 0 16 0 0 9 10 0 0 0 0 4 5\n")
            selected = disk_for_data_path(data, root)
            self.assertEqual(selected, disk.resolve())
            counters = disk_counters(selected)
            self.assertEqual((counters["write_bytes"], counters["flush_ops"]), (8192, 4))

    def test_absent_guest_disk_is_not_zero_io(self):
        samples = [
            dict(wall_ns=ns, process={"VmRSS": 8}, block_io={})
            for ns in (100, 200)
        ]
        row, = join([dict(started_unix_ns=100, ended_unix_ns=200)], samples, "253:0")
        self.assertIsNone(row["server"]["guest_data_disk_iops"])
        self.assertIsNone(row["server"]["guest_flush_ops_per_second"])
