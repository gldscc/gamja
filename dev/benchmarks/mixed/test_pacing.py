import json
from pathlib import Path
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import lab
import run


class Clock:
    def __init__(self, now=0):
        self.now = now

    def read(self):
        return self.now

    def sleep(self, seconds):
        self.now += round(seconds * 1_000_000_000)


class PacingTests(unittest.TestCase):
    def test_staggered_workers_share_exact_offered_count_and_distinct_ticks(self):
        phases = []
        for worker in range(4):
            count, slots = run.paced_slots(0, 24_000_000_000, 4, 135, worker)
            phases.extend(slots)
            self.assertEqual(count, 810)
        ordered = sorted(phases, key=lambda slot: slot[1])
        self.assertEqual([slot[1] for slot in ordered], list(range(3240)))
        self.assertTrue(all(a[3] == b[2] for a, b in zip(ordered, ordered[1:])))

    def test_expiry_does_not_launch_missed_slots_or_catch_up(self):
        _, slots = run.paced_slots(0, 10_000_000, 2, 1000, 0)
        clock = Clock(3_000_000)
        schedule = run.wait_for_slots(slots, 10_000_000, clock.read, clock.sleep)
        self.assertEqual(next(schedule), (2, 4, 4_000_000, 5_000_000, 4_000_000))
        clock.now = 7_500_000  # Tick 6 expired while the request was running.
        self.assertEqual(next(schedule), (4, 8, 8_000_000, 9_000_000, 8_000_000))
        self.assertEqual(list(schedule), [])

    def test_new_modes_are_explicit_and_block_only_config_is_legacy(self):
        self.assertEqual(lab.fixed_offered_rates(SimpleNamespace(block_offered_rate=150)), {})
        read_rates = lab.fixed_offered_rates(
            SimpleNamespace(block_offered_rate=150, mixed_reads_only=True))
        self.assertEqual(read_rates, dict(block_read=150, block_write_flush=150))
        self.assertLessEqual(read_rates.keys(), run.PACED_OPERATIONS)
        modes = lab.fixed_offered_rates(SimpleNamespace(
            block_offered_rate=240, s3_offered_rate=135,
            nfs_read_offered_rate=180, nfs_write_offered_rate=95))
        self.assertEqual(modes, dict(block_write_flush=240, s3_put=135, s3_get=135,
                                     nfs_read=180, nfs_write_flush=95))
        clock = Clock()
        with patch.object(run.time, "monotonic_ns", clock.read), patch.object(run.time, "sleep", clock.sleep):
            count = run.block_slot_count(0, 1_000_000_000, 2, 150)
            first = list(run.paced_block_slots(0, 1_000_000_000, 2, 150, count))
            clock.now = 0
            second = list(run.paced_block_slots(0, 1_000_000_000, 2, 150, count))
        self.assertEqual(count, 75)
        self.assertEqual(first, second)

    def test_role_report_distinguishes_logical_launches_and_late_completion(self):
        def source(_config, _name, worker, read=False):
            kind = "s3_get" if read else "s3_put"
            sequence = yield kind, None
            while True:
                time.sleep(.016)
                sequence = yield kind, {"kind": kind, "now_ns": time.time_ns(),
                                        "ns": 16_000_000, "bytes": 1, "result": "ok",
                                        "worker": worker, "sequence": sequence}

        cfg = {"s3_workers": 2, "offered_rates": {"s3_put": 200}}
        with tempfile.TemporaryDirectory() as tmp, patch.object(run, "s3_worker", source):
            directory = Path(tmp)
            (directory / "go").touch()
            run.run(cfg, "files", "mixed", directory, {"s3"}, .095)
            report = json.loads((directory / "files.json").read_text())
            rows = [json.loads(line) for line in (directory / "files.jsonl").read_text().splitlines()]
        pace = report["pacing"]["s3_put"]
        self.assertEqual(pace["planned"], 19)
        self.assertEqual(pace["attempted"], len(rows))
        self.assertEqual(pace["missed"] + pace["attempted"], 19)
        self.assertGreater(pace["missed"], 0)
        self.assertEqual(len({row["offered_slot"] for row in rows}), len(rows))
        for row in rows:
            self.assertEqual(row["offered_slot"], row["worker"] + 2 * row["sequence"])
        self.assertLess(pace["last_launch_offset_ns"], 95_000_000)
        self.assertAlmostEqual(report["metrics"]["s3_put"]["attempt_ops_s"], len(rows) / .095)
        self.assertAlmostEqual(report["pacing_window_seconds"], .095)

    def test_deadline_keeps_started_attempt_result_without_launching_another(self):
        clock = Clock()

        def source(*_args):
            yield "s3_put", None
            clock.now += 16_000_000
            yield "s3_put", {"kind": "s3_put", "now_ns": 0, "ns": 16_000_000,
                             "bytes": 1, "result": "ok"}
            self.fail("a second attempt started after the deadline")

        cfg = {"s3_workers": 1, "offered_rates": {"s3_put": 200}}
        with tempfile.TemporaryDirectory() as tmp, patch.object(run, "s3_worker", source), \
                patch.object(run.time, "monotonic_ns", clock.read):
            directory = Path(tmp)
            (directory / "go").touch()
            run.run(cfg, "files", "mixed", directory, {"s3"}, .010)
            report = json.loads((directory / "files.json").read_text())
        pace = report["pacing"]["s3_put"]
        self.assertEqual((pace["planned"], pace["attempted"], pace["missed"]), (2, 1, 1))
        self.assertEqual(pace["completed_after_deadline"], 1)
        self.assertEqual(pace["max_completion_overrun_ns"], 6_000_000)
        self.assertEqual(report["metrics"]["s3_put"]["ok"], 1)


if __name__ == "__main__":
    unittest.main()
