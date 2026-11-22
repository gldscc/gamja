import json
from pathlib import Path
import tempfile
import unittest

from block_scheduler import durations, retained_window, timeline
from ublk_timeline import analyze as analyze_ublk


class SchedulerTests(unittest.TestCase):
    def test_partitions_sleep_wake_run_and_preemption(self):
        lines = [
            " 1.000000: sched_switch: prev_pid=7 prev_state=S ==> next_pid=8",
            " 1.000020: sched_wakeup: comm=gamja-rpc pid=7 prio=120",
            " 1.000030: sched_switch: prev_pid=8 prev_state=R+ ==> next_pid=7",
            " 1.000040: sched_switch: prev_pid=7 prev_state=R+ ==> next_pid=8",
            " 1.000050: sched_switch: prev_pid=8 prev_state=R+ ==> next_pid=7",
            " 1.000060: sched_switch: prev_pid=7 prev_state=S ==> next_pid=8",
        ]
        states, capture = timeline(lines, {7})
        self.assertEqual(durations(states[7], 1000005000, 1000055000, capture),
                         dict(sleeping=15000, runnable=20000, running=15000, unknown=0))

    def test_truncated_or_dropped_ring_has_unknown_intervals(self):
        stats = {"cpu1": "overrun: 43\ncommit overrun: 0\ndropped events: 0\noldest event ts: 1.000001"}
        capture = retained_window((1000000000, 1000200000), stats)
        self.assertEqual(capture[0], 1000001000)
        self.assertEqual(durations([], 1000000000, 1000002000, capture)["unknown"], 2000)
        stats["cpu1"] = stats["cpu1"].replace("dropped events: 0", "dropped events: 1")
        self.assertEqual(retained_window(capture, stats), (None, None))

    def test_ublk_join_uses_kernel_geometry_and_the_routed_owner_id(self):
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory)
            (folder/"kernel-device-traced").write_text("259 1\n")
            (folder/"kernel-tail.log.stats").write_text(
                "cpu0\noverrun: 0\ncommit overrun: 0\ndropped events: 0\n"
            )
            (folder/"kernel-tail.log").write_text(
                "blk-4 [000] ..... 1.000000: block_bio_queue: 253,16 W 8 + 8 [blk]\n"
                "blk-4 [000] ..... 1.000002: block_bio_queue: 259,1 W 8 + 8 [blk]\n"
                "blk-4 [000] ..... 1.000100: block_rq_issue: 259,1 W () 8 + 8 [blk]\n"
                "blk-4 [000] ..... 1.000301: block_rq_complete: 259,1 W () 8 + 8 [0]\n"
                "blk-4 [000] ..... 1.000501: block_bio_queue: 253,16 W 8 + 8 [blk]\n"
            )
            attempt = dict(slot=4, offset=4096, start_ns=1_000_001_000, end_ns=1_000_400_000, status=0)
            (folder/"sync-trace.jsonl").write_text(
                json.dumps(attempt) + "\n" + json.dumps({"requested_bytes":4096}) + "\n"
            )
            (folder/"worker-trace.log").write_text(
                "io_request id=18 op=write status=0 ublk_sector=8 ublk_sectors=8 ublk_callback_ns=1000105000 "
                "first_owner_shard=7 first_owner_id=31 owner_rpc_us=64\n"
            )
            (folder/"owner-trace-7.log").write_text(
                "io_request id=31 status=200 total_us=53 storage_queue_us=2 storage_us=40 "
                "commit_queue_us=3 device_us=20\n"
            )
            result = analyze_ublk(folder)
            self.assertEqual(result["matched"], 1)
            self.assertEqual(result["slowest"][0]["owner"]["id"], 31)
            self.assertEqual(result["timings"]["bio_to_issue_ns"]["p99"], 98_000)
            self.assertEqual(result["timings"]["issue_to_callback_ns"]["p99"], 5_000)
