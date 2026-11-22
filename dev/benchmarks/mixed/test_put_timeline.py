import json
from pathlib import Path
import tempfile
import unittest

from put_timeline import UNKNOWN_DOMAIN, durable_queue_wait, kernel_evidence, kernel_intervals, overlap


class PutTimelineTests(unittest.TestCase):
    def test_clips_and_merges_intersecting_grants(self):
        self.assertEqual(overlap((10, 30), [(27, 35), (1, 11), (12, 20), (14, 22)]), 14)

    def test_counts_overlapping_queue_holders_once(self):
        first = dict(granted_ns=5, done_ns=18, phase="proof", op="durable_write", request=1, **{"class": "block"})
        second = dict(first, granted_ns=14, done_ns=22, request=2, **{"class": "nfs"})
        observed = durable_queue_wait({"ready_ns": 10, "granted_ns": 30}, [first, second])
        self.assertEqual(observed["observed_durable_overlap_ns"], {"block": 8, "nfs": 8})
        self.assertEqual(observed["observed_durable_busy_ns"], 12)

    def test_drops_ambiguous_flushes_and_links_ext4_and_jbd2(self):
        events = [
            ("000000", "ext4_sync_file_enter: dev 253,17 ino 3 parent 2 datasync 1"),
            ("000001", "jbd2_start_commit: dev 253,17 transaction 7 sync 1"),
            ("000002", "block_rq_issue: 253,16 FF 0 () 0 + 0 [worker]"),
            ("000003", "block_rq_complete: 253,16 FF () 18446744073709551615 + 0 [0]"),
            ("000004", "block_rq_issue: 253,16 FF 0 () 0 + 0 [worker]"),
            ("000005", "block_rq_issue: 253,16 FF 0 () 0 + 0 [worker]"),
            ("000006", "block_rq_complete: 253,16 FF () 18446744073709551615 + 0 [0]"),
            ("000007", "block_rq_complete: 253,16 FF () 18446744073709551615 + 0 [0]"),
            ("000008", "jbd2_end_commit: dev 253,17 transaction 7 sync 1 head 7"),
            ("000009", "ext4_sync_file_exit: dev 253,17 ino 3 ret 0"),
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "block-scheduler.log"
            path.write_text("".join(f"worker-7 [000] ..... 1.{offset}: {event}\n"
                                    for offset, event in events))
            path.with_suffix(".stats.json").write_text(json.dumps({
                "cpu0": "overrun: 0\ncommit overrun: 0\ndropped events: 0\n",
            }))
            kernel = kernel_intervals(path)
        phase = dict(dev=(253 << 8) | 17, domain=(253 << 32) | 16, inode=3, tid=7,
                     guest_start_ns=1000000000, guest_end_ns=1000009000)
        self.assertEqual(kernel_evidence(phase, kernel), {
            "observed_guest_jbd2_overlap_ns": 7000,
            "observed_guest_flush_overlap_ns": 1000,
            "ext4_sync_count": 1,
            "before_ext4_sync_ns": 0,
            "ext4_sync_ns": 9000,
        })
        self.assertEqual(kernel_evidence(dict(phase, tid=6), kernel)["ext4_sync_count"], 0)
        self.assertEqual(kernel_evidence(dict(phase, dev=(253 << 8) | 19), kernel)["ext4_sync_count"], 0)
        self.assertEqual(kernel_evidence(dict(phase, domain=(253 << 32) | 18), kernel)
                         ["observed_guest_flush_overlap_ns"], 0)
        unknown = kernel_evidence(dict(phase, dev=0, domain=UNKNOWN_DOMAIN, tid=0), kernel)
        self.assertEqual(unknown, {})
