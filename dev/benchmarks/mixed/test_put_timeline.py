import json
from pathlib import Path
import tempfile
import unittest

from put_timeline import (UNKNOWN_DOMAIN, analyze, checkpoint_writer_intervals, durable_queue_wait,
                          kernel_capture, kernel_evidence, overlap, request_checkpoint_overlap)


class PutTimelineTests(unittest.TestCase):
    def test_analyzes_captured_put_and_checkpoint_logs_together(self):
        with tempfile.TemporaryDirectory() as temp:
            cell = Path(temp)
            (cell/"files.jsonl").write_text(json.dumps(
                dict(kind="s3_put", result="ok", server_request=7, ns=3000)) + "\n")
            (cell/"requests.log").write_text(
                "io_request pid=1 id=7 class=s3 op=put mono_start_ns=1000 total_us=3 body_ready_us=1\n")
            (cell/"s3-put.log").write_text("s3_wire receive request=7 receive_body_us=1\n")
            (cell/"s3-checkpoints.log").write_text(
                "s3_checkpoint_probe pid=1 store=primary writer_ns=1500 commit_ns=2800 done_ns=4000\n")
            (cell/"commit-writers.log").write_text(
                "commit_writer pid=1 class=control store=primary granted_ns=1400 released_ns=3200\n"
                "commit_writer pid=1 class=control store=other granted_ns=1300 released_ns=3500\n")
            (cell/"journal-phases.log").touch()
            result = analyze(cell)
        self.assertEqual(result["matched_s3_checkpoint_writer_intervals"], 1)
        self.assertEqual(result["slowest_joined"][0]["s3_checkpoint_writer_overlap_ns"]["request_ns"], 1800)

    def test_matches_one_control_lease_and_splits_at_body_ready(self):
        probe = dict(pid=1, writer_ns=1500, commit_ns=2800, done_ns=4500)
        lease = dict(pid=1, granted_ns=1450, released_ns=3100, **{"class": "control"})
        matched = checkpoint_writer_intervals([probe], [lease, dict(lease, pid=2)])
        owner = dict(mono_start_ns=1000, total_us=4, body_ready_us=1)
        self.assertEqual(request_checkpoint_overlap(owner, matched[1]), {
            "request_ns": 1650, "before_body_ready_ns": 550, "after_body_ready_ns": 1100})
        self.assertFalse(checkpoint_writer_intervals([probe], [lease, dict(lease, released_ns=4000)]))
        self.assertFalse(checkpoint_writer_intervals(
            [dict(probe, store="primary", ok=0)], [dict(lease, store="primary")]))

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
            path = Path(directory) / "proof-kernel.log"
            path.write_text("".join(f"worker-7 [000] ..... 1.{offset}: {event}\n"
                                    for offset, event in events))
            path.with_suffix(".stats.json").write_text(json.dumps({
                "cpu0": "overrun: 0\ncommit overrun: 0\ndropped events: 0\n",
            }))
            kernel = kernel_capture(Path(directory))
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
        holder = dict(phase, granted_ns=100, done_ns=9100, phase="files_checkpoint",
                      op="flush", request=0, **{"class": "control"})
        waiting = {"ready_ns": 300, "granted_ns": 9200}
        evidence = durable_queue_wait(waiting, [holder], kernel)["largest_durable_holders"][0]
        self.assertEqual(evidence["overlap_ns"], 8800)
        self.assertEqual(evidence["kernel"], kernel_evidence(phase, kernel))
        uncovered = dict(holder, guest_end_ns=1000010000)
        self.assertNotIn("kernel", durable_queue_wait(waiting, [uncovered], kernel)["largest_durable_holders"][0])
