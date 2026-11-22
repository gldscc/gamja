import json
from pathlib import Path
import tempfile
import unittest

from commit_timeline import classify, files_checkpoint_holds, files_witness_admission, nfs_delay_tail, nfs_write_timeline, preceding


class CommitTimelineTests(unittest.TestCase):
    def test_nfs_write_joins_unique_xid_and_discounts_other_queues(self):
        attempt = dict(operation="WRITE", xid=20, status=0, rtt_ns=90)
        wire = {"attempts": [attempt, dict(attempt, xid=21), dict(attempt, xid=21, operation="READ")]}
        nfs = dict(pid=1, id=7, xid=20, total_us=1, **{"class": "nfs"})
        owners = [nfs, nfs, dict(nfs, id=8, xid=21)]
        grant = dict(pid=1, domain=3, request=7, ready_ns=20, granted_ns=30, done_ns=45,
                     guest_start_ns=0, guest_end_ns=0, phase="durable", op="flush", **{"class": "nfs"})
        block = dict(grant, request=8, ready_ns=5, granted_ns=10, done_ns=26, **{"class": "block"})
        result = nfs_write_timeline(wire, owners, [grant, block, dict(block, domain=4)], {}, ({}, {}, {}, (None, None)))
        self.assertEqual((result["writes"], result["joined"], result["ambiguous_xids"]), (2, 1, 1))
        first, second = result["slowest"]
        self.assertNotIn("owner", second)
        measured, = first["device_grants"]
        self.assertEqual((measured["queue_ns"], measured["service_ns"]), (10, 15))
        self.assertEqual(measured["observed_durable_overlap_ns"], {"block": 6})

    def test_clips_prior_leases_to_wait_interval(self):
        waiting = {"queued_ns": 20, "granted_ns": 50, "released_ns": 60}
        previous = {"granted_ns": 10, "released_ns": 30}
        interleaved = {"granted_ns": 34, "released_ns": 48}
        self.assertEqual(preceding(waiting, [previous, interleaved, waiting]),
                         [(previous, 10), (interleaved, 14)])

    def test_checkpoint_marker_must_match_holder_and_process(self):
        holder = {"class": "control", "pid": 4, "granted_ns": 30, "released_ns": 80}
        mark = {"ok": 1, "pid": 4, "writer_ns": 32, "commit_ns": 49, "done_ns": 83}
        self.assertEqual(classify(holder, [mark]), "object_checkpoint")
        self.assertEqual(classify(holder, [dict(mark, pid=8)]), "control")
        self.assertEqual(classify(holder, [dict(mark, writer_ns=29)]), "control")


    def test_witness_distinguishes_inflight_from_later_grants(self):
        def operation(ready, grant, done, **extra):
            defaults = dict(pid=1, domain=2, ok=1, phase="proof",
                            op="durable_write", **{"class": "s3"})
            return {**defaults, "ready_ns": ready, "granted_ns": grant, "done_ns": done, **extra}

        summary = files_witness_admission([
            operation(1, 3, 12),
            operation(5, 12, 17),
            operation(11, 17, 20),
            operation(10, 20, 25, phase="files_checkpoint", commit_stage="Some(WitnessB)"),
            operation(11, 13, 19, **{"domain": 3}),
        ])
        self.assertEqual(summary["count"], 1)
        self.assertEqual(summary["active_at_ready_ns"], 2)
        self.assertEqual(summary["admitted_during_wait_ns"], 8)
        self.assertEqual(summary["other_grants"], 2)
        self.assertEqual(summary["newer_grants"], 1)


    def test_files_payload_flush_cannot_be_assigned_to_overlapping_stores(self):
        checkpoint = dict(pid=1, pool="first", stage_at=12, released_at=31, edits=4)
        hold = dict(pid=1, store="first", granted_ns=10, released_ns=30, **{"class": "control"})
        barrier = dict(pid=1, phase="files_checkpoint", commit_stage="Some(PayloadFlush)",
                       op="flush", ready_ns=18)
        joined = files_checkpoint_holds([checkpoint], [hold], [barrier])
        self.assertEqual(joined["4"]["stage_to_payload_flush_ns"]["p50"], 6)
        self.assertEqual(joined["4"]["writer_hold_ns"]["p50"], 20)
        self.assertEqual(files_checkpoint_holds(
            [checkpoint], [hold, dict(hold, store="second")], [barrier]), {})

    def test_nfs_delay_links_the_retry_task_and_the_original_backend_xid(self):
        with tempfile.TemporaryDirectory() as temporary:
            folder = Path(temporary)
            (folder / "nfs-write-tail.json").write_text(json.dumps({
                "start_monotonic_ns": 1_000_000_000, "end_monotonic_ns": 1_110_000_000,
            }))
            (folder / "client-kernel.log").write_text(
                "worker-4 [001] ..... 1.001000: xprt_transmit: task:1b@01 xid=0x20 status=0\n"
                "worker-4 [001] ..... 1.002000: nfs4_xdr_status: task:1b@01 xid=0x20 error=-10008 (DELAY) operation=38\n"
                "worker-4 [001] ..... 1.103000: xprt_transmit: task:2a@01 xid=0x21 status=0\n"
                "worker-4 [001] ..... 1.104000: xprt_transmit: task:1b@01 xid=0x22 status=0\n"
            )
            (folder / "requests.log").write_text(
                "nfs_backend_delay id=13 xid=32 op=write_journal reason=journal_slots wall_ns=99\n"
            )
            chain, = nfs_delay_tail(folder)["delay_chains"]
            self.assertEqual(chain["retry_gap_ns"], 102_000_000)
            self.assertEqual(chain["retry_xid"], 34)
            self.assertEqual(chain["backend_refusals"][0]["reason"], "journal_slots")
