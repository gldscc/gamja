import tempfile
import unittest
from pathlib import Path

from request_timing import analyze


POOL = "de" * 16
TRACE = f"""worker: gamja_block_owner_rpc: cookie=9 span=0 pool={POOL} shard=1 epoch=2 op=31 offset=0 bytes=4096 owner_request=1 started_ns=1000 elapsed_ns=400 error=0
worker: gamja_block_request: cookie=9 dev=251:0 offset=0 bytes=4096 op=1 lanes=1 queue_ns=10 schedule_ns=20 execute_ns=420 completion_ns=30 elapsed_ns=480 error=0
"""


class RequestTimingTest(unittest.TestCase):
    def analyze(self, rows, events=TRACE):
        with tempfile.TemporaryDirectory() as d:
            trace = Path(d) / "trace"
            log = Path(d) / "owner"
            trace.write_text(events)
            log.write_text(rows)
            return analyze(trace, {POOL: log}, (7000, 7002))

    def test_old_identity_outside_rpc_interval_cannot_match(self):
        report = self.analyze("io_request class=block pid=1 id=1 wall_ns=200 total_us=3\n")
        self.assertEqual(report["missing_owner_requests"], 1)

    def test_unique_in_window_matches_and_two_distinct_records_do_not(self):
        first = "io_request class=block pid=1 id=1 wall_ns=8010 total_us=3\n"
        second = "io_request class=block pid=1 id=1 wall_ns=8310 total_us=4\n"
        self.assertEqual(self.analyze(first + first)["matched_owner_requests"], 1)
        self.assertEqual(self.analyze(first + second)["ambiguous_owner_requests"], 1)

    def test_observed_overlap_excludes_end_start_ties_and_groups_by_wire_op(self):
        rpc, request = TRACE.splitlines(keepends=True)
        adjacent = TRACE + rpc.replace("cookie=9", "cookie=10").replace("started_ns=1000", "started_ns=1400")
        self.assertEqual(self.analyze("", adjacent)["observed_route_overlap"][0]["observed_peak_inflight"], 1)
        events = (adjacent
                  + rpc.replace("cookie=9", "cookie=11").replace("started_ns=1000", "started_ns=1500")
                  + rpc.replace("cookie=9", "cookie=12").replace("op=31", "op=33")
                  + request.replace("cookie=9", "cookie=11").replace("queue_ns=10", "queue_ns=90"))
        report = self.analyze("", events)
        writes, flushes = report["observed_route_overlap"]
        self.assertEqual((writes["wire_op"], writes["captured_rpcs"], writes["observed_peak_inflight"]), (31, 3, 2))
        self.assertEqual((flushes["wire_op"], flushes["observed_peak_inflight"]), (33, 1))
        self.assertEqual(report["captured_kernel_stage_p99_by_op"][1], dict(
            captured_requests=2, queue_ns=90, schedule_ns=20, execute_ns=420, completion_ns=30))


if __name__ == "__main__":
    unittest.main()
