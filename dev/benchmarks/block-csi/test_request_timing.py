import tempfile
import unittest
from pathlib import Path

from request_timing import analyze


POOL = "de" * 16
TRACE = f"""worker: gamja_block_owner_rpc: cookie=9 span=0 pool={POOL} shard=1 epoch=2 op=31 offset=0 bytes=4096 owner_request=1 started_ns=1000 elapsed_ns=400 error=0
worker: gamja_block_request: cookie=9 dev=251:0 offset=0 bytes=4096 op=1 lanes=1 queue_ns=10 schedule_ns=20 execute_ns=420 completion_ns=30 elapsed_ns=480 error=0
"""


class RequestTimingTest(unittest.TestCase):
    def analyze(self, rows):
        with tempfile.TemporaryDirectory() as d:
            trace = Path(d) / "trace"
            log = Path(d) / "owner"
            trace.write_text(TRACE)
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


if __name__ == "__main__":
    unittest.main()
