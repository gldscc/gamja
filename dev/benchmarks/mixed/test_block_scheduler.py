import unittest

from block_scheduler import durations, retained_window, timeline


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
