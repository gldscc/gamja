import unittest

from stalls import host_cpu_during


class HostTimeAttributionTests(unittest.TestCase):
    def test_uses_complete_observations_inside_every_clock_alignment(self):
        def sample(start, end, cpu):
            return dict(monotonic_ns=start, end_monotonic_ns=end, vm_cpu_ns={"server": cpu})

        observations = [sample(100, 101, 0), sample(110, 111, 1), sample(120, 121, 4),
                        sample(130, 131, 4), sample(140, 141, 4), sample(150, 151, 6)]
        result = host_cpu_during(observations, {"monotonic_ns": [10, 13]}, 114, 154)
        self.assertEqual(result, dict(samples=4, usable_intervals=3, process_cpu_ns=3,
                                      covered_ns=27, longest_flat_cpu_span_ns=19))

    def test_missing_accounting_breaks_a_flat_span(self):
        observations = [
            dict(monotonic_ns=start, end_monotonic_ns=start + 1, vm_cpu_ns=cpu)
            for start, cpu in ((0, {"server": 5}), (10, {}), (20, {"server": 5}), (30, {"server": 5}))
        ]
        result = host_cpu_during(observations, {"monotonic_ns": [0, 0]}, 0, 40)
        self.assertEqual(result["usable_intervals"], 1)
        self.assertEqual(result["covered_ns"], 9)
        self.assertEqual(result["longest_flat_cpu_span_ns"], 9)
