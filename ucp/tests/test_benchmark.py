import unittest

from ucp.benchmark import Recorder, measure
from ucp.engine import run


class BenchmarkTests(unittest.TestCase):
    def test_no_loss_delivers_everything_once(self):
        rows = run(measure(0, 'simulator', 50, 0.002))
        self.assertEqual([r.protocol for r in rows], ['UDP', 'UCP (2 s timeout)', 'UCP (0.5 s timeout)', 'TCP'])
        for row in rows:
            self.assertEqual((row.delivered, row.confirmed, row.duplicates), (50, 50, 0), row.protocol)

    def test_simulated_loss_hurts_udp_and_skips_tcp(self):
        rows = {r.protocol: r for r in run(measure(20, 'simulator', 200, 0.001))}
        self.assertNotIn('TCP', rows)
        self.assertLess(rows['UDP'].delivered_percent, 90)
        self.assertGreater(rows['UCP (0.5 s timeout)'].delivered_percent, 95)

    def test_percentiles(self):
        recorder = Recorder()
        recorder.latencies = [i / 1000 for i in range(100, 0, -1)]
        row = recorder.row('x', 0, 'simulator', 100)
        self.assertEqual((row.latency_median_ms, row.latency_p95_ms, row.latency_p99_ms, row.latency_max_ms),
                         (50, 95, 99, 100))
