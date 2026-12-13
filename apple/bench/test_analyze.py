import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

if __package__:
    from . import analyze
else:
    import analyze


def sample(t, pid=1, **fields):
    flow = dict.fromkeys(analyze.FLOW_COUNTERS + analyze.FLOW_PEAKS, 0)
    flow.update(fields)
    return {"t": t, "pid": pid, "process": {}, "kernel": {"packet_flow": flow}}


class PacketFlowTests(unittest.TestCase):
    def test_step(self):
        # 窗口外只取最近的两端。队列早就到过峰值，暂停跨过步骤起点。
        stats = [
            sample(0),
            sample(1000, inputs=3, input_packets=10, writes=4, write_packets=9,
                   pauses=1, paused_ms=5, invalid=1, queue_peak_packets=200, queue_peak_bytes=400000),
            sample(2000, inputs=4, input_packets=11, writes=5, write_packets=11,
                   pauses=1, paused_ms=8, invalid=1, queue_peak_packets=200, queue_peak_bytes=410000),
            sample(3000, inputs=7, input_packets=20, writes=6, write_packets=18,
                   pauses=3, paused_ms=12, invalid=2, write_failures=3,
                   queue_peak_packets=200, queue_peak_bytes=410000),
            sample(4000, pid=2),
        ]
        usage = analyze.summarize(stats, 1200, 2700)
        self.assertEqual(usage["packet_flow"], dict(
            inputs=4, input_packets=10, writes=2, write_packets=9,
            input_packets_per_batch=2.5, write_packets_per_batch=4.5,
            pauses=2, paused_ms=7, invalid=1, write_failures=3,
            queue_peak_packets=200, queue_peak_bytes=410000,
        ))

    def test_idle_and_missing(self):
        stats = [sample(0), sample(1000)]
        for s in stats:
            s["reader"] = "readPacketObjects"
        usage = analyze.summarize(stats, 0, 1000)
        self.assertEqual(usage["reader"], "readPacketObjects")
        flow = usage["packet_flow"]
        self.assertEqual(flow["pauses"], 0)
        self.assertIsNone(flow["input_packets_per_batch"])
        self.assertIsNone(flow["write_packets_per_batch"])
        del stats[0]["kernel"]["packet_flow"]["invalid"]
        self.assertIsNone(analyze.summarize(stats, 0, 1000)["packet_flow"]["invalid"])
        for s in stats:
            del s["kernel"]["packet_flow"]
        self.assertIsNone(analyze.summarize(stats, 0, 1000)["packet_flow"])

    def test_restart(self):
        stats = [sample(0, inputs=5), sample(1000), sample(2000, inputs=10)]
        self.assertIsNone(analyze.summarize(stats, 0, 2000)["packet_flow"])
        stats[-1]["pid"] = 2
        self.assertIsNone(analyze.summarize(stats, 0, 2000))
        self.assertIsNone(analyze.summarize(stats, 0, 0))

    def test_appended_runs(self):
        stats = [sample(0, pid=7), sample(900), sample(2000)]
        self.assertEqual(analyze.plan_samples(stats, 1000), stats[1:])
        self.assertEqual(analyze.plan_samples(stats, 8000), [])
        stats[1]["kernel"]["uptime_ms"] = 850
        stats[2]["kernel"]["uptime_ms"] = 100
        self.assertIsNone(analyze.summarize(stats, 1000, 1800))
        stats[2]["kernel"]["uptime_ms"] = 1950
        stats[2]["reader"] = "readPackets"
        self.assertIsNone(analyze.summarize(stats, 1000, 1800))

    def test_cli(self):
        events = [
            {"event": "plan", "t": 10},
            {"event": "start", "step": "download", "t": 20},
            {"event": "end", "step": "download", "t": 950, "bytes": 2048},
            {"event": "done", "t": 1100},
        ]
        stats = [sample(0), sample(1000, inputs=2, input_packets=8, pauses=1, paused_ms=4)]
        with tempfile.TemporaryDirectory() as tmp:
            for name, rows in [("bench-events", events), ("stats", stats)]:
                (Path(tmp) / (name + ".jsonl")).write_text("\n".join(map(json.dumps, rows)))
            command = [sys.executable, analyze.__file__, tmp]
            text = subprocess.check_output(command, text=True)
            self.assertIn("4.00 包/批", text)
            self.assertIn("暂停 1 次/4 ms", text)
            report = json.loads(subprocess.check_output(command + ["--json"]))
            flow = report["steps"][0]["usage"]["packet_flow"]
            self.assertEqual(flow["input_packets_per_batch"], 4)
            self.assertIsNone(flow["write_packets_per_batch"])


if __name__ == "__main__":
    unittest.main()
