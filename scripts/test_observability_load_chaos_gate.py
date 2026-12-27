#!/usr/bin/env python3
"""Pure-stdlib offline unit tests for OBS-006 Load & Chaos Observability Gate."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

SCRIPT_PATH = Path(__file__).resolve().parent / "run-observability-load-chaos-gate.py"
SPEC = importlib.util.spec_from_file_location("obs_gate", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
obs_gate = importlib.util.module_from_spec(SPEC)
sys.modules["obs_gate"] = obs_gate
SPEC.loader.exec_module(obs_gate)


class TestObservabilityLoadChaosGate(unittest.TestCase):
    def test_percentile_calculations(self) -> None:
        self.assertEqual(obs_gate.percentile([], 95), 0.0)
        self.assertEqual(obs_gate.percentile([42.0], 99), 42.0)
        sample = [10.0, 20.0, 30.0, 40.0, 50.0]
        self.assertEqual(obs_gate.percentile(sample, 50), 30.0)
        self.assertAlmostEqual(obs_gate.percentile(sample, 95), 48.0)
        self.assertAlmostEqual(obs_gate.percentile(sample, 99), 49.6)

    def test_evaluate_load_slis_pass_and_fail(self) -> None:
        ok, metrics = obs_gate.evaluate_load_slis(
            latencies_ms=[10.0, 20.0, 50.0, 120.0],
            status_codes=[200, 200, 401, 401],
            max_p99_ms=500.0,
            max_5xx_ratio=0.01,
        )
        self.assertTrue(ok)
        self.assertEqual(metrics["count_5xx"], 0)
        self.assertEqual(metrics["error_5xx_ratio"], 0.0)

        bad_latency, _ = obs_gate.evaluate_load_slis(
            latencies_ms=[10.0, 900.0],
            status_codes=[200, 200],
            max_p99_ms=500.0,
        )
        self.assertFalse(bad_latency)

        bad_5xx, metrics_5xx = obs_gate.evaluate_load_slis(
            latencies_ms=[10.0, 20.0, 30.0, 40.0],
            status_codes=[200, 200, 503, 200],
            max_5xx_ratio=0.01,
        )
        self.assertFalse(bad_5xx)
        self.assertEqual(metrics_5xx["count_5xx"], 1)

        bad_conn, metrics_conn = obs_gate.evaluate_load_slis(
            latencies_ms=[10.0, 0.0],
            status_codes=[200, 0],
        )
        self.assertFalse(bad_conn)
        self.assertEqual(metrics_conn["count_conn_errors"], 1)

    def test_scan_for_canaries(self) -> None:
        clean = obs_gate.scan_for_canaries(
            {"metrics:gateway": "http_requests_total 10", "loki": '{"msg":"ok"}'},
            ["secret-canary"],
        )
        self.assertEqual(clean, [])

        leaked = obs_gate.scan_for_canaries(
            {"metrics:gateway": "ok", "clickhouse": "row contains secret-canary here"},
            ["secret-canary"],
        )
        self.assertEqual(leaked, [{"store": "clickhouse", "canary": "secret-canary"}])

    def test_evaluate_alert_sla(self) -> None:
        self.assertTrue(obs_gate.evaluate_alert_sla(0.0, 25.0))
        self.assertTrue(obs_gate.evaluate_alert_sla(18.5, 25.0))
        self.assertFalse(obs_gate.evaluate_alert_sla(25.1, 25.0))
        self.assertFalse(obs_gate.evaluate_alert_sla(None, 25.0))
        self.assertFalse(obs_gate.evaluate_alert_sla(-1.0, 25.0))

    def test_render_markdown_report(self) -> None:
        md = obs_gate.render_markdown_report(
            {
                "generated_at": "2026-12-27T09:00:00+00:00",
                "passed": True,
                "skip_chaos": False,
                "scenarios_passed": 6,
                "scenarios_total": 6,
                "slis": {"load_p99_ms": 145.2, "attack_time_to_fire_sec": 8.4},
                "scenarios": [
                    {"id": "S1", "name": "Baseline", "passed": True, "duration_sec": 1.2, "summary": "7/7 UP"},
                    {"id": "S6", "name": "Zero Leak", "passed": True, "duration_sec": 6.1, "summary": "0 leaks"},
                ],
            }
        )
        self.assertIn("OBS-006 Load & Chaos Observability Gate — PASS", md)
        self.assertIn("`6/6` scenarios passed", md)
        self.assertIn("load_p99_ms", md)
        self.assertIn("| `S1` | Baseline | **PASS** | 1.20 | 7/7 UP |", md)


if __name__ == "__main__":
    unittest.main()
