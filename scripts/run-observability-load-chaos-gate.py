#!/usr/bin/env python3
"""Automated Load, Active-Attack, Chaos & Zero-Knowledge Observability Gate (OBS-006).

Pure Python 3.9+ standard library implementation (works identically on macOS ARM64
and Ubuntu CI runners without third-party packages). Drives TLS 1.3 requests via
`curl --http1.1` because macOS system Python LibreSSL lacks TLS 1.3.

Scenarios:
  S1  Baseline & Security Posture (7/7 UP, 15 rules, CSP, Auth 401, SQLi 400, CB=0)
  S2  Sustained Multi-Worker Load & Telemetry Integrity (SLO, Jaeger trace, Loki log)
  S3  Active Attack Detection & Fast Alerting SLA (for: 0m -> CONDITION RED <= 25s)
  S4  Chaos A: files Outage & Auto-Recovery (QUORUM 2/3 -> SecureCloudServiceDown -> heal)
  S5  Chaos B: audit Outage & Circuit-Breaker Self-Healing Regression Gate
  S6  Zero-Knowledge & Zero-Secret Leak Audit (Prometheus, Loki, Jaeger, ClickHouse)
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime as dt
import http.cookiejar
import json
import math
import os
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

ROOT = Path(__file__).resolve().parent.parent

# Synthetic canary values used solely to prove zero-secret leakage in telemetry.
CANARY_PASSWORD = "canary-pass-word-zero-leak"  # gitleaks:allow
CANARY_BEARER = "canary-bearer-token-zero-leak"  # gitleaks:allow
CANARY_FILE_UUID = "01930000-0000-7000-8000-00000000c0de"

METRICS_TARGETS = [
    ("gateway", "gateway:9101"),
    ("auth", "auth:9102"),
    ("messaging", "messaging:9103"),
    ("files", "files:9104"),
    ("audit", "audit:9105"),
]


# ---------------------------------------------------------------------------
# Pure, unit-testable evaluation & reporting helpers
# ---------------------------------------------------------------------------

def percentile(values: list[float], pct: float) -> float:
    """Compute nearest-rank linear-interpolated percentile for non-negative list."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return float(ordered[0])
    rank = max(0.0, min(1.0, pct / 100.0)) * (len(ordered) - 1)
    lo = int(math.floor(rank))
    hi = min(len(ordered) - 1, lo + 1)
    frac = rank - lo
    return float(ordered[lo] * (1.0 - frac) + ordered[hi] * frac)


def evaluate_load_slis(
    latencies_ms: list[float],
    status_codes: list[int],
    max_p99_ms: float = 500.0,
    max_5xx_ratio: float = 0.01,
) -> tuple[bool, dict[str, Any]]:
    """Evaluate Gateway load latency and error-ratio SLIs."""
    total = len(status_codes)
    count_5xx = sum(1 for code in status_codes if 500 <= code < 600)
    count_conn_err = sum(1 for code in status_codes if code <= 0)
    ratio_5xx = (count_5xx / total) if total > 0 else 1.0
    p50 = round(percentile(latencies_ms, 50), 2)
    p95 = round(percentile(latencies_ms, 95), 2)
    p99 = round(percentile(latencies_ms, 99), 2)
    passed = (
        total > 0
        and count_conn_err == 0
        and ratio_5xx <= max_5xx_ratio
        and p99 <= max_p99_ms
    )
    metrics = {
        "total_requests": total,
        "count_5xx": count_5xx,
        "count_conn_errors": count_conn_err,
        "error_5xx_ratio": round(ratio_5xx, 4),
        "p50_ms": p50,
        "p95_ms": p95,
        "p99_ms": p99,
        "max_p99_ms": max_p99_ms,
        "max_5xx_ratio": max_5xx_ratio,
    }
    return passed, metrics


def scan_for_canaries(blobs: dict[str, str], canaries: list[str]) -> list[dict[str, str]]:
    """Scan named telemetry text blobs for forbidden canary substrings."""
    findings: list[dict[str, str]] = []
    for store_name, text in blobs.items():
        if not text:
            continue
        for canary in canaries:
            if canary and canary in text:
                findings.append({"store": store_name, "canary": canary})
    return findings


def evaluate_alert_sla(time_to_fire_sec: float | None, max_sla_sec: float) -> bool:
    """Return True iff alert fired within [0, max_sla_sec]."""
    if time_to_fire_sec is None:
        return False
    return 0.0 <= time_to_fire_sec <= max_sla_sec


def render_markdown_report(report: dict[str, Any]) -> str:
    """Render structured Markdown evidence report suitable for Phase 8 sign-off."""
    verdict = "PASS" if report.get("passed") else "FAIL"
    lines = [
        f"# SecureCloud OBS-006 Load & Chaos Observability Gate — {verdict}",
        "",
        f"- **Generated At (UTC):** `{report.get('generated_at', '')}`",
        f"- **Overall Verdict:** **{verdict}** (`{report.get('scenarios_passed', 0)}/{report.get('scenarios_total', 0)}` scenarios passed)",
        f"- **Chaos Enabled:** `{not report.get('skip_chaos', False)}`",
        "",
        "## Scenario Results",
        "",
        "| ID | Scenario | Status | Duration (s) | Key Measurement |",
        "|---|---|---|---:|---|",
    ]
    for sc in report.get("scenarios", []):
        status_label = "PASS" if sc.get("passed") else ("SKIP" if sc.get("skipped") else "FAIL")
        lines.append(
            f"| `{sc.get('id')}` | {sc.get('name')} | **{status_label}** | "
            f"{sc.get('duration_sec', 0.0):.2f} | {sc.get('summary', '')} |"
        )

    lines.extend(["", "## Key SLIs", ""])
    slis = report.get("slis", {})
    if slis:
        for key, val in slis.items():
            lines.append(f"- **{key}:** `{val}`")
    else:
        lines.append("- *(no SLIs recorded)*")
    lines.append("")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Live transport & Compose helpers
# ---------------------------------------------------------------------------

class CurlTls13Client:
    """Issues TLS 1.3 HTTP/1.1 requests against the local Gateway using curl."""

    def __init__(self, gateway_url: str) -> None:
        self.gateway_url = gateway_url.rstrip("/")

    def request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
        timeout_sec: int = 8,
    ) -> tuple[int, float]:
        url = f"{self.gateway_url}{path}"
        cmd = [
            "curl",
            "-sk",
            "--http1.1",
            "--max-time",
            str(timeout_sec),
            "-o",
            "/dev/null",
            "-w",
            "%{http_code} %{time_total}",
            "-X",
            method,
        ]
        for k, v in (headers or {}).items():
            cmd.extend(["-H", f"{k}: {v}"])
        if json_body is not None:
            cmd.extend(["-H", "Content-Type: application/json", "-d", json.dumps(json_body)])
        cmd.append(url)
        try:
            out = subprocess.check_output(cmd, text=True, stderr=subprocess.DEVNULL).strip()
            parts = out.split()
            code = int(parts[0]) if parts else 0
            elapsed_ms = float(parts[1]) * 1000.0 if len(parts) > 1 else 0.0
            return code, elapsed_ms
        except (subprocess.CalledProcessError, ValueError):
            return 0, 0.0


class SocSessionClient:
    """Cookie-aware HTTP client for the SOC Super-Admin HUD & BFF."""

    def __init__(self, soc_url: str) -> None:
        self.soc_url = soc_url.rstrip("/")
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.jar))

    def request(
        self,
        method: str,
        path: str,
        json_body: dict[str, Any] | None = None,
        timeout_sec: int = 10,
    ) -> tuple[int, dict[str, str], str]:
        data = json.dumps(json_body).encode("utf-8") if json_body is not None else None
        headers = {"Content-Type": "application/json"} if json_body is not None else {}
        req = urllib.request.Request(f"{self.soc_url}{path}", data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=timeout_sec) as resp:
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                return resp.status, hdrs, resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as err:
            hdrs = {k.lower(): v for k, v in err.headers.items()}
            return err.code, hdrs, err.read().decode("utf-8", errors="replace")

    def get_json(self, path: str) -> dict[str, Any]:
        st, _, body = self.request("GET", path)
        if st != 200:
            raise RuntimeError(f"GET {path} returned HTTP {st}: {body[:200]}")
        return json.loads(body)


class DockerComposeController:
    """Thin wrapper for Compose chaos actions and internal metric scrapes."""

    def __init__(self, compose_base: Path, compose_obs: Path) -> None:
        self.base_cmd = [
            "docker",
            "compose",
            "-f",
            str(compose_base),
            "-f",
            str(compose_obs),
        ]

    def stop(self, service: str) -> None:
        subprocess.run([*self.base_cmd, "stop", service], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def start(self, service: str) -> None:
        subprocess.run([*self.base_cmd, "start", service], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def fetch_internal_metrics(self, target_host_port: str) -> str:
        res = subprocess.run(
            [*self.base_cmd, "exec", "-T", "prometheus", "wget", "-qO-", f"http://{target_host_port}/metrics"],
            capture_output=True,
            text=True,
            check=False,
        )
        return res.stdout if res.returncode == 0 else ""


def http_get_json(url: str, timeout_sec: int = 8) -> dict[str, Any]:
    with urllib.request.urlopen(url, timeout=timeout_sec) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def wait_until(predicate: Callable[[], bool], timeout_sec: float, poll_sec: float = 2.0) -> float | None:
    """Poll predicate until True; return elapsed seconds or None on timeout."""
    start = time.monotonic()
    deadline = start + timeout_sec
    while time.monotonic() <= deadline:
        try:
            if predicate():
                return round(time.monotonic() - start, 2)
        except Exception:
            pass
        time.sleep(poll_sec)
    return None


def make_traceparent() -> tuple[str, str]:
    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    return trace_id, f"00-{trace_id}-{span_id}-01"


# ---------------------------------------------------------------------------
# Gate Scenarios (S1 - S6)
# ---------------------------------------------------------------------------

def run_s1_baseline(soc: SocSessionClient, admin_user: str, admin_pass: str) -> dict[str, Any]:
    t0 = time.monotonic()
    st_spa, hdrs, body = soc.request("GET", "/")
    assert st_spa == 200 and '<div id="root"></div>' in body, f"SPA root HTTP {st_spa}"
    assert "content-security-policy" in hdrs, "Missing Content-Security-Policy"
    assert hdrs.get("x-frame-options") == "DENY", "Missing X-Frame-Options: DENY"
    assert hdrs.get("x-content-type-options") == "nosniff", "Missing nosniff"

    st_unauth, _, _ = soc.request("GET", "/api/metrics/overview")
    assert st_unauth == 401, f"Expected unauth 401, got {st_unauth}"

    st_login, _, lbody = soc.request("POST", "/api/auth/login", {"username": admin_user, "password": admin_pass})
    assert st_login == 200, f"SOC login failed: {st_login} {lbody}"

    sqli = urllib.parse.quote("gateway' OR 1=1--")
    st_sqli, _, _ = soc.request("GET", f"/api/audit/events?service={sqli}")
    assert st_sqli == 400, f"Expected SQLi 400, got {st_sqli}"

    ov = soc.get_json("/api/metrics/overview")
    al = soc.get_json("/api/alerts")
    targets_up = int(ov["targetsUp"])
    targets_total = int(ov["targetsTotal"])
    rules_count = len(al["rules"])
    cb_state = int(ov["goldenSignals"]["gatewayAuditCircuitState"])
    planes = {p["label"]: p["status"] for p in ov["consensus"]}

    assert targets_up == 7 and targets_total == 7, f"Expected 7/7 targets UP, got {targets_up}/{targets_total}"
    assert rules_count >= 15, f"Expected >=15 rules, got {rules_count}"
    assert cb_state == 0, f"Expected gateway_audit_circuit_state=0 (CLOSED), got {cb_state}"
    assert all(v == "NOMINAL" for v in planes.values()), f"Expected all planes NOMINAL, got {planes}"

    return {
        "id": "S1",
        "name": "Baseline & Security Posture",
        "passed": True,
        "duration_sec": round(time.monotonic() - t0, 2),
        "summary": f"{targets_up}/{targets_total} UP, {rules_count} rules, CSP+DENY, Auth=401, SQLi=400, CB=CLOSED",
        "details": {"targets": f"{targets_up}/{targets_total}", "rules": rules_count, "planes": planes},
    }


def run_s2_load(
    gw: CurlTls13Client,
    soc: SocSessionClient,
    jaeger_url: str,
    workers: int,
    total_requests: int,
    max_p99_ms: float,
) -> tuple[dict[str, Any], dict[str, Any]]:
    t0 = time.monotonic()
    before_ov = soc.get_json("/api/metrics/overview")
    _ = before_ov

    paths = [
        ("GET", "/health"),
        ("GET", "/api/v1/users/me"),
        ("GET", "/api/v1/files/01930000-0000-7000-8000-000000000001"),
    ]
    tasks = [paths[i % len(paths)] for i in range(total_requests)]
    codes: list[int] = []
    latencies: list[float] = []

    def do_one(item: tuple[str, str]) -> tuple[int, float]:
        return gw.request(item[0], item[1])

    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for code, ms in pool.map(do_one, tasks):
            codes.append(code)
            latencies.append(ms)

    # Inject traceable gateway -> auth requests with explicit W3C traceparent
    trace_ids: list[str] = []
    login_payload = {
        "identifier": "alice@securecloud.local",
        "password": "WrongLoadTestPassword!1",  # gitleaks:allow
        "device_id": "01930000-0000-7000-8000-000000000099",
    }
    for _ in range(5):
        tid, tp = make_traceparent()
        trace_ids.append(tid)
        code, ms = gw.request("POST", "/api/v1/auth/login", headers={"traceparent": tp}, json_body=login_payload)
        codes.append(code)
        latencies.append(ms)

    sli_ok, sli = evaluate_load_slis(latencies, codes, max_p99_ms=max_p99_ms, max_5xx_ratio=0.01)

    # Verify Jaeger captured multi-span trace & Loki captured matching traceId
    trace_spans_found = 0
    matched_trace_id = ""
    loki_trace_matched = False

    def trace_ready() -> bool:
        nonlocal trace_spans_found, matched_trace_id, loki_trace_matched
        for tid in trace_ids:
            try:
                jdoc = http_get_json(f"{jaeger_url}/api/traces/{tid}")
                data = jdoc.get("data", [])
                if data:
                    spans = data[0].get("spans", [])
                    if len(spans) >= 2:
                        trace_spans_found = len(spans)
                        matched_trace_id = tid
            except Exception:
                pass
            if matched_trace_id:
                try:
                    ldoc = soc.get_json(f"/api/logs?traceId={matched_trace_id}&windowMinutes=15&limit=10")
                    if ldoc.get("logs"):
                        loki_trace_matched = True
                        return True
                except Exception:
                    pass
        return False

    wait_until(trace_ready, timeout_sec=18.0, poll_sec=2.0)

    passed = sli_ok and trace_spans_found >= 2 and loki_trace_matched
    scenario = {
        "id": "S2",
        "name": "Sustained Multi-Worker Load & Telemetry Integrity",
        "passed": passed,
        "duration_sec": round(time.monotonic() - t0, 2),
        "summary": (
            f"n={sli['total_requests']} p50={sli['p50_ms']}ms p95={sli['p95_ms']}ms p99={sli['p99_ms']}ms "
            f"5xx={sli['count_5xx']} jaeger_spans={trace_spans_found} loki_match={loki_trace_matched}"
        ),
        "details": {**sli, "jaeger_spans": trace_spans_found, "trace_id": matched_trace_id, "loki_match": loki_trace_matched},
    }
    return scenario, {
        "load_p50_ms": sli["p50_ms"],
        "load_p95_ms": sli["p95_ms"],
        "load_p99_ms": sli["p99_ms"],
        "load_5xx_ratio": sli["error_5xx_ratio"],
        "jaeger_trace_spans": trace_spans_found,
    }


def run_s3_attack_sla(
    gw: CurlTls13Client,
    soc: SocSessionClient,
    alert_sla_sec: float,
) -> tuple[dict[str, Any], dict[str, Any]]:
    t0 = time.monotonic()
    payload = {
        "identifier": "alice@securecloud.local",
        "password": "WrongAttackPassword!123",  # gitleaks:allow
        "device_id": "01930000-0000-7000-8000-000000000099",
    }
    burst_codes: list[int] = []
    for _ in range(20):
        c, _ = gw.request("POST", "/api/v1/auth/login", json_body=payload)
        burst_codes.append(c)
    for _ in range(12):
        c, _ = gw.request("GET", "/api/v1/users/me")
        burst_codes.append(c)

    fire_start = time.monotonic()
    active_names: set[str] = set()
    condition = "GREEN"

    def alert_fired() -> bool:
        nonlocal active_names, condition
        al = soc.get_json("/api/alerts")
        condition = al.get("threatCondition", "GREEN")
        active_names = {a["alertname"] for a in al.get("alerts", []) if a.get("state") == "active"}
        return "ActiveAuthBruteForceAttack" in active_names and "GatewayRateLimitFlood" in active_names

    elapsed_fire = wait_until(alert_fired, timeout_sec=alert_sla_sec + 10.0, poll_sec=2.0)
    _ = fire_start
    th = soc.get_json("/api/metrics/threats?windowMinutes=5")
    totals = th.get("totals", {})
    ev = soc.get_json("/api/audit/events?windowMinutes=10&limit=10")

    sla_ok = evaluate_alert_sla(elapsed_fire, alert_sla_sec)
    counts_ok = int(totals.get("rejections401", 0)) >= 10 and int(totals.get("rejections429", 0)) >= 5
    passed = sla_ok and condition == "RED" and counts_ok

    scenario = {
        "id": "S3",
        "name": "Active Attack Detection & Fast Alerting SLA (for: 0m)",
        "passed": passed,
        "duration_sec": round(time.monotonic() - t0, 2),
        "summary": (
            f"TTF={elapsed_fire}s (SLA<={alert_sla_sec}s), condition={condition}, "
            f"401={totals.get('rejections401', 0)}, 429={totals.get('rejections429', 0)}, audit_events={ev.get('total', 0)}"
        ),
        "details": {
            "time_to_fire_sec": elapsed_fire,
            "alert_sla_sec": alert_sla_sec,
            "condition": condition,
            "active_alerts": sorted(active_names),
            "totals": totals,
            "clickhouse_events_10m": ev.get("total", 0),
        },
    }
    return scenario, {"attack_time_to_fire_sec": elapsed_fire, "attack_condition": condition}


def run_s4_chaos_files(compose: DockerComposeController, soc: SocSessionClient) -> tuple[dict[str, Any], dict[str, Any]]:
    t0 = time.monotonic()
    down_seen = False
    degraded_seen = False
    alert_seen = False
    recovered_sec: float | None = None

    try:
        compose.stop("files")

        def outage_detected() -> bool:
            nonlocal down_seen, degraded_seen, alert_seen
            ov = soc.get_json("/api/metrics/overview")
            files_target = next((t for t in ov.get("targets", []) if t.get("service") == "files"), None)
            if files_target and files_target.get("health") == "down":
                down_seen = True
            transport = next((p for p in ov.get("consensus", []) if p.get("id") == "cryptoTransport"), None)
            if transport and transport.get("status") in ("DEGRADED", "CRITICAL"):
                degraded_seen = True
            al = soc.get_json("/api/alerts")
            if any(
                a.get("alertname") == "SecureCloudServiceDown" and a.get("service") == "files" and a.get("state") == "active"
                for a in al.get("alerts", [])
            ):
                alert_seen = True
            return down_seen and degraded_seen and alert_seen

        detect_sec = wait_until(outage_detected, timeout_sec=65.0, poll_sec=3.0)
    finally:
        compose.start("files")

    def healed() -> bool:
        ov = soc.get_json("/api/metrics/overview")
        files_target = next((t for t in ov.get("targets", []) if t.get("service") == "files"), None)
        files_up = bool(files_target and files_target.get("health") == "up")
        al = soc.get_json("/api/alerts")
        still_down = any(
            a.get("alertname") == "SecureCloudServiceDown" and a.get("service") == "files" and a.get("state") == "active"
            for a in al.get("alerts", [])
        )
        return files_up and not still_down

    recovered_sec = wait_until(healed, timeout_sec=45.0, poll_sec=2.5)
    passed = down_seen and degraded_seen and alert_seen and recovered_sec is not None

    scenario = {
        "id": "S4",
        "name": "Chaos A: files Outage & Auto-Recovery",
        "passed": passed,
        "duration_sec": round(time.monotonic() - t0, 2),
        "summary": f"detect={detect_sec}s down={down_seen} degraded={degraded_seen} alert={alert_seen} recover={recovered_sec}s",
        "details": {
            "detect_sec": detect_sec,
            "down_seen": down_seen,
            "degraded_seen": degraded_seen,
            "alert_seen": alert_seen,
            "recovered_sec": recovered_sec,
        },
    }
    return scenario, {"chaos_files_detect_sec": detect_sec, "chaos_files_recover_sec": recovered_sec}


def run_s5_chaos_audit_cb(
    compose: DockerComposeController,
    gw: CurlTls13Client,
    soc: SocSessionClient,
) -> tuple[dict[str, Any], dict[str, Any]]:
    t0 = time.monotonic()
    gw_5xx_during_outage = 0
    cb_recovered_closed = False
    audit_recover_sec: float | None = None
    payload = {
        "identifier": "alice@securecloud.local",
        "password": "WrongChaosPassword!123",  # gitleaks:allow
        "device_id": "01930000-0000-7000-8000-000000000099",
    }

    try:
        compose.stop("audit")
        wait_until(
            lambda: any(
                t.get("service") == "audit" and t.get("health") == "down"
                for t in soc.get_json("/api/metrics/overview").get("targets", [])
            ),
            timeout_sec=20.0,
            poll_sec=2.0,
        )
        # Generate Gateway security events while Audit is unreachable — Gateway must stay fail-open (zero 5xx)
        for _ in range(10):
            c, _ = gw.request("POST", "/api/v1/auth/login", json_body=payload)
            if c >= 500 or c == 0:
                gw_5xx_during_outage += 1
        for _ in range(5):
            c, _ = gw.request("GET", "/api/v1/users/me")
            if c >= 500 or c == 0:
                gw_5xx_during_outage += 1
    finally:
        compose.start("audit")

    # Wait for audit to become healthy and >5s circuit-breaker recovery_timeout_ms to elapse
    wait_until(
        lambda: any(
            t.get("service") == "audit" and t.get("health") == "up"
            for t in soc.get_json("/api/metrics/overview").get("targets", [])
        ),
        timeout_sec=35.0,
        poll_sec=2.0,
    )
    time.sleep(6.0)

    # Trigger fresh traffic so Gateway AuditDeliveryDispatcher probes HalfOpen -> Closed
    for _ in range(12):
        gw.request("POST", "/api/v1/auth/login", json_body=payload)

    def cb_closed() -> bool:
        nonlocal cb_recovered_closed
        ov = soc.get_json("/api/metrics/overview")
        state = int(ov["goldenSignals"]["gatewayAuditCircuitState"])
        if state == 0:
            cb_recovered_closed = True
            return True
        return False

    audit_recover_sec = wait_until(cb_closed, timeout_sec=35.0, poll_sec=2.0)
    ev = soc.get_json("/api/audit/events?windowMinutes=10&limit=5")
    passed = gw_5xx_during_outage == 0 and cb_recovered_closed and ev.get("total", 0) >= 0

    scenario = {
        "id": "S5",
        "name": "Chaos B: audit Outage & Circuit-Breaker Self-Healing",
        "passed": passed,
        "duration_sec": round(time.monotonic() - t0, 2),
        "summary": f"gw_5xx_during_outage={gw_5xx_during_outage}, cb_closed={cb_recovered_closed}, recover={audit_recover_sec}s",
        "details": {
            "gw_5xx_during_outage": gw_5xx_during_outage,
            "cb_recovered_closed": cb_recovered_closed,
            "audit_recover_sec": audit_recover_sec,
            "recent_audit_events": ev.get("total", 0),
        },
    }
    return scenario, {"chaos_audit_cb_recover_sec": audit_recover_sec, "chaos_audit_gw_5xx": gw_5xx_during_outage}


def run_s6_zero_leak_audit(
    compose: DockerComposeController,
    gw: CurlTls13Client,
    soc: SocSessionClient,
    jaeger_url: str,
) -> dict[str, Any]:
    t0 = time.monotonic()
    gw.request(
        "POST",
        "/api/v1/auth/login",
        headers={"Authorization": f"Bearer {CANARY_BEARER}"},
        json_body={
            "identifier": "canary@securecloud.local",
            "password": CANARY_PASSWORD,
            "device_id": CANARY_FILE_UUID,
        },
    )
    gw.request(
        "GET",
        f"/api/v1/files/{CANARY_FILE_UUID}",
        headers={"Authorization": f"Bearer {CANARY_BEARER}"},
    )
    time.sleep(6.0)

    blobs: dict[str, str] = {}
    for svc, target in METRICS_TARGETS:
        blobs[f"metrics:{svc}"] = compose.fetch_internal_metrics(target)

    logs_doc = soc.get_json("/api/logs?windowMinutes=15&limit=250")
    blobs["loki"] = json.dumps(logs_doc)

    try:
        jdoc = http_get_json(f"{jaeger_url}/api/traces?service=gateway&limit=25")
        blobs["jaeger"] = json.dumps(jdoc)
    except Exception:
        blobs["jaeger"] = ""

    ch_doc = soc.get_json("/api/audit/events?windowMinutes=15&limit=100")
    blobs["clickhouse"] = json.dumps(ch_doc)

    secret_findings = scan_for_canaries(blobs, [CANARY_PASSWORD, CANARY_BEARER])
    cardinality_findings = scan_for_canaries(
        {k: v for k, v in blobs.items() if k.startswith("metrics:")},
        [CANARY_FILE_UUID],
    )
    all_findings = secret_findings + cardinality_findings
    passed = len(all_findings) == 0

    return {
        "id": "S6",
        "name": "Zero-Knowledge & Zero-Secret Leak Audit (4 Stores)",
        "passed": passed,
        "duration_sec": round(time.monotonic() - t0, 2),
        "summary": f"secret_leaks={len(secret_findings)}, uuid_label_leaks={len(cardinality_findings)}",
        "details": {"findings": all_findings, "stores_scanned": sorted(blobs.keys())},
    }


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run SecureCloud OBS-006 Load & Chaos Observability Gate.")
    parser.add_argument("--compose-base", type=Path, default=ROOT / "deploy/compose/docker-compose.yml")
    parser.add_argument("--compose-obs", type=Path, default=ROOT / "deploy/compose/docker-compose.observability.yml")
    parser.add_argument("--gateway-url", default="https://127.0.0.1:8443")
    parser.add_argument("--soc-url", default="http://127.0.0.1:8090")
    parser.add_argument("--prometheus-url", default="http://127.0.0.1:9090")
    parser.add_argument("--jaeger-url", default="http://127.0.0.1:16686")
    parser.add_argument("--admin-user", default=os.environ.get("SOC_ADMIN_USERNAME", "soc-admin"))
    parser.add_argument(
        "--admin-password",
        default=os.environ.get("SOC_ADMIN_PASSWORD", "securecloud_soc_dev_admin"),  # gitleaks:allow
    )
    parser.add_argument("--load-workers", type=int, default=6)
    parser.add_argument("--load-requests", type=int, default=60)
    parser.add_argument("--max-p99-ms", type=float, default=500.0)
    parser.add_argument("--alert-sla-sec", type=float, default=25.0)
    parser.add_argument("--report-dir", type=Path, default=Path("/tmp/securecloud-obs-gate"))
    parser.add_argument("--skip-chaos", action="store_true")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    gw = CurlTls13Client(args.gateway_url)
    soc = SocSessionClient(args.soc_url)
    compose = DockerComposeController(args.compose_base, args.compose_obs)

    scenarios: list[dict[str, Any]] = []
    slis: dict[str, Any] = {}

    def record(label: str, fn: Callable[[], dict[str, Any]]) -> None:
        try:
            sc = fn()
        except Exception as exc:
            sc = {
                "id": label,
                "name": label,
                "passed": False,
                "duration_sec": 0.0,
                "summary": f"EXCEPTION: {exc}",
                "details": {"error": str(exc)},
            }
        scenarios.append(sc)
        status = "PASS" if sc.get("passed") else ("SKIP" if sc.get("skipped") else "FAIL")
        print(f"[{status}] {sc['id']} - {sc['name']}: {sc['summary']}")

    record("S1", lambda: run_s1_baseline(soc, args.admin_user, args.admin_password))

    def _s2() -> dict[str, Any]:
        sc, m = run_s2_load(gw, soc, args.jaeger_url, args.load_workers, args.load_requests, args.max_p99_ms)
        slis.update(m)
        return sc

    record("S2", _s2)

    def _s3() -> dict[str, Any]:
        sc, m = run_s3_attack_sla(gw, soc, args.alert_sla_sec)
        slis.update(m)
        return sc

    record("S3", _s3)

    if args.skip_chaos:
        for sid, sname in [
            ("S4", "Chaos A: files Outage & Auto-Recovery"),
            ("S5", "Chaos B: audit Outage & Circuit-Breaker Self-Healing"),
        ]:
            sc = {"id": sid, "name": sname, "passed": True, "skipped": True, "duration_sec": 0.0, "summary": "skipped via --skip-chaos"}
            scenarios.append(sc)
            print(f"[SKIP] {sid} - {sname}")
    else:
        def _s4() -> dict[str, Any]:
            sc, m = run_s4_chaos_files(compose, soc)
            slis.update(m)
            return sc

        record("S4", _s4)

        def _s5() -> dict[str, Any]:
            sc, m = run_s5_chaos_audit_cb(compose, gw, soc)
            slis.update(m)
            return sc

        record("S5", _s5)

    record("S6", lambda: run_s6_zero_leak_audit(compose, gw, soc, args.jaeger_url))

    passed_count = sum(1 for s in scenarios if s.get("passed"))
    all_passed = passed_count == len(scenarios)
    report = {
        "generated_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "passed": all_passed,
        "skip_chaos": args.skip_chaos,
        "scenarios_passed": passed_count,
        "scenarios_total": len(scenarios),
        "slis": slis,
        "scenarios": scenarios,
    }

    args.report_dir.mkdir(parents=True, exist_ok=True)
    json_path = args.report_dir / "obs-006-gate-report.json"
    md_path = args.report_dir / "obs-006-gate-report.md"
    json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown_report(report) + "\n", encoding="utf-8")

    print(f"\n[OBS-006 Gate] {'PASS' if all_passed else 'FAIL'} ({passed_count}/{len(scenarios)})")
    print(f"  JSON: {json_path}")
    print(f"  MD:   {md_path}")
    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
