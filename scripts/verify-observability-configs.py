#!/usr/bin/env python3
"""Static validation suite for SecureCloud Phase 8 observability configs (OBS-004).

Uses only the Python standard library so it works cleanly on macOS, Linux, and CI
without requiring third-party YAML packages.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OBS_DIR = ROOT / "deploy" / "observability"
COMPOSE_OBS = ROOT / "deploy" / "compose" / "docker-compose.observability.yml"

EXPECTED_TARGETS = [
    "gateway:9101",
    "auth:9102",
    "messaging:9103",
    "files:9104",
    "audit:9105",
]

EXPECTED_ALERTS = [
    "SecureCloudServiceDown",
    "GatewayHigh5xxErrorRate",
    "GatewayHighP99Latency",
    "GatewayHighInFlightSaturation",
    "AlertmanagerNotificationFailures",
    "ActiveAuthBruteForceAttack",
    "GatewayRateLimitFlood",
    "UnauthorizedAccessProbing",
    "AuditIntegrityOrSpoofingDetected",
    "AuditClickHouseUnavailable",
    "AuditQueueSaturationDrops",
    "AuditEventsLostOrQuarantined",
    "AuditOutboxBacklogGrowing",
    "GatewayAuditCircuitBreakerOpen",
    "AuditClickHouseWriteErrors",
]

EXPECTED_DASHBOARDS = [
    ("securecloud-golden-signals.json", "sc-golden-signals"),
    ("securecloud-security-audit.json", "sc-security-audit"),
]


def check_file_exists(path: Path, errors: list[str]) -> str:
    if not path.is_file():
        errors.append(f"Missing required file: {path.relative_to(ROOT)}")
        return ""
    return path.read_text(encoding="utf-8")


def validate_prometheus(errors: list[str]) -> None:
    prom_text = check_file_exists(OBS_DIR / "prometheus" / "prometheus.yml", errors)
    for target in EXPECTED_TARGETS:
        if target not in prom_text:
            errors.append(f"prometheus.yml missing scrape target: {target}")
    if "alertmanager:9093" not in prom_text:
        errors.append("prometheus.yml missing alertmanager:9093 target")
    if "job_name: alertmanager" not in prom_text:
        errors.append("prometheus.yml missing job_name: alertmanager self-monitoring scrape job")
    if "/etc/prometheus/alerts.yml" not in prom_text:
        errors.append("prometheus.yml missing /etc/prometheus/alerts.yml rule_files entry")

    alerts_text = check_file_exists(OBS_DIR / "prometheus" / "alerts.yml", errors)
    for alert in EXPECTED_ALERTS:
        if not re.search(rf"^\s*-\s*alert:\s*{re.escape(alert)}\s*$", alerts_text, re.MULTILINE):
            errors.append(f"alerts.yml missing alert rule: {alert}")
    for required_field in ("severity:", "category:", "summary:", "description:"):
        count = alerts_text.count(required_field)
        if count < len(EXPECTED_ALERTS):
            errors.append(f"alerts.yml has only {count} '{required_field}' entries (expected >= {len(EXPECTED_ALERTS)})")


def validate_alertmanager(errors: list[str]) -> None:
    am_text = check_file_exists(OBS_DIR / "alertmanager" / "alertmanager.yml", errors)
    for receiver in ("default-webhook", "security-critical", "sre-critical", "warnings"):
        if f"name: {receiver}" not in am_text:
            errors.append(f"alertmanager.yml missing receiver: {receiver}")
    if "inhibit_rules:" not in am_text:
        errors.append("alertmanager.yml missing inhibit_rules section")

    entrypoint = OBS_DIR / "alertmanager" / "entrypoint.sh"
    ep_text = check_file_exists(entrypoint, errors)
    for env_var in (
        "ALERTMANAGER_WEBHOOK_URL",
        "ALERTMANAGER_TELEGRAM_BOT_TOKEN",
        "ALERTMANAGER_TELEGRAM_CHAT_ID",
        "ALERTMANAGER_SMTP_SMARTHOST",
        "ALERTMANAGER_EMAIL_TO",
    ):
        if env_var not in ep_text:
            errors.append(f"alertmanager/entrypoint.sh missing env support for {env_var}")

    check_file_exists(OBS_DIR / "alertmanager" / "alertmanager.env.example", errors)


def validate_grafana(errors: list[str]) -> None:
    ds_text = check_file_exists(OBS_DIR / "grafana" / "provisioning" / "datasources" / "datasources.yml", errors)
    for uid in ("uid: prometheus", "uid: loki", "uid: jaeger"):
        if uid not in ds_text:
            errors.append(f"datasources.yml missing datasource {uid}")
    if "derivedFields:" not in ds_text or "trace_id" not in ds_text or "datasourceUid: jaeger" not in ds_text:
        errors.append("datasources.yml missing Loki -> Jaeger trace_id derivedFields link")

    check_file_exists(OBS_DIR / "grafana" / "provisioning" / "dashboards" / "dashboards.yml", errors)

    for filename, expected_uid in EXPECTED_DASHBOARDS:
        path = OBS_DIR / "grafana" / "dashboards" / filename
        raw = check_file_exists(path, errors)
        if not raw:
            continue
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError as exc:
            errors.append(f"{filename} invalid JSON: {exc}")
            continue
        if doc.get("uid") != expected_uid:
            errors.append(f"{filename} uid mismatch: got {doc.get('uid')!r}, expected {expected_uid!r}")
        panels = doc.get("panels", [])
        if len(panels) < 8:
            errors.append(f"{filename} expected >= 8 panels/rows, found {len(panels)}")
        for panel in panels:
            for target in panel.get("targets", []):
                if not target.get("expr"):
                    errors.append(f"{filename} panel '{panel.get('title')}' has target missing expr")


def validate_compose_overlay(errors: list[str]) -> None:
    compose_text = check_file_exists(COMPOSE_OBS, errors)
    if not compose_text:
        return
    for svc in ("prometheus:", "alertmanager:", "grafana:", "jaeger:", "loki:", "promtail:", "soc-bff:", "soc-dashboard:"):
        if svc not in compose_text:
            errors.append(f"docker-compose.observability.yml missing service: {svc}")

    # Verify soc-bff has NO host port binding (internal-only API proxy)
    bff_match = re.search(r"(?ms)^  soc-bff:\n(.*?)(?=^  \S|\Z)", compose_text)
    if bff_match and re.search(r"^\s*ports:", bff_match.group(1), re.MULTILINE):
        errors.append("docker-compose.observability.yml: soc-bff must NOT publish host ports")

    # Verify soc-dashboard binds strictly to 127.0.0.1 loopback
    dash_match = re.search(r"(?ms)^  soc-dashboard:\n(.*?)(?=^  \S|\Z)", compose_text)
    if dash_match and '127.0.0.1:' not in dash_match.group(1):
        errors.append("docker-compose.observability.yml: soc-dashboard must bind strictly to 127.0.0.1")

    # Verify every 'type: bind' volume entry sets 'create_host_path: false' (colon-safe on macOS)
    lines = compose_text.splitlines()
    for idx, line in enumerate(lines):
        if line.strip() == "- type: bind":
            window = "\n".join(lines[idx : idx + 7])
            if "create_host_path: false" not in window:
                errors.append(f"docker-compose.observability.yml line {idx + 1}: bind mount missing create_host_path: false")


def validate_loki_promtail(errors: list[str]) -> None:
    check_file_exists(OBS_DIR / "loki" / "loki-config.yml", errors)
    check_file_exists(OBS_DIR / "promtail" / "promtail-config.yml", errors)


def validate_soc_hud(errors: list[str]) -> None:
    check_file_exists(ROOT / "soc-bff" / "Dockerfile", errors)
    check_file_exists(ROOT / "soc-bff" / "package.json", errors)
    check_file_exists(ROOT / "soc-dashboard" / "Dockerfile", errors)
    nginx_text = check_file_exists(ROOT / "soc-dashboard" / "nginx.conf", errors)
    if nginx_text and "Content-Security-Policy" not in nginx_text:
        errors.append("soc-dashboard/nginx.conf missing Content-Security-Policy header")
    if nginx_text and 'X-Frame-Options "DENY"' not in nginx_text:
        errors.append("soc-dashboard/nginx.conf missing X-Frame-Options DENY header")


def main() -> int:
    errors: list[str] = []
    validate_prometheus(errors)
    validate_alertmanager(errors)
    validate_grafana(errors)
    validate_loki_promtail(errors)
    validate_soc_hud(errors)
    validate_compose_overlay(errors)

    if errors:
        print("[OBS-004 Verify] FAILED:")
        for err in errors:
            print(f"  - {err}")
        return 1

    print("[OBS-004 Verify] PASS: All observability configs verified.")
    print(f"  - Prometheus scrape targets: {len(EXPECTED_TARGETS)}/5 services")
    print(f"  - Prometheus alert rules:    {len(EXPECTED_ALERTS)}/15 rules")
    print("  - Alertmanager receivers:    4/4 + multi-channel env entrypoint")
    print(f"  - Grafana dashboards:        {len(EXPECTED_DASHBOARDS)}/2 valid JSON + 3 datasources (Loki->Jaeger linked)")
    print("  - Compose bind mounts:       all include create_host_path: false")
    print("  - SOC Super-Admin HUD:       soc-bff (internal) + soc-dashboard (127.0.0.1:8090, CSP)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
