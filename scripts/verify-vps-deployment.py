#!/usr/bin/env python3
"""Static validation suite for SecureCloud Hardened VPS Deployment (OBS-007).

Uses only the Python standard library so it runs cleanly on macOS, Linux, and CI
without requiring third-party YAML packages.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_FILES = [
    ROOT / "deploy" / "compose" / "docker-compose.vps.yml",
    ROOT / "deploy" / "compose" / ".env.vps.example",
    ROOT / "deploy" / "vps" / "edge" / "Caddyfile",
    ROOT / "deploy" / "observability" / "prometheus" / "prometheus.vps.yml",
    ROOT / "deploy" / "observability" / "prometheus" / "alerts.vps.yml",
    ROOT / "deploy" / "vps" / "harden-vps.sh",
    ROOT / "deploy" / "vps" / "generate-vps-secrets.sh",
    ROOT / "deploy" / "vps" / "backup-datastores.sh",
    ROOT / "deploy" / "vps" / "fail2ban" / "jail.local",
    ROOT / "deploy" / "vps" / "sysctl" / "99-securecloud-hardening.conf",
    ROOT / "deploy" / "vps" / "systemd" / "securecloud.service",
    ROOT / "docs" / "runbooks" / "vps-production-deployment.md",
]

INTERNAL_SERVICES_NO_PORTS = [
    "auth",
    "messaging",
    "files",
    "audit",
    "postgres",
    "scylladb",
    "clickhouse",
    "minio",
    "prometheus",
    "alertmanager",
    "grafana",
    "jaeger",
    "loki",
    "soc-dashboard",
]

REQUIRED_SECRETS = [
    "POSTGRES_ADMIN_PASSWORD",
    "AUTH_DB_PASSWORD",
    "FILES_DB_PASSWORD",
    "CLICKHOUSE_ADMIN_PASSWORD",
    "AUDIT_DB_PASSWORD",
    "MINIO_ROOT_PASSWORD",
    "FILES_MINIO_PASSWORD",
    "GRAFANA_ADMIN_PASSWORD",
    "SOC_ADMIN_PASSWORD",
    "SOC_SESSION_SECRET",
]

EXPECTED_PROM_JOBS = [
    "prometheus",
    "alertmanager",
    "securecloud-gateway",
    "securecloud-auth",
    "securecloud-messaging",
    "securecloud-files",
    "securecloud-audit",
    "node-exporter",
    "cadvisor",
]

EXPECTED_VPS_ALERTS = [
    "HostHighCpuSaturation",
    "HostLowMemoryAvailable",
    "HostDiskSpaceCritical",
    "ContainerMemoryLimitNearOOM",
    "ContainerRestartLoop",
]

SHELL_SCRIPTS = [
    ROOT / "deploy" / "vps" / "harden-vps.sh",
    ROOT / "deploy" / "vps" / "generate-vps-secrets.sh",
    ROOT / "deploy" / "vps" / "backup-datastores.sh",
]


def read_if_exists(path: Path, errors: list[str]) -> str:
    if not path.is_file():
        errors.append(f"Missing required file: {path.relative_to(ROOT)}")
        return ""
    return path.read_text(encoding="utf-8")


def extract_service_block(compose_text: str, service_name: str) -> str:
    pattern = rf"(?ms)^  {re.escape(service_name)}:\n(.*?)(?=^  \S|\Z)"
    match = re.search(pattern, compose_text)
    return match.group(1) if match else ""


def validate_vps_compose(errors: list[str]) -> None:
    compose_text = read_if_exists(ROOT / "deploy" / "compose" / "docker-compose.vps.yml", errors)
    if not compose_text:
        return

    for svc in INTERNAL_SERVICES_NO_PORTS:
        block = extract_service_block(compose_text, svc)
        if not block:
            errors.append(f"docker-compose.vps.yml missing service override: {svc}")
            continue
        if not re.search(r"^\s*ports:\s*!reset\s*\[\s*\]\s*$", block, re.MULTILINE):
            errors.append(f"docker-compose.vps.yml: service '{svc}' must set 'ports: !reset []'")

    if 'SOC_COOKIE_SECURE: "true"' not in compose_text:
        errors.append('docker-compose.vps.yml must enforce SOC_COOKIE_SECURE: "true"')

    for secret in REQUIRED_SECRETS:
        if f"${{{secret}:?" not in compose_text:
            errors.append(f"docker-compose.vps.yml missing fail-closed secret guard for {secret} (${{{secret}:?...}})")

    for required_svc in ("edge-proxy:", "node-exporter:", "cadvisor:"):
        if required_svc not in compose_text:
            errors.append(f"docker-compose.vps.yml missing required service: {required_svc}")

    # Verify every 'type: bind' volume entry sets 'create_host_path: false'
    lines = compose_text.splitlines()
    for idx, line in enumerate(lines):
        if line.strip() == "- type: bind":
            window = "\n".join(lines[idx : idx + 7])
            if "create_host_path: false" not in window:
                errors.append(f"docker-compose.vps.yml line {idx + 1}: bind mount missing create_host_path: false")


def validate_env_example(errors: list[str]) -> None:
    env_text = read_if_exists(ROOT / "deploy" / "compose" / ".env.vps.example", errors)
    if not env_text:
        return
    for secret in REQUIRED_SECRETS:
        if f"{secret}=" not in env_text:
            errors.append(f".env.vps.example missing secret key: {secret}")


def validate_caddyfile(errors: list[str]) -> None:
    caddy = read_if_exists(ROOT / "deploy" / "vps" / "edge" / "Caddyfile", errors)
    if not caddy:
        return
    for required in (
        "protocols tls1.3",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "remote_ip",
    ):
        if required not in caddy:
            errors.append(f"Caddyfile missing required directive: {required}")


def validate_prometheus_vps(errors: list[str]) -> None:
    prom_text = read_if_exists(ROOT / "deploy" / "observability" / "prometheus" / "prometheus.vps.yml", errors)
    if prom_text:
        for job in EXPECTED_PROM_JOBS:
            if not re.search(rf"^\s*-\s*job_name:\s*{re.escape(job)}\s*$", prom_text, re.MULTILINE):
                errors.append(f"prometheus.vps.yml missing scrape job: {job}")
        for rule_file in ("/etc/prometheus/alerts.yml", "/etc/prometheus/alerts.vps.yml"):
            if rule_file not in prom_text:
                errors.append(f"prometheus.vps.yml missing rule_files entry: {rule_file}")

    alerts_text = read_if_exists(ROOT / "deploy" / "observability" / "prometheus" / "alerts.vps.yml", errors)
    if alerts_text:
        for alert in EXPECTED_VPS_ALERTS:
            if not re.search(rf"^\s*-\s*alert:\s*{re.escape(alert)}\s*$", alerts_text, re.MULTILINE):
                errors.append(f"alerts.vps.yml missing alert rule: {alert}")
        for field in ("severity:", "category:", "summary:", "description:"):
            count = alerts_text.count(field)
            if count < len(EXPECTED_VPS_ALERTS):
                errors.append(
                    f"alerts.vps.yml has only {count} '{field}' entries (expected >= {len(EXPECTED_VPS_ALERTS)})"
                )


def validate_shell_scripts(errors: list[str]) -> None:
    for script in SHELL_SCRIPTS:
        if not script.is_file():
            continue
        res = subprocess.run(["bash", "-n", str(script)], capture_output=True, text=True, check=False)
        if res.returncode != 0:
            errors.append(f"bash -n failed for {script.relative_to(ROOT)}: {res.stderr.strip()}")


def main() -> int:
    errors: list[str] = []
    for path in REQUIRED_FILES:
        if not path.is_file():
            errors.append(f"Missing required OBS-007 file: {path.relative_to(ROOT)}")

    validate_vps_compose(errors)
    validate_env_example(errors)
    validate_caddyfile(errors)
    validate_prometheus_vps(errors)
    validate_shell_scripts(errors)

    if errors:
        print("[verify-vps-deployment] FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"[verify-vps-deployment] PASS — {len(REQUIRED_FILES)} files, "
        f"{len(INTERNAL_SERVICES_NO_PORTS)} internal port resets, {len(REQUIRED_SECRETS)} fail-closed secrets, "
        f"{len(EXPECTED_PROM_JOBS)} scrape jobs, {len(EXPECTED_VPS_ALERTS)} host/container alert rules verified."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
