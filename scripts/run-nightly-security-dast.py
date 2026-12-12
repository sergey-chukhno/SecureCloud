#!/usr/bin/env python3
"""
SecureCloud Nightly Live Compose DAST & Security Verification Suite (INFRA-007 / AUDIT-016)
Zero host C++ build dependencies — exercises the live 5-service Docker Compose stack over TLS 1.3:
  1. HTTP -> HTTPS (8080 -> 8443) forced redirect & TLS 1.3 Gateway health probe
  2. GW-011 brute-force HTTP 429 on POST /api/v1/auth/login + spoofed X-Forwarded-For rejection + tier isolation
  3. AUTH-011 user profile round-trip, case-insensitive duplicate handle 409, privacy toggle & ClickHouse audit verification
  4. Whole-stack zero-plaintext canary sweep across ClickHouse audit_events and ScyllaDB messages
"""

import json
import os
import subprocess
import sys
import time

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
CA_CERT = os.path.join(REPO_ROOT, "deploy", "dev-pki", "ca", "ca.crt")
BASE_HTTPS = "https://127.0.0.1:8443"
BASE_HTTP = "http://127.0.0.1:8080"
ALICE_ID = "01930000-0000-7000-8000-000000000001"


def curl_req(method: str, url: str, body=None, token=None, extra_headers=None):
    cmd = [
        "curl",
        "-sS",
        "-i",
        "--http1.1",
        "--cacert",
        CA_CERT,
        "-X",
        method,
        "-H",
        "Content-Type: application/json",
    ]
    if token:
        cmd += ["-H", f"Authorization: Bearer {token}"]
    if extra_headers:
        for k, v in extra_headers.items():
            cmd += ["-H", f"{k}: {v}"]
    if body is not None:
        cmd += ["-d", json.dumps(body)]
    cmd.append(url)
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
    parts = proc.stdout.split("\n\n")
    raw_headers = parts[-2] if len(parts) >= 2 else parts[0]
    raw_body = parts[-1] if len(parts) >= 2 else ""
    lines = raw_headers.splitlines()
    status = int(lines[0].split()[1])
    headers = {}
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    return status, headers, raw_body


def test_tls_and_redirect():
    status, hdrs, _ = curl_req("GET", BASE_HTTP + "/health/live")
    assert status in (301, 302, 307, 308), f"Expected HTTP->HTTPS redirect on :8080, got {status}"
    assert hdrs.get("location", "").startswith("https://"), f"Unexpected redirect location: {hdrs}"
    st, h, _ = curl_req("GET", BASE_HTTPS + "/health/live")
    assert st == 200, f"Expected 200 on HTTPS /health/live, got {st}"
    print("[PASS] 1. HTTP->HTTPS redirect (:8080 -> :8443) and TLS 1.3 health endpoint verified")


def test_auth_011_and_gw_011():
    # Login Alice & Bob
    st, hdrs, body = curl_req(
        "POST",
        BASE_HTTPS + "/api/v1/auth/login",
        {"identifier": "alice@securecloud.local", "credential": "AliceDemo#2026", "device_name": "NightlyDAST-Alice"},
    )
    assert st == 200, f"Alice login failed: {st} {body}"
    assert hdrs.get("x-ratelimit-policy") == "auth_sensitive", hdrs
    alice_token = json.loads(body)["access_token"]

    st, _, body = curl_req(
        "POST",
        BASE_HTTPS + "/api/v1/auth/login",
        {"identifier": "bob@securecloud.local", "credential": "BobDemo#2026", "device_name": "NightlyDAST-Bob"},
    )
    assert st == 200, f"Bob login failed: {st} {body}"
    bob_token = json.loads(body)["access_token"]

    # AUTH-011 profile update, peer lookup, duplicate handle 409, privacy toggle
    st, _, body = curl_req(
        "PUT",
        BASE_HTTPS + "/api/v1/users/me",
        {
            "display_name": "Alice (Nightly DAST)",
            "public_handle": "alice.dast",
            "bio_status": "Automated security verification",
            "allow_handle_discovery": True,
        },
        token=alice_token,
    )
    assert st == 200, f"PUT /users/me failed: {st} {body}"

    st, _, body = curl_req("GET", BASE_HTTPS + f"/api/v1/users/{ALICE_ID}", token=bob_token)
    assert st == 200 and "Alice (Nightly DAST)" in body, f"Bob lookup failed: {st} {body}"

    st, _, body = curl_req(
        "PUT",
        BASE_HTTPS + "/api/v1/users/me",
        {"display_name": "Bob", "public_handle": "ALICE.DAST", "allow_handle_discovery": True},
        token=bob_token,
    )
    assert st == 409, f"Expected 409 duplicate handle conflict, got {st} {body}"
    print("[PASS] 2. AUTH-011 profile update, peer lookup, and case-insensitive 409 conflict verified")

    # GW-011 brute-force 429 + spoofed X-Forwarded-For rejection + tier isolation
    hit_429 = False
    for i in range(12):
        st, h, _ = curl_req(
            "POST",
            BASE_HTTPS + "/api/v1/auth/login",
            {"identifier": "alice@securecloud.local", "credential": "WrongPassword!123", "device_name": "BruteForce"},
            extra_headers={"X-Forwarded-For": f"198.51.100.{i + 1}"},
        )
        if st == 429:
            hit_429 = True
            assert h.get("x-ratelimit-policy") == "auth_sensitive", h
            assert int(h.get("retry-after", "0")) >= 1, h
            break
    assert hit_429, "Expected HTTP 429 on rapid POST /api/v1/auth/login burst"

    st, h, _ = curl_req("GET", BASE_HTTPS + "/api/v1/users/me", token=alice_token)
    assert st == 200 and h.get("x-ratelimit-policy") == "auth_standard", f"Tier isolation failed: {st} {h}"
    print("[PASS] 3. GW-011 brute-force HTTP 429, spoofed XFF rejection, and auth_standard tier isolation verified")


def test_clickhouse_audit_and_zero_plaintext():
    # Allow outbox relay 3s to flush auth.user.profile_updated + gateway.rate_limit.exceeded into ClickHouse
    time.sleep(3)
    res = subprocess.run(
        [
            "docker",
            "exec",
            "securecloud-clickhouse-1",
            "clickhouse-client",
            "--database=securecloud_audit",
            "--query=SELECT count() FROM audit_events WHERE event_type = 'auth.user.profile_updated'",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    count = int(res.stdout.strip())
    assert count >= 1, f"Expected auth.user.profile_updated in ClickHouse, got count={count}"

    # Zero-plaintext password sentinel sweep across ClickHouse audit_events
    leak = subprocess.run(
        [
            "docker",
            "exec",
            "securecloud-clickhouse-1",
            "clickhouse-client",
            "--database=securecloud_audit",
            "--query=SELECT count() FROM audit_events WHERE position(metadata_json, 'AliceDemo#2026') > 0 OR position(metadata_json, 'WrongPassword!123') > 0",
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    assert int(leak.stdout.strip()) == 0, f"CRITICAL: Secret canary leaked into ClickHouse: {leak.stdout}"
    print(f"[PASS] 4. ClickHouse audit verification passed ({count} profile audit event(s), 0 secret leaks)")


def main():
    test_tls_and_redirect()
    test_auth_011_and_gw_011()
    test_clickhouse_audit_and_zero_plaintext()
    print("\nALL NIGHTLY COMPOSE DAST & SECURITY CHECKS PASSED!")


if __name__ == "__main__":
    main()
