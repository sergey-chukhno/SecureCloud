#!/usr/bin/env python3
"""
SecureCloud Ed25519 TUF-Style Release Manifest Generator & Signer (CLIENT-016)

Generates a canonical update-manifest.json matching UpdateManifest::canonical_payload()
and signs it with an Ed25519 private key via OpenSSL 3.x (zero third-party Python deps).

Usage:
  python3 scripts/sign-release-manifest.py \
    --version 1.0.0 \
    --platform macos-arm64 \
    --artifact path/to/SecureCloud-1.0.0-macos-arm64.dmg \
    --url https://github.com/sergey-chukhno/SecureCloud/releases/download/v1.0.0/SecureCloud-1.0.0-macos-arm64.dmg \
    --private-key-pem /path/to/ed25519-release.pem \
    --output update-manifest.json
"""

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
import time


def sha256_file(path: str) -> tuple[str, int]:
    h = hashlib.sha256()
    total = 0
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
            total += len(chunk)
    return h.hexdigest().lower(), total


def canonical_payload(manifest: dict) -> bytes:
    lines = [
        "v1",
        f"version={manifest['version']}",
        f"channel={manifest['release_channel']}",
        f"platform={manifest['platform']}",
        f"published_at={manifest['published_at_unix_sec']}",
        f"expires_at={manifest['expires_at_unix_sec']}",
        f"artifact_url={manifest['artifact_url']}",
        f"artifact_sha256={manifest['artifact_sha256_hex'].lower()}",
        f"artifact_size={manifest['artifact_size_bytes']}",
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def find_openssl_binary() -> str:
    # Prefer OpenSSL 3.x over macOS's default /usr/bin/openssl (LibreSSL lacks pkeyutl -rawin for Ed25519)
    candidates = [
        os.environ.get("OPENSSL_BIN", ""),
        "/opt/homebrew/opt/openssl@3/bin/openssl",
        "/usr/local/opt/openssl@3/bin/openssl",
        r"C:\msys64\ucrt64\bin\openssl.exe",
    ]
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return "openssl"


def sign_ed25519(payload: bytes, private_key_pem: str) -> str:
    openssl_bin = find_openssl_binary()
    with tempfile.NamedTemporaryFile(delete=False) as msg_f, tempfile.NamedTemporaryFile(delete=False) as sig_f:
        msg_path = msg_f.name
        sig_path = sig_f.name
        msg_f.write(payload)
    try:
        proc = subprocess.run(
            [
                openssl_bin,
                "pkeyutl",
                "-sign",
                "-inkey",
                private_key_pem,
                "-rawin",
                "-in",
                msg_path,
                "-out",
                sig_path,
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"{openssl_bin} pkeyutl -sign failed (rc={proc.returncode}): {proc.stderr.strip()}")
        with open(sig_path, "rb") as f:
            sig_bytes = f.read()
        if len(sig_bytes) != 64:
            raise RuntimeError(f"Expected 64-byte Ed25519 signature, got {len(sig_bytes)} bytes")
        return sig_bytes.hex()
    finally:
        for p in (msg_path, sig_path):
            if os.path.exists(p):
                os.unlink(p)


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate and sign SecureCloud Ed25519 update-manifest.json")
    parser.add_argument("--version", required=True, help="Release SemVer (e.g. 1.0.0)")
    parser.add_argument("--channel", default="stable", help="Release channel (default: stable)")
    parser.add_argument("--platform", required=True, help="Target platform (macos-arm64, windows-x64, linux-x64)")
    parser.add_argument("--artifact", required=True, help="Path to release installer artifact")
    parser.add_argument("--url", required=True, help="HTTPS download URL for the artifact")
    parser.add_argument("--ttl-days", type=int, default=30, help="Manifest expiration window in days (default: 30)")
    parser.add_argument("--private-key-pem", default="", help="Path to Ed25519 private key PEM (optional for dry-run)")
    parser.add_argument("--output", required=True, help="Output manifest JSON file path")
    args = parser.parse_args()

    if not args.url.startswith("https://"):
        raise SystemExit("ERROR: --url must strictly use https://")

    digest_hex, size_bytes = sha256_file(args.artifact)
    now_sec = int(time.time())
    expires_sec = now_sec + (args.ttl_days * 86400)

    manifest = {
        "version": args.version.lstrip("vV"),
        "release_channel": args.channel,
        "platform": args.platform,
        "published_at_unix_sec": now_sec,
        "expires_at_unix_sec": expires_sec,
        "artifact_url": args.url,
        "artifact_sha256_hex": digest_hex,
        "artifact_size_bytes": size_bytes,
        "signature_hex": "",
    }

    if args.private_key_pem:
        payload = canonical_payload(manifest)
        manifest["signature_hex"] = sign_ed25519(payload, args.private_key_pem)
    else:
        manifest["signature_hex"] = "0" * 128  # Unsigned dry-run placeholder

    with open(args.output, "w", encoding="utf-8") as out_f:
        json.dump(manifest, out_f, indent=2)
        out_f.write("\n")

    mode = "SIGNED (Ed25519)" if args.private_key_pem else "UNSIGNED DRY-RUN"
    print(f"[sign-release-manifest] Wrote {args.output} ({mode}, sha256={digest_hex[:16]}..., size={size_bytes} B)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
