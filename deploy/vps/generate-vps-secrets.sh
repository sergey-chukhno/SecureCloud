#!/usr/bin/env bash
# SecureCloud VPS Secret Generator (OBS-007)
# Copies deploy/compose/.env.vps.example and replaces every placeholder with
# fresh 256-bit/192-bit cryptographic randomness via `openssl rand`, enforcing chmod 600.
#
# Usage:
#   bash deploy/vps/generate-vps-secrets.sh [OUTPUT_PATH] [--force]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TEMPLATE="${REPO_ROOT}/deploy/compose/.env.vps.example"
OUTPUT="${REPO_ROOT}/deploy/compose/.env.vps"
FORCE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --force)
      FORCE=1
      shift
      ;;
    -h|--help)
      sed -n '2,7p' "$0"
      exit 0
      ;;
    *)
      OUTPUT="$1"
      shift
      ;;
  esac
done

if [[ ! -f "${TEMPLATE}" ]]; then
  echo "[generate-vps-secrets] ERROR: Template not found: ${TEMPLATE}" >&2
  exit 1
fi

if [[ -e "${OUTPUT}" && "${FORCE}" -ne 1 ]]; then
  echo "[generate-vps-secrets] ERROR: ${OUTPUT} already exists (pass --force to overwrite)." >&2
  exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
  echo "[generate-vps-secrets] ERROR: openssl is required." >&2
  exit 1
fi

umask 077
mkdir -p "$(dirname "${OUTPUT}")"
TMP_OUT="$(mktemp "${OUTPUT}.tmp.XXXXXX")"
trap 'rm -f "${TMP_OUT}"' EXIT

PLACEHOLDER="CHANGE_ME_RUN_GENERATE_VPS_SECRETS_SH"
while IFS= read -r line || [[ -n "${line}" ]]; do
  if [[ "${line}" == *"=${PLACEHOLDER}" ]]; then
    key="${line%%=*}"
    if [[ "${key}" == "SOC_SESSION_SECRET" ]]; then
      secret="$(openssl rand -hex 32)"
    else
      secret="$(openssl rand -hex 24)"
    fi
    printf '%s=%s\n' "${key}" "${secret}" >> "${TMP_OUT}"
  else
    printf '%s\n' "${line}" >> "${TMP_OUT}"
  fi
done < "${TEMPLATE}"

chmod 600 "${TMP_OUT}"
mv "${TMP_OUT}" "${OUTPUT}"

echo "[generate-vps-secrets] Wrote hardened secrets file (mode 600): ${OUTPUT}"
echo "[generate-vps-secrets] Next: review SOC_DOMAIN, GRAFANA_DOMAIN, EDGE_TLS_MODE, and SOC_ALLOWED_IPS."
