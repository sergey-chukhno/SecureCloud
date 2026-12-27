#!/usr/bin/env bash
# SecureCloud Ubuntu 24.04 LTS Host Hardening Bootstrap (OBS-007)
# Idempotent script configuring SSH hardening, UFW default-deny firewall,
# Fail2Ban, kernel sysctl parameters, and unattended security upgrades.
#
# Usage:
#   sudo bash deploy/vps/harden-vps.sh [--dry-run] [--ssh-port 22] [--allow-port 9101/tcp ...]
#   EXTRA_UFW_PORTS="9101/tcp" sudo bash deploy/vps/harden-vps.sh --dry-run

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DRY_RUN=0
SSH_PORT=22
ALLOW_PORTS=()

if [[ -n "${EXTRA_UFW_PORTS:-}" ]]; then
  for port_spec in ${EXTRA_UFW_PORTS}; do
    ALLOW_PORTS+=("${port_spec}")
  done
fi

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run)
      DRY_RUN=1
      shift
      ;;
    --ssh-port)
      SSH_PORT="${2:?--ssh-port requires a port number}"
      shift 2
      ;;
    --allow-port)
      ALLOW_PORTS+=("${2:?--allow-port requires a port/proto spec, e.g. 9101/tcp}")
      shift 2
      ;;
    -h|--help)
      sed -n '2,9p' "$0"
      exit 0
      ;;
    *)
      echo "[harden-vps] ERROR: Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

run() {
  if [[ "${DRY_RUN}" -eq 1 ]]; then
    echo "[DRY-RUN] $*"
  else
    "$@"
  fi
}

echo "[harden-vps] Starting Ubuntu 24.04 hardening (dry_run=${DRY_RUN}, ssh_port=${SSH_PORT})..."

if [[ "${DRY_RUN}" -eq 0 && "$(id -u)" -ne 0 ]]; then
  echo "[harden-vps] ERROR: Run as root or with sudo (or pass --dry-run)." >&2
  exit 1
fi

echo "[harden-vps] 1/5 Installing security packages (ufw, fail2ban, unattended-upgrades, openssl)..."
run apt-get update -qq
run env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
  ufw fail2ban unattended-upgrades openssl ca-certificates curl

echo "[harden-vps] 2/5 Applying SSH hardening drop-in..."
SSHD_DROPIN="/etc/ssh/sshd_config.d/99-securecloud-hardening.conf"
if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[DRY-RUN] Write ${SSHD_DROPIN} (PermitRootLogin no, PasswordAuthentication no, MaxAuthTries 3, X11Forwarding no)"
else
  install -d -m 0755 /etc/ssh/sshd_config.d
  cat > "${SSHD_DROPIN}" <<'EOF'
# SecureCloud SSH hardening (OBS-007)
PermitRootLogin no
PasswordAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
X11Forwarding no
AllowAgentForwarding no
ClientAliveInterval 300
ClientAliveCountMax 2
EOF
  sshd -t
  systemctl reload ssh || systemctl reload sshd || true
fi

echo "[harden-vps] 3/5 Configuring UFW default-deny inbound firewall..."
run ufw default deny incoming
run ufw default allow outgoing
run ufw limit "${SSH_PORT}/tcp" comment "SSH rate-limited"
run ufw allow 80/tcp comment "HTTP ACME / HTTPS redirect"
run ufw allow 443/tcp comment "Caddy TLS 1.3 edge"
run ufw allow 8443/tcp comment "SecureCloud Gateway TLS 1.3 API"

for extra_port in "${ALLOW_PORTS[@]+"${ALLOW_PORTS[@]}"}"; do
  run ufw allow "${extra_port}" comment "Operator-specified extra port"
done

run ufw --force enable
run ufw status verbose

echo "[harden-vps] 4/5 Installing Fail2Ban policy and kernel sysctl parameters..."
run install -m 0644 "${SCRIPT_DIR}/fail2ban/jail.local" /etc/fail2ban/jail.local
run systemctl enable --now fail2ban
run systemctl restart fail2ban

run install -m 0644 "${SCRIPT_DIR}/sysctl/99-securecloud-hardening.conf" /etc/sysctl.d/99-securecloud-hardening.conf
run sysctl --system

echo "[harden-vps] 5/5 Enabling automatic unattended security upgrades..."
if [[ "${DRY_RUN}" -eq 1 ]]; then
  echo "[DRY-RUN] Enable unattended-upgrades systemd service"
else
  dpkg-reconfigure -f noninteractive unattended-upgrades || true
  systemctl enable --now unattended-upgrades
fi

echo "[harden-vps] Hardening complete."
