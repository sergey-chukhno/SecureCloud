# SecureCloud Hardened VPS Production Deployment Runbook (`OBS-007`)

This runbook deploys SecureCloud with the hardened production Compose overlay (`docker-compose.vps.yml`), Caddy 2.8 TLS 1.3 edge reverse proxy, fail-closed secrets, UFW + Fail2Ban host hardening, and host/container saturation monitoring (`node-exporter` + `cadvisor`).

---

## 1. Hardware Sizing & Environment Profiles

### Standard Public Production VPS (Recommended)
- **OS:** Ubuntu 24.04 LTS (64-bit)
- **CPU / RAM / Disk:** `4 vCPU` | `8 GiB RAM` | `80 GiB NVMe`
- **Network:** Public IPv4/IPv6 + DNS records (`api.<domain>`, `soc.<domain>`, `grafana.<domain>`)
- **TLS Mode:** `EDGE_TLS_MODE=<your-ops-email>` (free automatic Let's Encrypt ACME certificates)

### Compact / Private-Network VPS Note (e.g., `8 GiB RAM | 10 GiB Disk`, Cockpit `:9101`)
- **`8 GiB RAM`** is comfortable for the full microservice + observability stack with the cgroup memory limits defined in `docker-compose.vps.yml`.
- **`10 GiB Disk` is too tight to compile C++20 Docker builder images on-host** (builder layers + 4 datastores + observability volumes exceed 10 GiB). Check free space first (`df -h`). On a 10 GiB disk, either:
  - Test only the lightweight edge + observability + SOC HUD stack, **or**
  - Build/push runtime images externally (e.g., GHCR) and `docker compose pull` only minimal runtime images.
- **Private RFC 1918 IP (e.g., `10.60.4.160`):** Use `EDGE_TLS_MODE=internal`, `SOC_DOMAIN=https://10.60.4.160:8444`, `GRAFANA_DOMAIN=https://10.60.4.160:8445` (Let's Encrypt cannot validate private IPs over public HTTP-01).
- **Cockpit on `:9101`:** The VPS overlay strips `gateway:9101` (metrics) from host ports so it **does not conflict with Cockpit `:9101`**. Pass `--allow-port 9101/tcp` to `harden-vps.sh` if you need to keep Cockpit reachable.

---

## 2. Step-by-Step Deployment

### 2.1 Install Docker Engine + Compose v2 (Ubuntu 24.04)
```bash
sudo apt-get update && sudo apt-get install -y ca-certificates curl
sudo install -m 0755 -d /etc/apt/keyrings
# Follow Docker's official Ubuntu repo setup, then install:
sudo apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo usermod -aG docker "$USER"
```

### 2.2 Harden the Host (Preview with `--dry-run` First)
```bash
# Always preview firewall/SSH changes before applying!
sudo bash deploy/vps/harden-vps.sh --dry-run
# Add --allow-port 9101/tcp if keeping Cockpit UI reachable:
sudo bash deploy/vps/harden-vps.sh --allow-port 9101/tcp
```
What this configures:
- **SSH drop-in** (`/etc/ssh/sshd_config.d/99-securecloud-hardening.conf`): disables root login, password auth, X11/agent forwarding, sets `MaxAuthTries 3`.
- **UFW default-deny inbound firewall**: allows only `22/tcp` (rate-limited), `80/tcp`, `443/tcp`, `8443/tcp` (+ any `--allow-port`).
- **Fail2Ban** (`/etc/fail2ban/jail.local`): bans repeated SSH brute-force IPs via `ufw`.
- **Kernel `sysctl`** (`/etc/sysctl.d/99-securecloud-hardening.conf`): SYN cookies, reverse-path filtering, disables ICMP redirects/source routing, increases `somaxconn`.
- **`unattended-upgrades`**: automatic OS security patches.

> **Important:** Verify key-based SSH login works in a **second terminal** before closing your current session.

### 2.3 Generate Fail-Closed Production Secrets (Mode `600`)
```bash
bash deploy/vps/generate-vps-secrets.sh deploy/compose/.env.vps
chmod 600 deploy/compose/.env.vps
```
Edit `deploy/compose/.env.vps` to set:
- `SOC_DOMAIN`, `GRAFANA_DOMAIN`, `EDGE_TLS_MODE`, `EDGE_ACME_EMAIL`
- `SOC_ALLOWED_IPS` (restrict strictly to your WireGuard/Tailscale CIDR or static admin IP)
- Optional Alertmanager channels (`ALERTMANAGER_WEBHOOK_URL`, `ALERTMANAGER_TELEGRAM_*`, `ALERTMANAGER_SMTP_*`)

### 2.4 Provision PKI with Hostname / IP SAN
```bash
GATEWAY_EXTRA_SANS="DNS:api.example.com" bash scripts/generate-dev-pki.sh
# For production HA/auto-rotation, replace with Vault PKI / SPIFFE (Phase 9 INFRA-002).
```

### 2.5 Start the Hardened Stack & Enable Boot Persistence
```bash
docker compose \
  -f deploy/compose/docker-compose.yml \
  -f deploy/compose/docker-compose.observability.yml \
  -f deploy/compose/docker-compose.vps.yml \
  --env-file deploy/compose/.env.vps up -d

sudo cp deploy/vps/systemd/securecloud.service /etc/systemd/system/securecloud.service
sudo systemctl daemon-reload
sudo systemctl enable securecloud.service
```

---

## 3. Admin VPN Access (WireGuard / Tailscale)
On a **public cloud VPS**, put `SOC_ALLOWED_IPS` behind a private overlay VPN:
- **WireGuard (`wg0`, e.g. `10.8.0.0/24`):** Install `wireguard`, bind admin UIs or allowlist `10.8.0.0/24` in `SOC_ALLOWED_IPS`.
- **Tailscale:** Even faster zero-config WireGuard mesh (`tailscale up`); allowlist `100.64.0.0/10` or your admin device's `100.x.y.z/32`.
On an **already-private lab VPS** (like `10.60.4.160`), WireGuard is optional — restrict `SOC_ALLOWED_IPS` to your workstation/lab subnet instead.

---

## 4. Post-Deployment Verification Checklist
```bash
# 1. Confirm ONLY gateway:8443 and edge-proxy publish host ports
docker compose -f deploy/compose/docker-compose.yml \
  -f deploy/compose/docker-compose.observability.yml \
  -f deploy/compose/docker-compose.vps.yml \
  --env-file deploy/compose/.env.vps ps

# 2. Verify TLS 1.3 + security headers on SOC HUD
curl -sk --tlsv1.3 -D - -o /dev/null https://127.0.0.1:8444/

# 3. Confirm Prometheus scrapes all 9 targets (7 app/obs + node-exporter + cadvisor) and loads 20 rules
docker exec securecloud-prometheus-1 wget -qO- http://127.0.0.1:9090/api/v1/targets
docker exec securecloud-prometheus-1 wget -qO- http://127.0.0.1:9090/api/v1/rules

# 4. Run firewall & Fail2Ban status checks
sudo ufw status verbose
sudo fail2ban-client status sshd
```

---

## 5. Encrypted Backups, Restore Drill & Rollback

### Encrypted Backup (Recommended Daily Cron)
```bash
export BACKUP_PASSPHRASE="your-offline-stored-passphrase"
export CLICKHOUSE_ADMIN_PASSWORD="$(grep '^CLICKHOUSE_ADMIN_PASSWORD=' deploy/compose/.env.vps | cut -d= -f2-)"
bash deploy/vps/backup-datastores.sh
```

### Restore Drill (Verify Periodically)
```bash
openssl enc -d -aes-256-cbc -pbkdf2 -pass env:BACKUP_PASSPHRASE \
  -in /var/backups/securecloud/securecloud-backup-<TS>.tar.gz.enc | tar -tzvf -
```

### Rollback
```bash
git checkout <previous-known-good-tag>
docker compose -f deploy/compose/docker-compose.yml \
  -f deploy/compose/docker-compose.observability.yml \
  -f deploy/compose/docker-compose.vps.yml \
  --env-file deploy/compose/.env.vps up -d --build
```
