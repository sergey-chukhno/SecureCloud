#!/bin/sh
set -eu

# SecureCloud Multi-Channel Alertmanager Entrypoint (OBS-004)
# Renders /tmp/alertmanager.yml from environment variables so zero secrets are stored in Git.
# Supported optional channels (can be enabled individually or all simultaneously):
#   - Webhook (e.g. https://play.svix.com/in/<id>, Discord/Slack, or SOC webhook):
#       ALERTMANAGER_WEBHOOK_URL
#   - Telegram Bot:
#       ALERTMANAGER_TELEGRAM_BOT_TOKEN
#       ALERTMANAGER_TELEGRAM_CHAT_ID
#   - Email SMTP:
#       ALERTMANAGER_SMTP_SMARTHOST (e.g. smtp.gmail.com:587)
#       ALERTMANAGER_SMTP_FROM
#       ALERTMANAGER_EMAIL_TO
#       ALERTMANAGER_SMTP_USERNAME (optional)
#       ALERTMANAGER_SMTP_PASSWORD (optional)

CONFIG_PATH="/tmp/alertmanager.yml"

WEBHOOK_URL="${ALERTMANAGER_WEBHOOK_URL:-}"
TG_TOKEN="${ALERTMANAGER_TELEGRAM_BOT_TOKEN:-}"
TG_CHAT_ID="${ALERTMANAGER_TELEGRAM_CHAT_ID:-}"
SMTP_SMARTHOST="${ALERTMANAGER_SMTP_SMARTHOST:-}"
SMTP_FROM="${ALERTMANAGER_SMTP_FROM:-}"
SMTP_USER="${ALERTMANAGER_SMTP_USERNAME:-}"
SMTP_PASS="${ALERTMANAGER_SMTP_PASSWORD:-}"
EMAIL_TO="${ALERTMANAGER_EMAIL_TO:-}"

# Escape backslashes and double quotes for safe YAML double-quoted strings.
yaml_escape() {
    printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'
}

write_receiver_channels() {
    if [ -n "${WEBHOOK_URL}" ]; then
        cat <<EOF
    webhook_configs:
      - url: "$(yaml_escape "${WEBHOOK_URL}")"
        send_resolved: true
EOF
    fi

    if [ -n "${TG_TOKEN}" ] && [ -n "${TG_CHAT_ID}" ]; then
        cat <<EOF
    telegram_configs:
      - bot_token: "$(yaml_escape "${TG_TOKEN}")"
        chat_id: ${TG_CHAT_ID}
        parse_mode: "HTML"
        send_resolved: true
        message: >-
          <b>[{{ .Status | toUpper }}]</b> {{ .CommonLabels.alertname }}<br/>
          <b>Severity:</b> {{ .CommonLabels.severity }} | <b>Category:</b> {{ .CommonLabels.category }}<br/>
          <b>Service:</b> {{ .CommonLabels.service }}<br/>
          {{ range .Alerts }}• {{ .Annotations.summary }}<br/>{{ .Annotations.description }}<br/>{{ end }}
EOF
    fi

    if [ -n "${SMTP_SMARTHOST}" ] && [ -n "${SMTP_FROM}" ] && [ -n "${EMAIL_TO}" ]; then
        cat <<EOF
    email_configs:
      - to: "$(yaml_escape "${EMAIL_TO}")"
        send_resolved: true
        headers:
          Subject: "[SecureCloud {{ .Status | toUpper }}] {{ .CommonLabels.severity }} - {{ .CommonLabels.alertname }}"
EOF
    fi
}

{
    cat <<EOF
global:
  resolve_timeout: 5m
EOF

    if [ -n "${SMTP_SMARTHOST}" ] && [ -n "${SMTP_FROM}" ]; then
        cat <<EOF
  smtp_smarthost: "$(yaml_escape "${SMTP_SMARTHOST}")"
  smtp_from: "$(yaml_escape "${SMTP_FROM}")"
  smtp_require_tls: true
EOF
        if [ -n "${SMTP_USER}" ] && [ -n "${SMTP_PASS}" ]; then
            cat <<EOF
  smtp_auth_username: "$(yaml_escape "${SMTP_USER}")"
  smtp_auth_password: "$(yaml_escape "${SMTP_PASS}")"
EOF
        fi
    fi

    cat <<EOF

route:
  group_by: ["alertname", "service", "category"]
  group_wait: 10s
  group_interval: 30s
  repeat_interval: 1h
  receiver: default-webhook
  routes:
    - matchers:
        - category = "security"
        - severity = "critical"
      receiver: security-critical
      group_wait: 5s
      repeat_interval: 15m
    - matchers:
        - severity = "critical"
      receiver: sre-critical
      group_wait: 10s
      repeat_interval: 30m
    - matchers:
        - severity = "warning"
      receiver: warnings

inhibit_rules:
  - source_matchers:
      - alertname = "SecureCloudServiceDown"
    target_matchers:
      - severity = "warning"
    equal: ["service"]

receivers:
  - name: default-webhook
EOF
    write_receiver_channels
    printf '  - name: security-critical\n'
    write_receiver_channels
    printf '  - name: sre-critical\n'
    write_receiver_channels
    printf '  - name: warnings\n'
    write_receiver_channels
} > "${CONFIG_PATH}"

exec /bin/alertmanager \
    --config.file="${CONFIG_PATH}" \
    --storage.path=/alertmanager \
    --web.listen-address=:9093
