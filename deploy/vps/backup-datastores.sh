#!/usr/bin/env bash
# SecureCloud Encrypted Datastore & PKI Backup Script (OBS-007)
# Dumps PostgreSQL, ClickHouse audit schema/metadata, and CA/PKI directory into
# an AES-256-CBC (PBKDF2) encrypted tarball with retention pruning.
#
# Required env:
#   BACKUP_PASSPHRASE  Passphrase used for AES-256 encryption (fails closed if unset)
# Optional env:
#   COMPOSE_PROJECT    Docker Compose project name (default: securecloud)
#   BACKUP_DIR         Output directory (default: /var/backups/securecloud)
#   PKI_DIR            PKI directory to archive (default: deploy/dev-pki/ca)
#   RETENTION_DAYS     Delete encrypted backups older than N days (default: 14)

set -euo pipefail

if [[ -z "${BACKUP_PASSPHRASE:-}" ]]; then
  echo "[backup-datastores] ERROR: BACKUP_PASSPHRASE must be set (refusing unencrypted backup)." >&2
  exit 1
fi

COMPOSE_PROJECT="${COMPOSE_PROJECT:-securecloud}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/securecloud}"
PKI_DIR="${PKI_DIR:-deploy/dev-pki/ca}"
RETENTION_DAYS="${RETENTION_DAYS:-14}"
TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"

PG_CONTAINER="${COMPOSE_PROJECT}-postgres-1"
CH_CONTAINER="${COMPOSE_PROJECT}-clickhouse-1"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

umask 077
mkdir -p "${BACKUP_DIR}"
ARCHIVE_PATH="${BACKUP_DIR}/securecloud-backup-${TIMESTAMP}.tar.gz.enc"

echo "[backup-datastores] 1/4 Dumping PostgreSQL (${PG_CONTAINER})..."
docker exec "${PG_CONTAINER}" pg_dumpall -U "${POSTGRES_ADMIN_USER:-postgres}" > "${WORK_DIR}/postgres_all.sql"

echo "[backup-datastores] 2/4 Exporting ClickHouse audit schema (${CH_CONTAINER})..."
docker exec "${CH_CONTAINER}" clickhouse-client \
  --user "${CLICKHOUSE_ADMIN_USER:-default}" \
  --password "${CLICKHOUSE_ADMIN_PASSWORD:?CLICKHOUSE_ADMIN_PASSWORD must be set}" \
  --query "SHOW CREATE TABLE securecloud_audit.audit_events" > "${WORK_DIR}/clickhouse_audit_schema.sql"

echo "[backup-datastores] 3/4 Archiving PKI CA (${PKI_DIR})..."
if [[ -d "${PKI_DIR}" ]]; then
  tar -C "$(dirname "${PKI_DIR}")" -cf "${WORK_DIR}/pki_ca.tar" "$(basename "${PKI_DIR}")"
fi

echo "[backup-datastores] 4/4 Encrypting backup bundle (AES-256-CBC PBKDF2)..."
tar -C "${WORK_DIR}" -czf - . | \
  openssl enc -aes-256-cbc -pbkdf2 -salt -pass env:BACKUP_PASSPHRASE -out "${ARCHIVE_PATH}"

chmod 600 "${ARCHIVE_PATH}"
echo "[backup-datastores] Backup created: ${ARCHIVE_PATH}"

echo "[backup-datastores] Pruning encrypted backups older than ${RETENTION_DAYS} days..."
find "${BACKUP_DIR}" -type f -name 'securecloud-backup-*.tar.gz.enc' -mtime "+${RETENTION_DAYS}" -delete

echo "[backup-datastores] Backup run complete."
