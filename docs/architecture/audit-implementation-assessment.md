# SecureCloud Audit Service — Implementation Assessment & Operational Runbooks (M6)

## 1. Implementation Assessment
All M6 milestones (`AUDIT-001` through `AUDIT-016`) are implemented, unit-tested, and verified end-to-end across all four platform producers (`gateway`, `auth`, `messaging`, `files`) over real mTLS gRPC.

| Capability | Authoritative Component(s) | Verification Suite | Status |
|---|---|---|---|
| Append-Only ClickHouse Schema & 36-Month TTL | `001_create_audit_events_table.sql`, `SchemaInitializer`, `AppendOnlySqlGuard` | `securecloud_audit_retention_integration_test`, `AUDIT-016-T06` | Verified |
| mTLS Identity Enforcement & Anti-Impersonation | `GrpcProducerIdentityValidator`, `InternalSecurityEventRecorder`, `AntiRecursionGuard` | `securecloud_audit_internal_security_integration_test`, `AUDIT-016-T05` | Verified |
| Zero-Plaintext / Secret Rejection | `SensitiveDataGuard`, `AuditEventValidator` | `AUDIT-016-T05` | Verified |
| Idempotent Deduplication & Ambiguous Timeout Rollback | `BoundedDeduplicationCache`, `AuditIngestionService`, `InsertWorkerPool` | `securecloud_audit_ingestion_failure_injection_test`, `AUDIT-016-T04` | Verified |
| Graceful Drain & In-Flight Flush | `AuditServiceImpl::set_draining`, `AuditIngestionPipeline::shutdown` | `securecloud_audit_graceful_shutdown_integration_test`, `AUDIT-016-T04` | Verified |
| Gateway WAL File Spool Outage Survival | `FileSpoolPendingStore`, `AuditDeliveryDispatcher` | `securecloud_gateway_audit_integration_test`, `AUDIT-016-T04` | Verified |
| Auth / Files / Messaging Outbox Durability | `AuthOutboxWorker`, `MessagingOutboxDeliveryConsumer` | `securecloud_auth_outbox_transaction_test`, `securecloud_messaging_audit_outbox_integration_test` | Verified |
| Scoped Query Authorizer, Keyset Pagination & Bulkhead | `AuditQueryAuthorizer`, `AuditPageCursorCodec`, `QueryBulkheadLimiter` | `securecloud_audit_query_integration_test`, `AUDIT-016-T03`, `AUDIT-016-T05`, `AUDIT-016-T06` | Verified |
| Lock-Free Low-Cardinality OpenMetrics | `AuditMetrics` | `securecloud_audit_metrics_concurrency_test`, `AUDIT-016-T06` | Verified |

---

## 2. Operational Runbooks

### Runbook A: Outbox Quarantine Triage & Replay (Auth / Files / Messaging)
**Trigger:** Alert on `outbox_quarantined_events_total > 0` or diagnostic warning `Outbox event quarantined`.
1. **Inspect Quarantined Rows (Metadata Only — Never Log Secrets):**
   - **Auth / Files (PostgreSQL):**
     ```sql
     SELECT event_id, event_type, attempt_count, last_error_code, created_at
     FROM audit_outbox
     WHERE status = 'QUARANTINED'
     ORDER BY created_at DESC
     LIMIT 50;
     ```
   - **Messaging (ScyllaDB):**
     ```sql
     SELECT event_id, event_type, attempt_count, last_error
     FROM securecloud_messaging.audit_outbox_quarantine
     LIMIT 50;
     ```
2. **Classify Root Cause:**
   - `INVALID_ARGUMENT` / `SensitiveDataDetected`: Permanent schema or producer redaction bug. **Do not replay**; fix the producer bug and archive the quarantined row after incident sign-off.
   - `UNAVAILABLE` / `DEADLINE_EXCEEDED` / `RESOURCE_EXHAUSTED` (exhausted retry budget during prolonged outage): Transient failure safe for idempotent replay.
3. **Replay Transiently Quarantined Events:**
   - Reset `status = 'PENDING'`, `attempt_count = 0`, `next_attempt_at = NOW()` for the affected time window. `AuditServiceImpl`'s `BoundedDeduplicationCache` guarantees idempotent absorption if any event was already committed before timeout.

### Runbook B: Orphaned Gateway WAL Spool Inspection & Drain
**Trigger:** Gateway pod evicted/restarted with unacknowledged WAL segments under `SECURECLOUD_GATEWAY_AUDIT_SPOOL_DIR` (`/var/spool/securecloud/gateway/audit`), or `gateway_audit_spool_pending_records` remains elevated after Audit recovery.
1. **Verify Spool Directory Integrity & Disk Usage:**
   ```bash
   ls -lh /var/spool/securecloud/gateway/audit/
   du -sh /var/spool/securecloud/gateway/audit/
   ```
2. **Confirm Audit Service Readiness:**
   Verify `securecloud-audit` mTLS health probe returns `SERVING` and `audit_clickhouse_available == 1`.
3. **Automatic Crash-Safe Recovery:**
   - Start (or mount the persistent volume onto) a `securecloud-gateway` instance pointing to the same `spool_directory`.
   - `FileSpoolPendingStore::recover_and_rebuild_index()` validates every WAL frame's CRC32C checksum, discards any torn tail frame, rebuilds the unacknowledged index, and `AuditDeliveryDispatcher` automatically drains all pending records over mTLS in bounded batches.
   - Monitor `gateway_audit_spool_pending_records` until it reaches `0`.

### Runbook C: ClickHouse Partition, 36-Month TTL & Duplicate Verification
**Trigger:** Monthly compliance audit, post-outage reconciliation, or storage capacity alert.
1. **Verify Active Partitions & 36-Month TTL Enforcement:**
   ```sql
   SELECT engine, partition_key, sorting_key, create_table_query
   FROM system.tables
   WHERE database = 'securecloud_audit' AND name = 'audit_events';

   SELECT partition, count() AS parts, sum(rows) AS total_rows,
          formatReadableSize(sum(bytes_on_disk)) AS disk_size
   FROM system.parts
   WHERE database = 'securecloud_audit' AND table = 'audit_events' AND active = 1
   GROUP BY partition
   ORDER BY partition DESC;
   ```
   Confirm `TTL toDateTime(occurred_at) + INTERVAL 36 MONTH DELETE` is present and no partition older than 36 months remains active after background merges.
2. **Verify Zero Duplicate `event_id`s (Post-Outage Reconciliation):**
   ```sql
   SELECT event_id, count() AS occurrences
   FROM securecloud_audit.audit_events
   WHERE occurred_at >= now() - INTERVAL 7 DAY
   GROUP BY event_id
   HAVING occurrences > 1
   LIMIT 100;
   ```
   Expected result: **0 rows**. Any duplicate indicates an ambiguous timeout beyond the 10-minute `BoundedDeduplicationCache` TTL window; ClickHouse's append-only `MergeTree` preserves both rows for forensic transparency and downstream consumers deduplicate by `event_id`.
3. **Verify Zero Plaintext Leakage:**
   ```sql
   SELECT count()
   FROM securecloud_audit.audit_events
   WHERE positionCaseInsensitive(event_data, 'BEGIN PRIVATE KEY') > 0
      OR positionCaseInsensitive(event_data, 'Bearer eyJ') > 0;
   ```
   Expected result: **0**.
