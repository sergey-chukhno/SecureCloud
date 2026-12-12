# SecureCloud Audit Service — Architecture & Functioning (M6)

## 1. Overview & Architectural Role
The SecureCloud Audit Service (`securecloud-audit`) is the centralized, append-only, tamper-resistant security and compliance ledger for all four platform microservices (`gateway`, `auth`, `messaging`, `files`) as well as its own internal security telemetry (`audit`).

```mermaid
flowchart LR
    GW["Gateway\n(WAL File Spool)"] -->|mTLS gRPC| INGEST["AuditServiceImpl\n(Identity + SensitiveDataGuard)"]
    AUTH["Auth\n(PostgreSQL Outbox)"] -->|mTLS gRPC| INGEST
    MSG["Messaging\n(ScyllaDB Outbox)"] -->|mTLS gRPC| INGEST
    FILES["Files\n(PostgreSQL Outbox)"] -->|mTLS gRPC| INGEST

    INGEST --> DEDUP["BoundedDeduplicationCache\n(64 Shards, IN_FLIGHT/COMMITTED)"]
    DEDUP --> PIPE["AuditIngestionPipeline\n(Bounded Queues -> Validation -> BatchAggregator -> InsertPool)"]
    PIPE -->|HTTP Bulk JSONEachRow| CH[("ClickHouse 24.8\nMergeTree + 36m TTL")]

    QUERY["AuditQueryServiceImpl\n(Authorizer + Validator + Bulkhead[4])"] -->|Read-Only Keyset Cursor| CH
    INGEST -.->|Impersonation / Guard Violations| SEC["InternalSecurityEventRecorder\n(AntiRecursionGuard)"]
    SEC -.-> INGEST
```

## 2. Core Guarantees
1. **Strict Mutual TLS (mTLS) Producer Attribution:** Every gRPC call requires a valid CA-signed client certificate (`deploy/dev-pki` in dev, organizational PKI in prod). `GrpcProducerIdentityValidator` extracts the verified peer CN/SAN and verifies it matches `event.producer_service`. Cross-service spoofing fails closed with `PERMISSION_DENIED` and asynchronously records an internal `audit.security.auth.producer_identity_mismatch` event via `InternalSecurityEventRecorder` (protected by `AntiRecursionGuard`).
2. **Zero-Plaintext & Secret-Free Ingestion (`SensitiveDataGuard`):** Before any event enters the pipeline, `AuditEventValidator` and `SensitiveDataGuard` reject metadata keys/values containing passwords, JWTs, bearer tokens, private keys, or message plaintext with `INVALID_ARGUMENT`—and never echo the rejected secret back in gRPC error messages or logs.
3. **At-Least-Once Producer Durability + Idempotent Deduplication:**
   - **Gateway:** Non-blocking segmented WAL `FileSpoolPendingStore` with group-commit `fsync` and CRC32C framing, ensuring HTTP latency is decoupled from Audit availability.
   - **Auth & Files:** Transactional PostgreSQL outbox tables written atomically in the same DB transaction as domain state changes.
   - **Messaging:** Asynchronous ScyllaDB audit outbox consumer with bounded retry and quarantine.
   - **Audit Service:** 64-shard `BoundedDeduplicationCache` (`IN_FLIGHT` -> `COMMITTED`, 10-minute TTL) using canonical `EventPayloadFingerprint`. Identical retries return `OK` without duplicate rows; mutated payloads for an existing `event_id` fail closed with `ALREADY_EXISTS`; ambiguous ClickHouse timeouts roll back `IN_FLIGHT -> UNSEEN` so retries succeed cleanly.
4. **Bounded Backpressure & Bulkhead Isolation:**
   - **Write Path:** Bounded `input_queue`, `validated_queue`, and `batch_queue` (32 batches) with `BatchAggregator` (count + timer triggers) and `InsertWorkerPool`. Queue saturation returns `RESOURCE_EXHAUSTED` (single RPC) or per-item rejection + `QueueSaturated` telemetry (batch RPC) without OOM or crash.
   - **Read Path:** `AuditQueryApplicationService` enforces a dedicated `QueryBulkheadLimiter` (`default: 4` concurrent scans). Saturating all 4 query slots immediately rejects a 5th concurrent query with `RESOURCE_EXHAUSTED` while leaving the ingestion write path 100% unstarved.
5. **Keyset Cursor Pagination & Filter Integrity:**
   - ClickHouse table `securecloud_audit.audit_events` uses `ENGINE = MergeTree`, `PARTITION BY toYYYYMM(occurred_at)`, `ORDER BY (occurred_at, producer_service, event_type, event_id)`, and `TTL toDateTime(occurred_at) + INTERVAL 36 MONTH DELETE`.
   - `AuditPageCursorCodec` binds each Base64URL cursor to a 128-bit truncated SHA-256 hash of the canonical query filter (`AuditQueryFilter`), rejecting cross-filter cursor replay with `INVALID_ARGUMENT`.
6. **Least-Privilege Query Authorization (`AuditQueryAuthorizer`):**
   - `audit.crt`: Global cross-service read access (used for platform correlation and compliance export).
   - `auth.crt`, `messaging.crt`, `files.crt`: Strictly self-scoped (`producer_services` must contain only the caller's own service).
   - `gateway.crt`: Self-scoped only; cross-service queries are explicitly blocked with `PERMISSION_DENIED` (`ForbiddenOperatorContractNotEnabled`) until an operator RBAC contract is formally enabled.
7. **Low-Cardinality OpenMetrics Telemetry:** `AuditMetrics::to_prometheus_text()` exports lock-free counters, gauges, and latency/batch histograms strictly keyed by bounded enums (`rpc`, `status`, `producer`, `severity`, `reason`)—never by `event_id`, `actor_id`, `target_id`, or `correlation_id`.
