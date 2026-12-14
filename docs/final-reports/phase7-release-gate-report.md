# SecureCloud Phase 7 — Immediate Release Gate & Packaging (`v1.0.0-GA`) Report

This living report records the architectural rationale, implementation details, security tradeoffs, and verification evidence for each Phase 7 epic.

---

## Card 1 (`POST-003` / `AUTH-011`) — Server-Backed User Profile Repository & Scalable E2EE Peer Avatar Sync
- **Status:** Merged to `main` (PR `#116`, commit `943aa0d`)
- **Summary:**
  - Added PostgreSQL `V006__create_user_profiles_table.sql` (`user_profiles` with case-insensitive unique `public_handle`, discoverability index, and optimistic concurrency `version`), `PostgresUserProfileRepository`, and wired `user_repo` + `user_profile_repo` into `AuthServiceImpl` (eliminating the MVP `HTTP 501` on `GET /api/v1/users/me`).
  - Exposed `GET/PUT /api/v1/users/me`, `GET /api/v1/users/directory`, and `GET /api/v1/users/:user_id` through Gateway and emitted `auth.user.profile_updated` audit events to ClickHouse.
  - Implemented **Signal Profile-Key style scalable E2EE peer avatar distribution**: single AES-256-GCM encrypted blob in MinIO (`asset_scope: "profile_avatar"`, `O(1)` authenticated ciphertext read without per-member `file_access` table explosion in large group chats), silent `AvatarKeyEnvelope` control frames (`securecloud.profile_avatar_key.v1`) over Double Ratchet / group sessions including live revocation (`revoked: true`), and in-memory SHA-256-verified decryption with zero plaintext image files written to disk.

---

## Card 2 (`POST-005` / `GW-011`) — Tiered Per-Endpoint Rate Limiting & Trusted Proxy `X-Forwarded-For`

### 1. Problem Statement & Rationale
Prior to `GW-011`, the Gateway enforced a single flat token bucket (`50 req/s`, `burst 100`) across all endpoints using only `req.remote_addr`:
1. **Brute-Force Exposure on Auth / MFA:** An attacker could issue up to 3,000 login or 6-digit TOTP verification requests per minute from a single IP before receiving `HTTP 429`, threatening password/TOTP security and Auth's Argon2id CPU budget.
2. **Cross-Workload Starvation:** High-volume encrypted file chunk transfers (`POST /api/v1/files/upload/chunk`) and background message sync shared the exact same bucket as profile/auth endpoints.
3. **Reverse-Proxy Bucket Collapse & Spoofing:** Behind NGINX, Envoy, Cloudflare, or a Kubernetes Ingress, `req.remote_addr` is always the proxy's internal IP—causing all unauthenticated users to share one bucket (global DoS amplification). Conversely, blindly trusting `X-Forwarded-For` from untrusted peers allows trivial rate-limit bypass by spoofing random `X-Forwarded-For` headers.

### 2. Tiered Token-Bucket Architecture & Limit Selection

| Tier | Matched Routes | Default Refill / Burst | Rationale |
|---|---|---|---|
| **`health_exempt`** (Scoped) | `/health`, `/health/live`, `/health/ready` | **Exempt for direct internal/loopback probes only** | Prevents Kubernetes/Docker liveness probes from tripping `429` or polluting the LRU cache. |
| **`auth_sensitive`** | `POST/PUT/DELETE /api/v1/auth/*` (except `refresh`, `revoke`, `logout`, `me`, `device/register`), `/api/v1/devices/pair`, `/api/v1/devices/pairing` | **0.5 req/s** (`30/min`), **burst 10** | Blocks credential stuffing, TOTP brute-force, and pairing-code guessing while tolerating legitimate typos and multi-device sign-in bursts. |
| **`auth_standard`** | `/api/v1/auth/{refresh,revoke,logout,me,device/register}`, `/api/v1/users/*`, `/api/v1/devices*`, `/api/v1/audit*` | **10 req/s**, **burst 25** | Supports token refreshes, directory lookups, profile sync, and prekey inventory checks without allowing bulk enumeration scraping. |
| **`messaging`** | `/api/v1/messages*`, `/api/v1/conversations*`, `/api/v1/sync*`, `/api/v1/presence*`, `/api/v1/realtime*` | **50 req/s**, **burst 100** | Matches verified MVP benchmark throughput for bursty E2EE fan-out, receipts, catch-up sync, and presence heartbeats. |
| **`files`** | `/api/v1/files*` | **30 req/s**, **burst 60** | Supports parallel 4 MiB encrypted chunk uploads/downloads (`~120–240 MB/s` burst ceiling) without starving messaging or auth traffic. |
| **`default`** (Fail-Closed Fallback) | Any unrecognized route or external `/health/*` request | **10 req/s**, **burst 20** | Conservative fallback ensuring unknown endpoints never inherit a high-throughput messaging limit. |

Each bucket is keyed by `<tier>:<usr:id | ip:resolved_ip>` inside the shared bounded LRU cache (`max_tracked_clients`), guaranteeing both **strict tier isolation** and **O(1) bounded memory**.

### 3. Security Safeguards

#### A. Scoped `/health/*` Exemption (Preventing External Health-Flood DoS)
Making `/health/live` or `/health/ready` unconditionally exempt would allow external attackers to flood `/health/ready` as a DoS vector. Therefore:
- `TrustedProxyIpResolver::is_direct_internal_probe(remote_addr, x_forwarded_for)` returns `true` **only** when `X-Forwarded-For` is empty **and** the direct TCP peer (`remote_addr`) is loopback (`127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`) or inside `SECURECLOUD_GATEWAY_TRUSTED_PROXY_CIDRS`.
- Any external caller hitting `/health/*` directly—or routed through a reverse proxy with an external `X-Forwarded-For` hop—is **not exempt** and is rate-limited under the conservative `default` tier (`10 req/s`, `burst 20`).

#### B. Preventing Newly Added Sensitive Routes from Falling Into `default`
To eliminate the fail-open risk of future endpoints silently landing in a permissive bucket:
1. **Prefix-Based Fail-Closed Matching:** All mutating `/api/v1/auth/*` routes default to `auth_sensitive` (`0.5 req/s`, `burst 10`) unless explicitly allow-listed as standard session management (`refresh`, `revoke`, `logout`).
2. **Conservative `default` Fallback:** Unknown routes default to `10 req/s, burst 20` rather than `50 req/s, burst 100`.
3. **Exhaustive CI Regression Test:** `GatewayRouteRegistrarTest.EveryRegisteredRouteHasExplicitNonDefaultRateLimitTier` iterates over every `(method, path)` registered in `Router::registered_routes()` and fails CI if **any** registered route classifies as `RateLimitTier::Default`.

#### C. Fail-Closed Right-to-Left Trusted Proxy `X-Forwarded-For` Resolution
- `SECURECLOUD_GATEWAY_TRUSTED_PROXY_CIDRS` defaults to **empty** (fail-closed: `X-Forwarded-For` is ignored unless operators explicitly configure trusted IPv4/IPv6 CIDRs, validated at startup).
- When `req.remote_addr` matches a trusted CIDR, `TrustedProxyIpResolver` walks `X-Forwarded-For` **right-to-left**, skipping trusted proxy hops and stopping at the **first untrusted IP**—defeating client-injected left-side spoofed headers (`X-Forwarded-For: fake-ip, real-client-ip`).
- On `HTTP 429`, `GatewayAuditObservation` records the resolved real client IP in `client_ip` and the matched tier in `metadata["tier"]` for ClickHouse SOC analytics.

---

## Card 2b (`POST-006` / `INFRA-007`) — Scoped Platform-Aligned DevSecOps CI/CD Modernization

### 1. Problem Statement & Rationale
- **Platform Alignment:** SecureCloud's 5 backend microservices (`auth`, `gateway`, `messaging`, `files`, `audit`) deploy exclusively in Linux containers, while `securecloud-client` ships natively on macOS, Windows, and Linux. Compiling gRPC/Protobuf/libpqxx and all 5 backend services on Windows MSVC/MinGW caused 25–40 minute CI runs with no production relevance.
- **Scope Isolation:** Docs-only and single-component PRs previously triggered full 3-platform C++ builds.
- **DevSecOps Shift-Left:** Added automated secret scanning, CVE/IaC scanning, C++20 SAST, CycloneDX SBOM generation, and nightly Compose DAST/E2E verification.

### 2. Implementation Summary
- **Modular CMake Separation:** Added `SECURECLOUD_BUILD_BACKEND` (`ON` by default) across `CMakeLists.txt`, `SecureCloudDependencies.cmake`, `src/common/CMakeLists.txt`, `src/CMakeLists.txt`, `tests/CMakeLists.txt`, and `tests/unit/CMakeLists.txt`, plus scoped presets (`ci-linux-backend`, `ci-macos-client`, `ci-windows-msvc-client`, `ci-windows-mingw-client`) in `CMakePresets.json`.
  - Verified locally: `ci-macos-client` skips `gRPC`/`Protobuf`/`libpqxx`/`cpp-httplib` completely, compiles only `102` targets in `61 s`, and passes `--smoke-test`.
- **Path-Scoped CI Pipeline (`.github/workflows/ci.yml`):** Uses `dorny/paths-filter@v3` to route backend PRs to `ubuntu-24.04` (`ci-linux-backend`), client PRs to `macos-15` (`ci-macos-client`) + `windows-2022` (`ci-windows-mingw-client`), and skips C++ builds on docs-only PRs.
- **DevSecOps Workflows:**
  - `security-scans` in `ci.yml`: **Gitleaks** secret scan + **Trivy** filesystem/IaC/dependency SARIF scan on every PR.
  - `.github/workflows/codeql.yml`: GitHub **CodeQL** C++20 SAST (`security-extended,security-and-quality`).
  - `.github/workflows/security-nightly.yml`: **Syft** CycloneDX SBOM artifact + live Docker Compose TLS 1.3 E2E security suite.
- **Roadmap Alignment:** Added `INFRA-007` (DevSecOps CI/CD), `GW-012 / MSG-014` (Persistent TLS 1.3 WebSockets + cursor-sync fallback), and `INFRA-008` (Multi-Gateway NATS Pub/Sub Fan-Out + Bounded Outbox/WAL DLQs) to `docs/final-reports/post-mvp-roadmap-and-backlog.md`.

---

## Card 3 (`POST-002` / `AUDIT-016-T03`–`T07`) — Full M6 Audit Compliance, Chaos Recovery, Runbooks & Nightly DAST Fix

### 1. Problem Statement & Rationale
While M6 core services (`AUDIT-001` through `AUDIT-015`) were complete in MVP, full platform-wide release compliance required:
1. Deterministic multi-producer mTLS end-to-end integration verification (`gateway`, `auth`, `messaging`, `files`) covering correlation, keyset pagination, outage recovery, anti-impersonation, bulkhead isolation, and 36-month TTL enforcement without `GTEST_SKIP()` in CI.
2. Canonical M6 architecture documentation and operator runbooks for outbox quarantine triage, orphaned Gateway WAL spool drain, and ClickHouse partition/TTL/duplicate inspection.
3. Fixing the Nightly Security, SBOM & DAST workflow (`security-nightly.yml`), which previously failed on bare `ubuntu-24.04` runners by attempting a host C++ gRPC build and ran at `17:00 UTC` (`18:00 CET`) instead of off-peak night hours.

### 2. Implementation & Verification Summary
- **Shared Multi-Producer mTLS Test Harness (`tests/integration/platform_audit_test_harness.hpp`):** Spins up real mTLS gRPC (`AuditServiceImpl` + `AuditQueryServiceImpl` + `AuditIngestionPipeline` + `BoundedDeduplicationCache` + `InternalSecurityEventRecorder` + `AuditQueryApplicationService`) on an ephemeral loopback port backed by a thread-safe `InMemoryAuditEventRepository` with fault/latency injection.
- **4 Platform Compliance Integration Suites (`15/15 PASS`, 0 skips):**
  - `AUDIT-016-T03` (`platform_audit_e2e_integration_test.cpp`): 4-producer correlated timeline, `occurred_at <= received_at`, `GetAuditEventById`, `DESC`/`ASC` keyset pagination (`25` events, `page_size=7`, 0 gaps, 0 duplicates).
  - `AUDIT-016-T04` (`platform_audit_resilience_test.cpp`): Gateway `FileSpoolPendingStore` WAL outage survival & drain (`12/12`), graceful drain (`UNAVAILABLE`), ClickHouse ambiguous timeout `IN_FLIGHT -> UNSEEN` dedup rollback + retry commit, idempotent retry (`OK`, 1 row) & mutated payload (`ALREADY_EXISTS`).
  - `AUDIT-016-T05` (`platform_audit_security_test.cpp`): All **17/17 Security Invariants** (`audit-design.md` §7.24), including unauthenticated rejection, 4x cross-service impersonation matrix (`PERMISSION_DENIED` + `audit.security.auth.producer_identity_mismatch`), `AuditQueryAuthorizer` self-scope & Gateway `ForbiddenOperatorContractNotEnabled`, SQLi + cross-filter `page_token` tamper rejection, and `SensitiveDataGuard` zero-reflection + whole-stack zero-plaintext sweep.
  - `AUDIT-016-T06` (`platform_audit_capacity_benchmark.cpp`): 4-producer concurrent throughput (`151.4 events/s`, `batch_p50=263.8 ms`, `batch_p95=265.0 ms`, `batch_p99=265.0 ms`), bounded queue saturation (`RESOURCE_EXHAUSTED`), query bulkhead saturation (5th concurrent query `RESOURCE_EXHAUSTED` with zero ingestion starvation), OpenMetrics zero-high-cardinality check, and ClickHouse 36-month TTL DDL verification.
- **Canonical M6 Docs & Runbooks (`AUDIT-016-T07`):** Authored `docs/architecture/audit-architecture-and-functioning.md`, `docs/architecture/audit-implementation-assessment.md`, and `docs/final-reports/walkthrough-audit-016.md`.
- **Nightly Security, SBOM & DAST Suite Fix:** Rescheduled `.github/workflows/security-nightly.yml` to `17 1 * * *` (`01:17 UTC` / `02:17 CET`) and replaced the host C++ build script with zero-dependency Python live Compose DAST (`scripts/run-nightly-security-dast.py`) verifying TLS 1.3, `GW-011` `429` enforcement, `AUTH-011` endpoints, and ClickHouse zero-plaintext checks.

---

## Card 4 (`POST-001` / `CLIENT-015-T07`) — Desktop UI/UX Polish, High-DPI, Keyboard Shortcuts & WCAG QA

### 1. Problem Statement & Rationale
Before GA packaging, the desktop client needed verifiable cross-platform High-DPI sharpness (especially Windows `125%`/`150%` and Linux Wayland fractional scaling), full keyboard-only ergonomics with a discoverable shortcuts guide, and mathematical proof that all Dark/Light/High-Contrast palettes satisfy WCAG 2.1 AA (`≥ 4.5:1`) and AAA (`≥ 7.0:1`) contrast ratios without regressions.

### 2. Implementation & Verification Summary
- **High-DPI Fractional Scaling (`src/client/main.cpp`):** Enabled `QGuiApplication::setHighDpiScaleFactorRoundingPolicy(Qt::HighDpiScaleFactorRoundingPolicy::PassThrough)` before `QGuiApplication` construction.
- **Live Accessibility Controls (`UiTheme`, `NavigationShell.qml`, `Main.qml`, `WorkspacePlaceholder.qml`, `SCDialog.qml`):**
  - Added `zoomInFont()`, `zoomOutFont()`, `resetFontScale()`, and `toggleHighContrast()` to `UiTheme`.
  - Added `Ctrl+K` (focus search), `Ctrl+,` (Settings), `Ctrl+=`/`Ctrl+-`/`Ctrl+0` (zoom `85%`–`140%`), `Ctrl+Shift+H` (WCAG AAA High-Contrast toggle), and `F1`/`Ctrl+/` (accessible Keyboard Shortcuts & Accessibility cheat-sheet modal with `Esc` dismissal).
  - Added `Accessible.role: Accessible.Dialog`, responsive width clamping on `SCDialog`, and live footer `High Contrast AAA` / `Zoom: XXX%` / `?` status controls.
- **Automated WCAG 2.1 & Headless QML QA (`tests/unit/client/ui_accessibility_and_wcag_test.cpp`):**
  - **Dark / Light (AA `≥ 4.5:1`):** `textPrimary/bg` `18.33:1` / `16.30:1`, `textSecondary/bg` `12.92:1` / `9.45:1`, `textMuted/bg` `7.48:1` / `6.92:1`, `bubbleSelf` `5.17:1`, `focusRing` `7.54:1` / `4.72:1`.
  - **High-Contrast Dark / Light (AAA `≥ 7.0:1`):** `textPrimary/bg` `21.00:1` / `21.00:1`, `textSecondary/bg` `19.17:1` / `17.85:1`, `bubbleSelf` `11.96:1`, `focusRing` `12.60:1` / `11.96:1`.
  - Verified `0` QML warnings across Dark, Light, High-Contrast, and `1.40x` font scaling, plus `--smoke-test`, curated `--capture-screenshots` assets (`docs/final-reports/assets/client-015/`), and `check-format` (`1152/1152`).

---

## Card 5 (`POST-004` / `CLIENT-016`) — Native OS Keychain, Multi-Platform Installers & Ed25519 TUF Auto-Update

### 1. Problem Statement & Rationale
To ship SecureCloud `v1.0.0-GA` cleanly to end users on macOS, Windows, and Linux:
1. Vault master keys and session tokens must persist inside native OS secret stores (**macOS Keychain**, **Windows DPAPI**, **Linux AES-256-GCM `0600` keystore**) while remaining instantaneously wipeable during Emergency Panic Wipe.
2. Future desktop updates must be cryptographically authenticated via **Ed25519 TUF-style manifests** to defeat mirror compromise, freeze attacks, downgrade attacks, and binary tampering.
3. End users must be able to install and launch SecureCloud via self-contained platform packages (`.dmg`, `.zip`/NSIS `.exe`, `.tar.gz`/AppDir) built reproducibly by CI on version tags.

### 2. Implementation & Verification Summary
- **Native OS Keychain (`NativeSecureStorage`):** Implemented `ISecureStorage` for macOS (`Security.framework`, `ThisDeviceOnly`), Windows (`CryptProtectData` DPAPI), and Linux (OpenSSL 3.x AES-256-GCM `0600` keystore), wired via `SECURECLOUD_USE_NATIVE_KEYCHAIN` in `ClientConfig` & `ClientBootstrap`. Verified live on macOS Keychain (`NativeSecureStorageTest`: **1/1 PASS, 83 ms**).
- **Ed25519 TUF Auto-Update Verifier (`UpdateVerifier` + `scripts/sign-release-manifest.py`):** Implemented 5 fail-closed verification gates (Ed25519 signature over canonical payload, anti-freeze expiration, anti-downgrade SemVer, HTTPS-only + platform match, exact artifact size & constant-time SHA-256). Verified across all valid and adversarial scenarios (`UpdateVerifierTest`: **2/2 PASS**, plus live OpenSSL Ed25519 signing CLI round-trip).
- **Multi-Platform Packaging & Automated Release Pipeline:** Added `cmake/modules/SecureCloudPackaging.cmake`, `src/client/packaging/Info.plist.in`, `scripts/package-macos.sh`, `scripts/package-windows.ps1`, `scripts/package-linux-appimage.sh`, and `.github/workflows/release.yml` (tag-triggered `v*.*.*` & `workflow_dispatch`).
- **Checks:** `check-format` (`1157/1157` PASS), YAML/Python/Bash syntax checks PASS, and `docs/final-reports/walkthrough-client-016.md` authored.

---

## Phase 7 (`v1.0.0-GA`) Release Gate Sign-Off

### 1. Final Release Branding & Multi-Platform `v1.0.0` Build Evidence
- **Cross-Platform App Icon Branding (PR `#122`, `59d8afb`):** Added the rounded-squircle SecureCloud shield icon across macOS (`SecureCloud.icns` + `CFBundleIconFile`), Windows (multi-res `SecureCloud.ico` embedded via `app_icon.rc`), Linux (`512×512` hicolor PNG + `.desktop`), and Qt window chrome (`QGuiApplication::setWindowIcon`).
- **Tag `v1.0.0` Release Pipeline (`12d7509`, GitHub Actions Run `#5` — All 4/4 Jobs Green):**
  - `Package macOS (.dmg)`: **PASS** (`14m 2s`) — `SecureCloud-1.0.0-macos-arm64.dmg` + `.sha256` + Ed25519-signed `update-manifest-macos-arm64.json`
  - `Package Windows (.zip + NSIS Setup.exe)`: **PASS** (`5m 13s`) — `SecureCloud-Setup-1.0.0-windows-x64.exe` + `SecureCloud-1.0.0-windows-x64.zip` + `.sha256` + Ed25519-signed `update-manifest-windows-x64.json`
  - `Package Linux (.tar.gz AppDir)`: **PASS** (`2m 25s`) — `SecureCloud-1.0.0-linux-x86_64.tar.gz` + `.sha256` + Ed25519-signed `update-manifest-linux-x64.json`
  - `Publish Draft GitHub Release`: **PASS** (`21s`) — Draft Release `SecureCloud v1.0.0` created with all multi-platform assets, checksums, and signed TUF manifests.

### 2. Phase 7 Complete PR & Commit Traceability

| Epic / Milestone | Scope | PR / Commit | Status |
|---|---|---|---|
| **Card 1 (`POST-003` / `AUTH-011`)** | PostgreSQL `V006` `user_profiles`, Gateway profile endpoints & scalable `O(1)` E2EE peer avatar sync | PR `#116` (`943aa0d`) | Merged |
| **Card 2 (`POST-005` / `GW-011`)** | Tiered per-endpoint rate limiting, fail-closed right-to-left CIDR `X-Forwarded-For`, scoped `/health/*` | PR `#117` (`f30791e`) | Merged |
| **Card 2b (`POST-006` / `INFRA-007`)** | Modular `SECURECLOUD_BUILD_BACKEND`, path-scoped DevSecOps CI/CD, CodeQL, Trivy, Gitleaks, Nightly SBOM | PR `#118` (`da389f4`) | Merged |
| **Card 3 (`POST-002` / `AUDIT-016`)** | Multi-producer mTLS compliance suites (`T03`–`T06`), 17/17 security invariants, M6 runbooks & Nightly DAST fix | PR `#119` (`52769cc`) | Merged |
| **Card 4 (`POST-001` / `CLIENT-015-T07`)** | High-DPI `PassThrough`, keyboard shortcuts & cheat-sheet modal, automated WCAG 2.1 AA/AAA QA | PR `#120` (`79c9b49`) | Merged |
| **Card 5 (`POST-004` / `CLIENT-016`)** | Native OS Keychain (macOS/Win/Linux), Ed25519 TUF `UpdateVerifier`, CPack & GitHub Release workflow | PR `#121` (`ef3dcee`) | Merged |
| **Branding & `v1.0.0` Release Polish** | Cross-platform shield icon + UCRT64/Qt 6.4/OpenSSL 3.x/NSIS/`gh release` hardening | PRs `#122`–`#126` (`12d7509`, tag `v1.0.0`) | Shipped |

**Verdict:** All Phase 7 (`v1.0.0-GA`) release gates are verified and shipped across macOS, Windows, and Linux. Ready to begin **Phase 8 (`v1.1.0-OBS`)**.
