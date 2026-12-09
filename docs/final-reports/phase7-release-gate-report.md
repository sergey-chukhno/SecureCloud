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
