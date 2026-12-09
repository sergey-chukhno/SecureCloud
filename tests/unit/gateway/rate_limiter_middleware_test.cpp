#include "gateway_config.hpp"
#include "http/auth/request_context.hpp"
#include "http/middleware/rate_limiter_middleware.hpp"
#include "http/routing/router.hpp"

#include <chrono>
#include <gtest/gtest.h>
#include <httplib.h>
#include <nlohmann/json.hpp>
#include <thread>
#include <vector>

namespace securecloud::gateway::http {
namespace {

class RateLimiterMiddlewareTest : public ::testing::Test {
  protected:
    void SetUp() override {
        simulated_time_ = std::chrono::steady_clock::now();
        clock_fn_ = [this] { return simulated_time_; };
    }

    void advance_time(std::chrono::milliseconds ms) { simulated_time_ += ms; }

    std::chrono::steady_clock::time_point simulated_time_;
    RateLimiterMiddleware::ClockFn clock_fn_;
};

TEST_F(RateLimiterMiddlewareTest, BurstCapacityEnforced) {
    GatewayRateLimitingConfig cfg;
    cfg.enabled = true;
    cfg.burst_capacity = 5;
    cfg.refill_rate_per_sec = 1.0; // 1 token per second
    cfg.max_tracked_clients = 100;
    cfg.client_ttl = std::chrono::seconds(60);

    RateLimiterMiddleware limiter(cfg, nullptr, clock_fn_);

    // 5 requests allowed
    for (uint32_t i = 0; i < 5; ++i) {
        auto res = limiter.acquire("ip:192.168.1.1");
        EXPECT_TRUE(res.allowed);
        EXPECT_EQ(res.limit, 5u);
        EXPECT_EQ(res.remaining, 4u - i);
        EXPECT_EQ(res.retry_after_sec, 0u);
    }

    // 6th request rejected
    auto res_rejected = limiter.acquire("ip:192.168.1.1");
    EXPECT_FALSE(res_rejected.allowed);
    EXPECT_EQ(res_rejected.remaining, 0u);
    EXPECT_EQ(res_rejected.limit, 5u);
    EXPECT_GE(res_rejected.retry_after_sec, 1u);
}

TEST_F(RateLimiterMiddlewareTest, RefillRateRestoresTokens) {
    GatewayRateLimitingConfig cfg;
    cfg.enabled = true;
    cfg.burst_capacity = 10;
    cfg.refill_rate_per_sec = 2.0; // 2 tokens per second
    cfg.max_tracked_clients = 100;
    cfg.client_ttl = std::chrono::seconds(60);

    RateLimiterMiddleware limiter(cfg, nullptr, clock_fn_);

    // Exhaust all 10 tokens
    for (int i = 0; i < 10; ++i) {
        auto r = limiter.acquire("user:alice");
        EXPECT_TRUE(r.allowed);
    }
    EXPECT_FALSE(limiter.acquire("user:alice").allowed);

    // Advance 1.5 seconds -> 1.5s * 2.0 tokens/s = 3.0 tokens
    advance_time(std::chrono::milliseconds(1500));

    // First request should succeed
    auto r1 = limiter.acquire("user:alice");
    EXPECT_TRUE(r1.allowed);
    EXPECT_EQ(r1.remaining, 2u); // 3 - 1 = 2 remaining

    auto r2 = limiter.acquire("user:alice");
    EXPECT_TRUE(r2.allowed);
    EXPECT_EQ(r2.remaining, 1u);

    auto r3 = limiter.acquire("user:alice");
    EXPECT_TRUE(r3.allowed);
    EXPECT_EQ(r3.remaining, 0u);

    // Now empty again
    EXPECT_FALSE(limiter.acquire("user:alice").allowed);
}

TEST_F(RateLimiterMiddlewareTest, StandardHeadersEmittedOnAllowedAndRejected) {
    GatewayRateLimitingConfig cfg;
    cfg.enabled = true;
    cfg.burst_capacity = 1;
    cfg.refill_rate_per_sec = 1.0;
    cfg.max_tracked_clients = 10;
    cfg.client_ttl = std::chrono::seconds(60);

    RateLimiterMiddleware limiter(cfg, nullptr, clock_fn_);

    httplib::Request req;
    req.remote_addr = "10.0.0.1";
    req.headers.emplace("X-Request-ID", "req-12345");

    bool next_called = false;
    auto next = [&](const httplib::Request&, httplib::Response& res) {
        next_called = true;
        res.status = 200;
    };

    // First request: Allowed
    {
        httplib::Response res;
        limiter.process(req, res, next);
        EXPECT_TRUE(next_called);
        EXPECT_EQ(res.get_header_value("X-RateLimit-Limit"), "1");
        EXPECT_EQ(res.get_header_value("X-RateLimit-Remaining"), "0");
    }

    // Second request: Rejected with 429
    {
        next_called = false;
        httplib::Response res;
        limiter.process(req, res, next);
        EXPECT_FALSE(next_called);
        EXPECT_EQ(res.status, 429);
        EXPECT_EQ(res.get_header_value("Content-Type"), "application/problem+json");
        EXPECT_FALSE(res.get_header_value("Retry-After").empty());
        EXPECT_EQ(res.get_header_value("X-RateLimit-Limit"), "1");
        EXPECT_EQ(res.get_header_value("X-RateLimit-Remaining"), "0");
        EXPECT_FALSE(res.get_header_value("X-RateLimit-Reset").empty());

        auto body = nlohmann::json::parse(res.body);
        EXPECT_EQ(body["status"], 429);
        EXPECT_EQ(body["type"], "https://securecloud.local/errors/rate-limit-exceeded");
        EXPECT_EQ(body["title"], "Rate Limit Exceeded");
        EXPECT_EQ(body["instance"], "/requests/req-12345");
    }
}

TEST_F(RateLimiterMiddlewareTest, AuthenticatedUserTakesPrecedenceOverIp) {
    GatewayRateLimitingConfig cfg;
    cfg.enabled = true;
    cfg.burst_capacity = 2;
    cfg.refill_rate_per_sec = 0.5;

    RateLimiterMiddleware limiter(cfg, nullptr, clock_fn_);

    AuthenticatedContext auth_ctx("usr-alice-42", "dev-1", "sess-1",
                                  securecloud::auth::v1::AUTHENTICATION_LEVEL_MFA_VERIFIED, {"messages:read"},
                                  9999999999LL);

    // Request from IP A with Alice authenticated
    {
        RequestContext req_ctx("req-1", "1.2.3.4", 1000, auth_ctx);
        ScopedRequestContext scoped_ctx(req_ctx);

        httplib::Request req;
        req.remote_addr = "1.2.3.4";
        EXPECT_EQ(RateLimiterMiddleware::resolve_client_key(req), "ip:1.2.3.4");

        auto res = limiter.acquire("usr:usr-alice-42");
        EXPECT_TRUE(res.allowed);
        EXPECT_EQ(res.remaining, 1u);
    }

    // Request from different IP B with Alice authenticated shares same bucket!
    {
        RequestContext req_ctx("req-2", "99.88.77.66", 1001, auth_ctx);
        ScopedRequestContext scoped_ctx(req_ctx);

        httplib::Request req;
        req.remote_addr = "99.88.77.66";
        EXPECT_EQ(RateLimiterMiddleware::resolve_client_key(req), "ip:99.88.77.66");

        auto res = limiter.acquire("usr:usr-alice-42");
        EXPECT_TRUE(res.allowed);
        EXPECT_EQ(res.remaining, 0u);
    }

    // Third request from yet another IP C with Alice authenticated is rejected!
    {
        RequestContext req_ctx("req-3", "55.44.33.22", 1002, auth_ctx);
        ScopedRequestContext scoped_ctx(req_ctx);

        httplib::Request req;
        req.remote_addr = "55.44.33.22";
        auto res = limiter.acquire("usr:usr-alice-42");
        EXPECT_FALSE(res.allowed);
    }
}

TEST_F(RateLimiterMiddlewareTest, IpFallbackForUnauthenticated) {
    GatewayRateLimitingConfig cfg;
    cfg.enabled = true;
    cfg.burst_capacity = 2;

    RateLimiterMiddleware limiter(cfg, nullptr, clock_fn_);

    // Without AuthenticatedContext, falls back to IP
    httplib::Request req1;
    req1.remote_addr = "192.168.1.10";
    EXPECT_EQ(RateLimiterMiddleware::resolve_client_key(req1), "ip:192.168.1.10");

    httplib::Request req2;
    req2.remote_addr = "192.168.1.20";
    EXPECT_EQ(RateLimiterMiddleware::resolve_client_key(req2), "ip:192.168.1.20");

    // Separate IP buckets
    EXPECT_TRUE(limiter.acquire("ip:192.168.1.10").allowed);
    EXPECT_TRUE(limiter.acquire("ip:192.168.1.10").allowed);
    EXPECT_FALSE(limiter.acquire("ip:192.168.1.10").allowed);

    // Other IP is completely unaffected
    EXPECT_TRUE(limiter.acquire("ip:192.168.1.20").allowed);
    EXPECT_TRUE(limiter.acquire("ip:192.168.1.20").allowed);
    EXPECT_FALSE(limiter.acquire("ip:192.168.1.20").allowed);
}

TEST_F(RateLimiterMiddlewareTest, MemoryBoundednessUnderFlood) {
    GatewayRateLimitingConfig cfg;
    cfg.enabled = true;
    cfg.burst_capacity = 5;
    cfg.refill_rate_per_sec = 10.0;
    cfg.max_tracked_clients = 200; // Small ceiling for testing
    cfg.client_ttl = std::chrono::seconds(300);

    RateLimiterMiddleware limiter(cfg, nullptr, clock_fn_);

    // Flood with 50,000 distinct IP addresses (attacker simulating IP spoofing)
    for (int i = 0; i < 50000; ++i) {
        std::string spoofed_ip = "ip:10." + std::to_string((i / 65536) % 256) + "." + std::to_string((i / 256) % 256) +
                                 "." + std::to_string(i % 256);
        auto res = limiter.acquire(spoofed_ip);
        EXPECT_TRUE(res.allowed);
    }

    // Assert strictly bounded memory: tracked client count must never exceed max_tracked_clients
    EXPECT_LE(limiter.tracked_client_count(), 200u);
    EXPECT_EQ(limiter.tracked_client_count(), 200u);
}

TEST_F(RateLimiterMiddlewareTest, TtlExpirationPrunesIdleClients) {
    GatewayRateLimitingConfig cfg;
    cfg.enabled = true;
    cfg.burst_capacity = 2;
    cfg.refill_rate_per_sec = 0.1;
    cfg.max_tracked_clients = 100;
    cfg.client_ttl = std::chrono::seconds(10); // 10s TTL

    RateLimiterMiddleware limiter(cfg, nullptr, clock_fn_);

    // Exhaust client A
    EXPECT_TRUE(limiter.acquire("ip:1.1.1.1").allowed);
    EXPECT_TRUE(limiter.acquire("ip:1.1.1.1").allowed);
    EXPECT_FALSE(limiter.acquire("ip:1.1.1.1").allowed);
    EXPECT_EQ(limiter.tracked_client_count(), 1u);

    // Advance 5 seconds (not yet expired)
    advance_time(std::chrono::seconds(5));
    EXPECT_EQ(limiter.prune_expired(), 0u);
    EXPECT_EQ(limiter.tracked_client_count(), 1u);

    // Advance past TTL (another 6 seconds -> total 11s elapsed)
    advance_time(std::chrono::seconds(6));
    EXPECT_EQ(limiter.prune_expired(), 1u);
    EXPECT_EQ(limiter.tracked_client_count(), 0u);

    // When client returns after TTL, they receive a fresh full bucket!
    auto fresh_res = limiter.acquire("ip:1.1.1.1");
    EXPECT_TRUE(fresh_res.allowed);
    EXPECT_EQ(fresh_res.remaining, 1u);
}

TEST_F(RateLimiterMiddlewareTest, MultiThreadedConcurrencyStressTest) {
    GatewayRateLimitingConfig cfg;
    cfg.enabled = true;
    cfg.burst_capacity = 500;
    cfg.refill_rate_per_sec = 50.0;
    cfg.max_tracked_clients = 1000;
    cfg.client_ttl = std::chrono::seconds(300);

    RateLimiterMiddleware limiter(cfg); // Use real clock for multi-threading

    constexpr int k_threads = 24;
    constexpr int k_ops_per_thread = 200;

    std::vector<std::thread> workers;
    workers.reserve(k_threads);

    for (int t = 0; t < k_threads; ++t) {
        workers.emplace_back([&, t] {
            for (int i = 0; i < k_ops_per_thread; ++i) {
                // Thread accesses both shared keys and partitioned keys
                std::string key = (i % 2 == 0) ? "user:shared_hotspot" : "ip:worker_" + std::to_string(t);
                (void)limiter.acquire(key);
            }
        });
    }

    for (auto& w : workers) {
        w.join();
    }

    EXPECT_LE(limiter.tracked_client_count(), 1000u);
}

// ============================================================================
// GW-011: Tiered Per-Endpoint Rate Limiting & Trusted Proxy X-Forwarded-For
// ============================================================================

class RecordingAuditProducer final : public audit::IGatewayAuditProducer {
  public:
    audit::AdmissionResult record_observation(const audit::GatewayAuditObservation& observation) override {
        observations.push_back(observation);
        return audit::AdmissionResult::AcceptedNonDurable;
    }

    void flush() override {}
    [[nodiscard]] bool is_degraded() const noexcept override { return false; }
    [[nodiscard]] uint64_t enqueued_count() const noexcept override { return observations.size(); }
    [[nodiscard]] uint64_t dropped_count() const noexcept override { return 0; }

    std::vector<audit::GatewayAuditObservation> observations;
};

TEST_F(RateLimiterMiddlewareTest, TieredRouteClassificationCoversAllEndpointClasses) {
    EXPECT_EQ(RateLimiterMiddleware::classify_route("GET", "/health/live"), RateLimitTier::HealthExempt);
    EXPECT_EQ(RateLimiterMiddleware::classify_route("GET", "/health/ready"), RateLimitTier::HealthExempt);
    EXPECT_EQ(RateLimiterMiddleware::classify_route("POST", "/api/v1/auth/login"), RateLimitTier::AuthSensitive);
    EXPECT_EQ(RateLimiterMiddleware::classify_route("POST", "/api/v1/auth/mfa/verify"), RateLimitTier::AuthSensitive);
    EXPECT_EQ(RateLimiterMiddleware::classify_route("POST", "/api/v1/auth/future-passkey-verify"),
              RateLimitTier::AuthSensitive); // Fail-closed prefix rule for new POST /api/v1/auth/* routes
    EXPECT_EQ(RateLimiterMiddleware::classify_route("POST", "/api/v1/devices/pair"), RateLimitTier::AuthSensitive);
    EXPECT_EQ(RateLimiterMiddleware::classify_route("POST", "/api/v1/auth/refresh"), RateLimitTier::AuthStandard);
    EXPECT_EQ(RateLimiterMiddleware::classify_route("GET", "/api/v1/users/me"), RateLimitTier::AuthStandard);
    EXPECT_EQ(RateLimiterMiddleware::classify_route("PUT", "/api/v1/users/me"), RateLimitTier::AuthStandard);
    EXPECT_EQ(RateLimiterMiddleware::classify_route("GET", "/api/v1/users/directory?q=alice"),
              RateLimitTier::AuthStandard);
    EXPECT_EQ(RateLimiterMiddleware::classify_route("POST", "/api/v1/messages"), RateLimitTier::Messaging);
    EXPECT_EQ(RateLimiterMiddleware::classify_route("GET", "/api/v1/conversations"), RateLimitTier::Messaging);
    EXPECT_EQ(RateLimiterMiddleware::classify_route("POST", "/api/v1/files/upload/chunk"), RateLimitTier::Files);
    EXPECT_EQ(RateLimiterMiddleware::classify_route("GET", "/api/v1/unknown/unclassified"), RateLimitTier::Default);
}

TEST_F(RateLimiterMiddlewareTest, TierIsolationExhaustingAuthSensitiveDoesNotThrottleMessagingOrFiles) {
    GatewayRateLimitingConfig cfg;
    cfg.enabled = true;
    cfg.tiered_enabled = true;
    cfg.auth_sensitive = RateLimitTierConfig{0.5, 2};
    cfg.messaging = RateLimitTierConfig{50.0, 5};
    cfg.files = RateLimitTierConfig{30.0, 4};

    RateLimiterMiddleware limiter(cfg, nullptr, clock_fn_);
    auto next = [](const httplib::Request&, httplib::Response& res) { res.status = 200; };

    httplib::Request login_req;
    login_req.method = "POST";
    login_req.path = "/api/v1/auth/login";
    login_req.remote_addr = "203.0.113.10";

    for (int i = 0; i < 2; ++i) {
        httplib::Response res;
        limiter.process(login_req, res, next);
        EXPECT_EQ(res.status, 200);
        EXPECT_EQ(res.get_header_value("X-RateLimit-Policy"), "auth_sensitive");
    }

    // 3rd login attempt hits 429
    {
        httplib::Response res;
        limiter.process(login_req, res, next);
        EXPECT_EQ(res.status, 429);
        EXPECT_EQ(res.get_header_value("X-RateLimit-Policy"), "auth_sensitive");
        EXPECT_EQ(res.get_header_value("X-RateLimit-Limit"), "2");
    }

    // Same IP calling messaging and files endpoints MUST remain unaffected
    {
        httplib::Request msg_req;
        msg_req.method = "POST";
        msg_req.path = "/api/v1/messages";
        msg_req.remote_addr = "203.0.113.10";
        httplib::Response res;
        limiter.process(msg_req, res, next);
        EXPECT_EQ(res.status, 200);
        EXPECT_EQ(res.get_header_value("X-RateLimit-Policy"), "messaging");
        EXPECT_EQ(res.get_header_value("X-RateLimit-Limit"), "5");
    }
    {
        httplib::Request file_req;
        file_req.method = "POST";
        file_req.path = "/api/v1/files/upload/chunk";
        file_req.remote_addr = "203.0.113.10";
        httplib::Response res;
        limiter.process(file_req, res, next);
        EXPECT_EQ(res.status, 200);
        EXPECT_EQ(res.get_header_value("X-RateLimit-Policy"), "files");
        EXPECT_EQ(res.get_header_value("X-RateLimit-Limit"), "4");
    }
}

TEST_F(RateLimiterMiddlewareTest, HealthProbeExemptOnlyForDirectInternalLoopbackAndThrottledForExternalCallers) {
    GatewayRateLimitingConfig cfg;
    cfg.enabled = true;
    cfg.tiered_enabled = true;
    cfg.fallback_default = RateLimitTierConfig{1.0, 2};
    cfg.trusted_proxy_cidrs = {"10.0.0.0/8"};

    RateLimiterMiddleware limiter(cfg, nullptr, clock_fn_);
    auto next = [](const httplib::Request&, httplib::Response& res) { res.status = 200; };

    // 1. Direct loopback probe (kubelet / Docker HEALTHCHECK) is exempt
    httplib::Request local_health;
    local_health.method = "GET";
    local_health.path = "/health/ready";
    local_health.remote_addr = "127.0.0.1";
    for (int i = 0; i < 10; ++i) {
        httplib::Response res;
        limiter.process(local_health, res, next);
        EXPECT_EQ(res.status, 200);
        EXPECT_EQ(res.get_header_value("X-RateLimit-Policy"), "health_exempt");
    }
    EXPECT_EQ(limiter.tracked_client_count(), 0u);

    // 2. External caller hitting /health/ready directly is NOT exempt (throttled under fallback_default)
    httplib::Request ext_health;
    ext_health.method = "GET";
    ext_health.path = "/health/ready";
    ext_health.remote_addr = "198.51.100.77";
    for (int i = 0; i < 2; ++i) {
        httplib::Response res;
        limiter.process(ext_health, res, next);
        EXPECT_EQ(res.status, 200);
        EXPECT_EQ(res.get_header_value("X-RateLimit-Policy"), "default");
    }
    {
        httplib::Response res;
        limiter.process(ext_health, res, next);
        EXPECT_EQ(res.status, 429);
        EXPECT_EQ(res.get_header_value("X-RateLimit-Policy"), "default");
    }

    // 3. External caller forwarded via trusted proxy X-Forwarded-For is also NOT exempt
    httplib::Request proxied_ext_health;
    proxied_ext_health.method = "GET";
    proxied_ext_health.path = "/health/live";
    proxied_ext_health.remote_addr = "10.0.0.5";
    proxied_ext_health.headers.emplace("X-Forwarded-For", "198.51.100.88");
    for (int i = 0; i < 2; ++i) {
        httplib::Response res;
        limiter.process(proxied_ext_health, res, next);
        EXPECT_EQ(res.status, 200);
    }
    {
        httplib::Response res;
        limiter.process(proxied_ext_health, res, next);
        EXPECT_EQ(res.status, 429);
    }
}

TEST_F(RateLimiterMiddlewareTest, TrustedProxyCidrRightToLeftXffExtractionAndSpoofRejection) {
    // 1. Default fail-closed resolver (empty trusted CIDRs) NEVER trusts X-Forwarded-For
    {
        TrustedProxyIpResolver fail_closed({});
        EXPECT_EQ(fail_closed.resolve_client_ip("10.0.0.5", "203.0.113.99"), "10.0.0.5");
        EXPECT_EQ(fail_closed.resolve_client_ip("198.51.100.1", "1.2.3.4"), "198.51.100.1");
    }

    // 2. Configured IPv4 + IPv6 trusted proxy CIDRs
    TrustedProxyIpResolver resolver({"10.0.0.0/8", "172.16.0.0/12", "2001:db8:abcd::/48"});

    // Untrusted direct peer attempting to spoof X-Forwarded-For -> ignored!
    EXPECT_EQ(resolver.resolve_client_ip("203.0.113.50", "1.1.1.1"), "203.0.113.50");

    // Trusted proxy single hop -> returns real client IP
    EXPECT_EQ(resolver.resolve_client_ip("10.0.0.5", "203.0.113.42"), "203.0.113.42");

    // Multi-hop with attacker-injected spoofed left-side IP: "fake-ip, real-client, inner-proxy"
    // Right-to-left walk skips inner-proxy (172.16.1.10) and stops at real-client (203.0.113.42)!
    EXPECT_EQ(resolver.resolve_client_ip("10.0.0.5", "9.9.9.9, 203.0.113.42, 172.16.1.10"), "203.0.113.42");

    // IPv4-mapped IPv6 remote_addr matches IPv4 CIDR 10.0.0.0/8
    EXPECT_EQ(resolver.resolve_client_ip("::ffff:10.0.0.5", "203.0.113.7"), "203.0.113.7");

    // IPv6 trusted proxy CIDR
    EXPECT_EQ(resolver.resolve_client_ip("2001:db8:abcd::1", "2001:db8:9999::5"), "2001:db8:9999::5");

    // Malformed hop fails closed
    EXPECT_EQ(resolver.resolve_client_ip("10.0.0.5", "not-an-ip"), "10.0.0.5");
}

TEST_F(RateLimiterMiddlewareTest, AuditObservationCapturesResolvedRealClientIpAndTierMetadataOn429) {
    GatewayRateLimitingConfig cfg;
    cfg.enabled = true;
    cfg.tiered_enabled = true;
    cfg.auth_sensitive = RateLimitTierConfig{0.5, 1};
    cfg.trusted_proxy_cidrs = {"10.0.0.0/8"};

    auto audit_rec = std::make_shared<RecordingAuditProducer>();
    RateLimiterMiddleware limiter(cfg, audit_rec, clock_fn_);
    auto next = [](const httplib::Request&, httplib::Response& res) { res.status = 200; };

    httplib::Request req;
    req.method = "POST";
    req.path = "/api/v1/auth/login";
    req.remote_addr = "10.0.0.5";
    req.headers.emplace("X-Forwarded-For", "1.2.3.4, 203.0.113.77");
    req.headers.emplace("X-Request-ID", "req-gw011");

    {
        httplib::Response res;
        limiter.process(req, res, next);
        EXPECT_EQ(res.status, 200);
    }
    {
        httplib::Response res;
        limiter.process(req, res, next);
        EXPECT_EQ(res.status, 429);
    }

    ASSERT_EQ(audit_rec->observations.size(), 1u);
    const auto& obs = audit_rec->observations[0];
    EXPECT_EQ(obs.type, audit::GatewayAuditEventType::RateLimitExceeded);
    EXPECT_EQ(obs.client_ip, "203.0.113.77"); // Real client IP, not 10.0.0.5 and not spoofed 1.2.3.4
    EXPECT_EQ(obs.metadata.at("tier"), "auth_sensitive");
    EXPECT_EQ(obs.metadata.at("limit"), "1");
}

} // namespace
} // namespace securecloud::gateway::http
