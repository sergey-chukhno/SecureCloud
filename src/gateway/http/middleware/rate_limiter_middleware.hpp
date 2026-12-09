#pragma once

#include "audit/gateway_audit_producer.hpp"
#include "gateway_config.hpp"
#include "http/middleware/middleware.hpp"
#include "http/middleware/trusted_proxy_ip_resolver.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>

namespace httplib {
struct Request;
struct Response;
} // namespace httplib

namespace securecloud::gateway::http {

/// Endpoint traffic classes for tiered Gateway rate limiting (GW-011).
enum class RateLimitTier {
    HealthExempt,
    AuthSensitive,
    AuthStandard,
    Messaging,
    Files,
    Default,
};

[[nodiscard]] std::string_view to_string(RateLimitTier tier) noexcept;

/// Token-bucket rate limiter middleware enforcing tiered per-endpoint-class throttling,
/// CIDR-validated X-Forwarded-For client IP extraction, and strictly bounded LRU memory
/// tracking (ADR-009, ADR-010, GW-009-T02, GW-011).
class RateLimiterMiddleware : public Middleware {
  public:
    using ClockFn = std::function<std::chrono::steady_clock::time_point()>;

    struct AcquireResult {
        bool allowed{false};
        uint32_t remaining{0};
        uint32_t limit{0};
        uint32_t retry_after_sec{0};
        uint32_t reset_sec{0};
        RateLimitTier tier{RateLimitTier::Default};
    };

    explicit RateLimiterMiddleware(GatewayRateLimitingConfig config,
                                   std::shared_ptr<audit::IGatewayAuditProducer> audit_producer = nullptr,
                                   ClockFn clock_fn = nullptr);

    explicit RateLimiterMiddleware(const GatewayConfig& config,
                                   std::shared_ptr<audit::IGatewayAuditProducer> audit_producer = nullptr,
                                   ClockFn clock_fn = nullptr);

    ~RateLimiterMiddleware() override = default;

    RateLimiterMiddleware(const RateLimiterMiddleware&) = delete;
    RateLimiterMiddleware& operator=(const RateLimiterMiddleware&) = delete;
    RateLimiterMiddleware(RateLimiterMiddleware&&) noexcept = delete;
    RateLimiterMiddleware& operator=(RateLimiterMiddleware&&) noexcept = delete;

    void process(const httplib::Request& req, httplib::Response& res, const NextHandler& next) override;

    /// Classifies an HTTP (method, path) into a RateLimitTier (GW-011).
    [[nodiscard]] static RateLimitTier classify_route(std::string_view method, std::string_view path) noexcept;

    /// Attempts token acquisition for a given identity key using legacy default bucket limits.
    [[nodiscard]] AcquireResult acquire(const std::string& key);

    /// Attempts token acquisition for a given identity key under a specific tier & limits.
    [[nodiscard]] AcquireResult acquire(const std::string& key, RateLimitTier tier, double refill_rate_per_sec,
                                        uint32_t burst_capacity);

    /// Resolves client key using legacy direct remote_addr (no trusted proxy XFF).
    [[nodiscard]] static std::string resolve_client_key(const httplib::Request& req);

    /// Resolves client key with CIDR-validated X-Forwarded-For extraction.
    [[nodiscard]] std::string resolve_client_key_with_proxy(const httplib::Request& req,
                                                            std::string* out_resolved_ip = nullptr) const;

    /// Returns current number of tracked clients in LRU memory cache.
    [[nodiscard]] size_t tracked_client_count() const;

    /// Prunes idle client entries exceeding client_ttl. Returns count of pruned entries.
    size_t prune_expired();

    /// Clears all tracked clients (primarily for test resets).
    void clear();

    [[nodiscard]] const GatewayRateLimitingConfig& config() const noexcept { return config_; }
    [[nodiscard]] const TrustedProxyIpResolver& ip_resolver() const noexcept { return ip_resolver_; }

  private:
    struct ClientEntry {
        double tokens{0.0};
        std::chrono::steady_clock::time_point last_refill;
        std::list<std::string>::iterator lru_iter;
    };

    [[nodiscard]] RateLimitTierConfig limits_for_tier(RateLimitTier tier, bool path_empty) const noexcept;
    static std::string extract_request_id(const httplib::Request& req, const httplib::Response& res);

    GatewayRateLimitingConfig config_;
    TrustedProxyIpResolver ip_resolver_;
    std::shared_ptr<audit::IGatewayAuditProducer> audit_producer_{nullptr};
    ClockFn clock_fn_;
    mutable std::mutex mutex_;
    std::list<std::string> lru_list_;
    std::unordered_map<std::string, ClientEntry> client_map_;
};

} // namespace securecloud::gateway::http
