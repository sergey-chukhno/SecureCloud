#include "http/middleware/rate_limiter_middleware.hpp"

#include "http/auth/authenticated_context.hpp"
#include "http/auth/authentication_middleware.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <httplib.h>
#include <nlohmann/json.hpp>

namespace securecloud::gateway::http {
namespace {

[[nodiscard]] bool starts_with(std::string_view sv, std::string_view prefix) noexcept {
    return sv.size() >= prefix.size() && sv.substr(0, prefix.size()) == prefix;
}

[[nodiscard]] std::string_view strip_query(std::string_view path) noexcept {
    if (const size_t q = path.find('?'); q != std::string_view::npos) {
        return path.substr(0, q);
    }
    return path;
}

} // namespace

std::string_view to_string(RateLimitTier tier) noexcept {
    switch (tier) {
    case RateLimitTier::HealthExempt:
        return "health_exempt";
    case RateLimitTier::AuthSensitive:
        return "auth_sensitive";
    case RateLimitTier::AuthStandard:
        return "auth_standard";
    case RateLimitTier::Messaging:
        return "messaging";
    case RateLimitTier::Files:
        return "files";
    case RateLimitTier::Default:
        return "default";
    }
    return "default";
}

RateLimiterMiddleware::RateLimiterMiddleware(GatewayRateLimitingConfig config,
                                             std::shared_ptr<audit::IGatewayAuditProducer> audit_producer,
                                             ClockFn clock_fn)
    : config_(std::move(config)), ip_resolver_(config_.trusted_proxy_cidrs), audit_producer_(std::move(audit_producer)),
      clock_fn_(std::move(clock_fn)) {}

RateLimiterMiddleware::RateLimiterMiddleware(const GatewayConfig& config,
                                             std::shared_ptr<audit::IGatewayAuditProducer> audit_producer,
                                             ClockFn clock_fn)
    : RateLimiterMiddleware(config.rate_limiting, std::move(audit_producer), std::move(clock_fn)) {}

RateLimitTier RateLimiterMiddleware::classify_route(std::string_view method, std::string_view path) noexcept {
    const std::string_view clean_path = strip_query(path);
    if (clean_path.empty()) {
        return RateLimitTier::Default;
    }

    // 1. Health endpoints (exempt only for direct internal/loopback probes in process())
    if (clean_path == "/health" || clean_path == "/health/live" || clean_path == "/health/ready") {
        return RateLimitTier::HealthExempt;
    }

    // 2. Auth sensitive endpoints (fail-closed prefix rule for POST /api/v1/auth/* and device pairing)
    if (starts_with(clean_path, "/api/v1/auth/")) {
        if (clean_path == "/api/v1/auth/refresh" || clean_path == "/api/v1/auth/revoke" ||
            clean_path == "/api/v1/auth/logout" || clean_path == "/api/v1/auth/me" ||
            clean_path == "/api/v1/auth/device/register") {
            return RateLimitTier::AuthStandard;
        }
        if (method == "POST" || method == "PUT" || method == "DELETE" || method.empty()) {
            return RateLimitTier::AuthSensitive;
        }
        return RateLimitTier::AuthStandard;
    }
    if (clean_path == "/api/v1/devices/pair" || clean_path == "/api/v1/devices/pairing") {
        return RateLimitTier::AuthSensitive;
    }

    // 3. Auth standard, profiles, device lifecycle & audit endpoints
    if (clean_path == "/api/v1/users" || starts_with(clean_path, "/api/v1/users/") || clean_path == "/api/v1/devices" ||
        starts_with(clean_path, "/api/v1/devices/") || clean_path == "/api/v1/audit" ||
        starts_with(clean_path, "/api/v1/audit/")) {
        return RateLimitTier::AuthStandard;
    }

    // 4. Messaging, conversations, sync, presence & realtime endpoints
    if (clean_path == "/api/v1/messages" || starts_with(clean_path, "/api/v1/messages/") ||
        clean_path == "/api/v1/conversations" || starts_with(clean_path, "/api/v1/conversations/") ||
        clean_path == "/api/v1/sync" || starts_with(clean_path, "/api/v1/sync/") || clean_path == "/api/v1/presence" ||
        starts_with(clean_path, "/api/v1/presence/") || clean_path == "/api/v1/realtime" ||
        starts_with(clean_path, "/api/v1/realtime/")) {
        return RateLimitTier::Messaging;
    }

    // 5. Encrypted files endpoints
    if (clean_path == "/api/v1/files" || starts_with(clean_path, "/api/v1/files/")) {
        return RateLimitTier::Files;
    }

    return RateLimitTier::Default;
}

RateLimitTierConfig RateLimiterMiddleware::limits_for_tier(RateLimitTier tier, bool path_empty) const noexcept {
    if (!config_.tiered_enabled || path_empty) {
        return RateLimitTierConfig{config_.refill_rate_per_sec, config_.burst_capacity};
    }

    switch (tier) {
    case RateLimitTier::AuthSensitive:
        return config_.auth_sensitive;
    case RateLimitTier::AuthStandard:
        return config_.auth_standard;
    case RateLimitTier::Messaging:
        return config_.messaging;
    case RateLimitTier::Files:
        return config_.files;
    case RateLimitTier::HealthExempt:
    case RateLimitTier::Default:
        return config_.fallback_default;
    }
    return config_.fallback_default;
}

void RateLimiterMiddleware::process(const httplib::Request& req, httplib::Response& res, const NextHandler& next) {
    if (!config_.enabled) {
        next(req, res);
        return;
    }

    const std::string xff = req.has_header("X-Forwarded-For") ? req.get_header_value("X-Forwarded-For") : std::string{};
    RateLimitTier tier = config_.tiered_enabled ? classify_route(req.method, req.path) : RateLimitTier::Default;

    // Safeguard #1: Only exempt /health/* for direct internal/loopback probes (no external XFF hop).
    // External callers hitting /health/* are rate-limited under the conservative fallback tier.
    if (tier == RateLimitTier::HealthExempt) {
        if (ip_resolver_.is_direct_internal_probe(req.remote_addr, xff)) {
            res.set_header("X-RateLimit-Policy", std::string(to_string(RateLimitTier::HealthExempt)));
            next(req, res);
            return;
        }
        tier = RateLimitTier::Default;
    }

    std::string resolved_ip;
    const std::string base_key = resolve_client_key_with_proxy(req, &resolved_ip);
    const bool path_empty = req.path.empty();
    const std::string bucket_key =
        (config_.tiered_enabled && !path_empty) ? (std::string(to_string(tier)) + ":" + base_key) : base_key;

    const RateLimitTierConfig tier_limits = limits_for_tier(tier, path_empty);
    const auto acquire_res = acquire(bucket_key, tier, tier_limits.refill_rate_per_sec, tier_limits.burst_capacity);

    res.set_header("X-RateLimit-Policy", std::string(to_string(tier)));
    res.set_header("X-RateLimit-Limit", std::to_string(acquire_res.limit));
    res.set_header("X-RateLimit-Remaining", std::to_string(acquire_res.remaining));
    res.set_header("X-RateLimit-Reset", std::to_string(acquire_res.reset_sec));

    if (!acquire_res.allowed) {
        res.set_header("Retry-After", std::to_string(acquire_res.retry_after_sec));

        const std::string req_id = extract_request_id(req, res);

        if (audit_producer_) {
            audit::GatewayAuditObservation obs;
            obs.type = audit::GatewayAuditEventType::RateLimitExceeded;
            obs.client_ip = resolved_ip.empty() ? req.remote_addr : resolved_ip;
            obs.route_class = req.path;
            obs.http_method = req.method;
            obs.client_request_id = req_id;

            if (auto auth_ctx = AuthenticationMiddleware::get_context(req)) {
                obs.actor_id = auth_ctx->user_id();
                obs.device_id = auth_ctx->device_id();
                obs.session_id = auth_ctx->session_id();
            }

            obs.metadata["limit"] = std::to_string(acquire_res.limit);
            obs.metadata["tier"] = std::string(to_string(tier));
            obs.metadata["key"] = bucket_key;

            audit_producer_->record_observation(obs);
        }

        nlohmann::json problem = {{"type", "https://securecloud.local/errors/rate-limit-exceeded"},
                                  {"title", "Rate Limit Exceeded"},
                                  {"status", 429},
                                  {"detail", "Too many requests from identity/IP key within the rate limit window."},
                                  {"instance", "/requests/" + req_id}};
        res.status = 429;
        res.set_content(problem.dump(), "application/problem+json");
        return;
    }

    next(req, res);
}

RateLimiterMiddleware::AcquireResult RateLimiterMiddleware::acquire(const std::string& key) {
    return acquire(key, RateLimitTier::Default, config_.refill_rate_per_sec, config_.burst_capacity);
}

RateLimiterMiddleware::AcquireResult RateLimiterMiddleware::acquire(const std::string& key, RateLimitTier tier,
                                                                    double refill_rate_per_sec,
                                                                    uint32_t burst_capacity) {
    std::lock_guard<std::mutex> lock(mutex_);

    const auto now_tp = clock_fn_ ? clock_fn_() : std::chrono::steady_clock::now();
    const auto epoch_sec = std::chrono::duration_cast<std::chrono::seconds>(now_tp.time_since_epoch()).count();
    const double safe_refill = std::max(0.01, refill_rate_per_sec);

    auto it = client_map_.find(key);

    if (it == client_map_.end()) {
        if (client_map_.size() >= config_.max_tracked_clients && !lru_list_.empty()) {
            const std::string oldest_key = lru_list_.back();
            client_map_.erase(oldest_key);
            lru_list_.pop_back();
        }

        lru_list_.push_front(key);
        ClientEntry entry{
            .tokens = static_cast<double>(burst_capacity) - 1.0, .last_refill = now_tp, .lru_iter = lru_list_.begin()};
        client_map_.emplace(key, entry);

        return AcquireResult{.allowed = true,
                             .remaining = burst_capacity > 0 ? burst_capacity - 1 : 0,
                             .limit = burst_capacity,
                             .retry_after_sec = 0,
                             .reset_sec = static_cast<uint32_t>(epoch_sec + 1),
                             .tier = tier};
    }

    lru_list_.erase(it->second.lru_iter);
    lru_list_.push_front(key);
    it->second.lru_iter = lru_list_.begin();

    auto& entry = it->second;
    const auto elapsed_sec =
        std::chrono::duration_cast<std::chrono::duration<double>>(now_tp - entry.last_refill).count();
    entry.last_refill = now_tp;

    entry.tokens = std::min(static_cast<double>(burst_capacity), entry.tokens + (elapsed_sec * safe_refill));

    if (entry.tokens >= 1.0) {
        entry.tokens -= 1.0;
        const uint32_t remaining = static_cast<uint32_t>(std::floor(entry.tokens));

        return AcquireResult{.allowed = true,
                             .remaining = remaining,
                             .limit = burst_capacity,
                             .retry_after_sec = 0,
                             .reset_sec = static_cast<uint32_t>(epoch_sec + 1),
                             .tier = tier};
    }

    const double missing_tokens = 1.0 - entry.tokens;
    const uint32_t retry_after = static_cast<uint32_t>(std::ceil(missing_tokens / safe_refill));

    return AcquireResult{.allowed = false,
                         .remaining = 0,
                         .limit = burst_capacity,
                         .retry_after_sec = std::max(1u, retry_after),
                         .reset_sec = static_cast<uint32_t>(epoch_sec + retry_after),
                         .tier = tier};
}

std::string RateLimiterMiddleware::resolve_client_key(const httplib::Request& req) {
    if (auto auth_ctx = AuthenticationMiddleware::get_context(req)) {
        if (!auth_ctx->user_id().empty()) {
            return "usr:" + auth_ctx->user_id();
        }
    }
    if (!req.remote_addr.empty()) {
        return "ip:" + req.remote_addr;
    }
    return "ip:127.0.0.1";
}

std::string RateLimiterMiddleware::resolve_client_key_with_proxy(const httplib::Request& req,
                                                                 std::string* out_resolved_ip) const {
    const std::string xff = req.has_header("X-Forwarded-For") ? req.get_header_value("X-Forwarded-For") : std::string{};
    const std::string resolved_ip = ip_resolver_.resolve_client_ip(req.remote_addr, xff);
    if (out_resolved_ip != nullptr) {
        *out_resolved_ip = resolved_ip;
    }

    if (auto auth_ctx = AuthenticationMiddleware::get_context(req)) {
        if (!auth_ctx->user_id().empty()) {
            return "usr:" + auth_ctx->user_id();
        }
    }
    return "ip:" + resolved_ip;
}

size_t RateLimiterMiddleware::tracked_client_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return client_map_.size();
}

size_t RateLimiterMiddleware::prune_expired() {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto now_tp = clock_fn_ ? clock_fn_() : std::chrono::steady_clock::now();
    size_t pruned_count = 0;

    for (auto it = client_map_.begin(); it != client_map_.end();) {
        if (now_tp - it->second.last_refill > config_.client_ttl) {
            lru_list_.erase(it->second.lru_iter);
            it = client_map_.erase(it);
            ++pruned_count;
        } else {
            ++it;
        }
    }

    return pruned_count;
}

void RateLimiterMiddleware::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    client_map_.clear();
    lru_list_.clear();
}

std::string RateLimiterMiddleware::extract_request_id(const httplib::Request& req, const httplib::Response& res) {
    if (req.has_header("X-Request-ID")) {
        return req.get_header_value("X-Request-ID");
    }
    if (res.has_header("X-Request-ID")) {
        return res.get_header_value("X-Request-ID");
    }
    return "unknown";
}

} // namespace securecloud::gateway::http
