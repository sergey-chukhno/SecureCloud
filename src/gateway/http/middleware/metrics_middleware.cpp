#include "http/middleware/metrics_middleware.hpp"

#include <array>
#include <chrono>
#include <httplib.h>
#include <utility>

namespace securecloud::gateway::http {

namespace {

constexpr int k_http_2xx_min = 200;
constexpr int k_http_3xx_min = 300;
constexpr int k_http_4xx_min = 400;
constexpr int k_http_5xx_min = 500;
constexpr int k_http_6xx_min = 600;
constexpr int k_http_unauthorized = 401;
constexpr int k_http_forbidden = 403;
constexpr int k_http_too_many_requests = 429;
constexpr std::array<std::string_view, 6> k_security_route_groups = {
    "auth", "users", "messaging", "files", "keys", "other",
};
constexpr std::array<std::string_view, 2> k_auth_rejection_statuses = {"401", "403"};
constexpr std::array<std::string_view, 5> k_preinit_http_methods = {"GET", "POST", "PUT", "PATCH", "DELETE"};

class InFlightGuard {
  public:
    explicit InFlightGuard(std::shared_ptr<common::metrics::Gauge> gauge) noexcept : gauge_(std::move(gauge)) {
        if (gauge_) {
            gauge_->increment(1.0);
        }
    }
    ~InFlightGuard() noexcept {
        if (gauge_) {
            gauge_->decrement(1.0);
        }
    }
    InFlightGuard(const InFlightGuard&) = delete;
    InFlightGuard& operator=(const InFlightGuard&) = delete;

  private:
    std::shared_ptr<common::metrics::Gauge> gauge_;
};

std::string normalize_http_method(std::string_view method) {
    if (method == "GET" || method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE" ||
        method == "HEAD" || method == "OPTIONS") {
        return std::string(method);
    }
    return "OTHER";
}

} // namespace

MetricsMiddleware::MetricsMiddleware(std::shared_ptr<common::metrics::MetricsRegistry> registry)
    : registry_(std::move(registry)) {
    if (registry_) {
        in_flight_ = registry_->gauge("securecloud_gateway_http_in_flight_requests",
                                      "Number of HTTP requests currently being processed by the Gateway.");
        // Pre-initialize security rejection counters to 0 so Prometheus increase()
        // captures the very first burst immediately after a fresh restart.
        for (const auto route_group : k_security_route_groups) {
            const std::string rg(route_group);
            (void)registry_->counter("securecloud_gateway_rate_limit_rejections_total",
                                     "Total HTTP 429 requests rejected by Gateway rate limiters.",
                                     {{"route_group", rg}});
            for (const auto status : k_auth_rejection_statuses) {
                (void)registry_->counter(
                    "securecloud_gateway_auth_rejections_total",
                    "Total HTTP 401/403 authentication or authorization rejections at the Gateway.",
                    {{"route_group", rg}, {"status", std::string(status)}});
            }
            for (const auto method : k_preinit_http_methods) {
                (void)registry_->counter(
                    "securecloud_gateway_http_requests_total",
                    "Total HTTP requests handled by the SecureCloud Gateway.",
                    {{"method", std::string(method)}, {"route_group", rg}, {"status_class", "5xx"}});
            }
        }
    }
}

std::string_view MetricsMiddleware::classify_route_group(std::string_view path) noexcept {
    if (path == "/health" || path == "/healthz" || path == "/ready" || path == "/live" ||
        path.starts_with("/health/")) {
        return "health";
    }
    if (path.starts_with("/api/v1/auth") || path.starts_with("/auth")) {
        return "auth";
    }
    if (path.starts_with("/api/v1/users")) {
        return "users";
    }
    if (path.starts_with("/api/v1/conversations") || path.starts_with("/api/v1/messages")) {
        return "messaging";
    }
    if (path.starts_with("/api/v1/files")) {
        return "files";
    }
    if (path.starts_with("/api/v1/keys") || path.starts_with("/api/v1/devices")) {
        return "keys";
    }
    return "other";
}

std::string_view MetricsMiddleware::classify_status_class(int status) noexcept {
    if (status >= k_http_2xx_min && status < k_http_3xx_min) {
        return "2xx";
    }
    if (status >= k_http_3xx_min && status < k_http_4xx_min) {
        return "3xx";
    }
    if (status >= k_http_4xx_min && status < k_http_5xx_min) {
        return "4xx";
    }
    if (status >= k_http_5xx_min && status < k_http_6xx_min) {
        return "5xx";
    }
    return "other";
}

void MetricsMiddleware::process(const httplib::Request& req, httplib::Response& res, const NextHandler& next) {
    if (!registry_) {
        next(req, res);
        return;
    }

    InFlightGuard guard(in_flight_);
    const auto start = std::chrono::steady_clock::now();

    next(req, res);

    const double duration_sec = std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count();
    const std::string route_group(classify_route_group(req.path));
    const std::string method = normalize_http_method(req.method);
    const std::string status_class(classify_status_class(res.status));
    const std::string status_code = std::to_string(res.status);

    registry_
        ->counter("securecloud_gateway_http_requests_total", "Total HTTP requests handled by the SecureCloud Gateway.",
                  {{"method", method}, {"route_group", route_group}, {"status_class", status_class}})
        ->increment();

    registry_
        ->histogram("securecloud_gateway_http_request_duration_seconds",
                    "HTTP request latency distribution in seconds at the SecureCloud Gateway.",
                    {{"route_group", route_group}})
        ->observe(duration_sec);

    if (res.status == k_http_too_many_requests) {
        registry_
            ->counter("securecloud_gateway_rate_limit_rejections_total",
                      "Total HTTP 429 requests rejected by Gateway rate limiters.", {{"route_group", route_group}})
            ->increment();
    } else if (res.status == k_http_unauthorized || res.status == k_http_forbidden) {
        registry_
            ->counter("securecloud_gateway_auth_rejections_total",
                      "Total HTTP 401/403 authentication or authorization rejections at the Gateway.",
                      {{"route_group", route_group}, {"status", status_code}})
            ->increment();
    }
}

} // namespace securecloud::gateway::http
