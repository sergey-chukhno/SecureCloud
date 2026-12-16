#include "http/middleware/metrics_middleware.hpp"

#include <chrono>
#include <httplib.h>
#include <utility>

namespace securecloud::gateway::http {

namespace {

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
    }
}

std::string MetricsMiddleware::classify_route_group(std::string_view path) {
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

std::string MetricsMiddleware::classify_status_class(int status) {
    if (status >= 200 && status < 300) {
        return "2xx";
    }
    if (status >= 300 && status < 400) {
        return "3xx";
    }
    if (status >= 400 && status < 500) {
        return "4xx";
    }
    if (status >= 500 && status < 600) {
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
    const std::string route_group = classify_route_group(req.path);
    const std::string method = normalize_http_method(req.method);
    const std::string status_class = classify_status_class(res.status);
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

    if (res.status == 429) {
        registry_
            ->counter("securecloud_gateway_rate_limit_rejections_total",
                      "Total HTTP 429 requests rejected by Gateway rate limiters.", {{"route_group", route_group}})
            ->increment();
    } else if (res.status == 401 || res.status == 403) {
        registry_
            ->counter("securecloud_gateway_auth_rejections_total",
                      "Total HTTP 401/403 authentication or authorization rejections at the Gateway.",
                      {{"route_group", route_group}, {"status", status_code}})
            ->increment();
    }
}

} // namespace securecloud::gateway::http
