#pragma once

#include "http/middleware/middleware.hpp"
#include "securecloud/metrics/metrics_registry.hpp"

#include <memory>
#include <string>
#include <string_view>

namespace securecloud::gateway::http {

/// Middleware recording low-cardinality HTTP Golden Signals and security rejection metrics.
class MetricsMiddleware : public Middleware {
  public:
    explicit MetricsMiddleware(std::shared_ptr<common::metrics::MetricsRegistry> registry);

    void process(const httplib::Request& req, httplib::Response& res, const NextHandler& next) override;

    /// Maps an arbitrary HTTP path into a bounded, PII-free route group label.
    [[nodiscard]] static std::string_view classify_route_group(std::string_view path) noexcept;

    /// Maps an HTTP status code to its class ("2xx", "3xx", "4xx", "5xx", or "other").
    [[nodiscard]] static std::string_view classify_status_class(int status) noexcept;

  private:
    std::shared_ptr<common::metrics::MetricsRegistry> registry_;
    std::shared_ptr<common::metrics::Gauge> in_flight_;
};

} // namespace securecloud::gateway::http
