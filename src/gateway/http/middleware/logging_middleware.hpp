#pragma once

#include "http/middleware/middleware.hpp"
#include "securecloud/logging/json_logger.hpp"

#include <functional>
#include <memory>
#include <string>

namespace securecloud::gateway::http {

/// Middleware that logs incoming HTTP requests with latency metrics and secret scrubbing.
class LoggingMiddleware : public Middleware {
  public:
    using LogSink = std::function<void(const std::string&)>;

    explicit LoggingMiddleware(LogSink sink = nullptr);
    explicit LoggingMiddleware(std::shared_ptr<common::logging::JsonLogger> logger);

    void process(const httplib::Request& req, httplib::Response& res, const NextHandler& next) override;

    [[nodiscard]] static bool is_sensitive_auth_route(const std::string& path) noexcept;

  private:
    LogSink sink_;
    std::shared_ptr<common::logging::JsonLogger> logger_;
};

} // namespace securecloud::gateway::http
