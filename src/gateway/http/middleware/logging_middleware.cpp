#include "http/middleware/logging_middleware.hpp"

#include "http/middleware/metrics_middleware.hpp"
#include "http/middleware/request_id_middleware.hpp"

#include <chrono>
#include <httplib.h>
#include <iostream>
#include <string>
#include <utility>

namespace securecloud::gateway::http {

namespace {

constexpr int k_http_client_error_min = 400;
constexpr int k_http_server_error_min = 500;

common::logging::LogLevel level_for_status(int status) noexcept {
    if (status >= k_http_server_error_min) {
        return common::logging::LogLevel::Error;
    }
    if (status >= k_http_client_error_min) {
        return common::logging::LogLevel::Warn;
    }
    return common::logging::LogLevel::Info;
}

} // namespace

LoggingMiddleware::LoggingMiddleware(LogSink sink) : sink_(std::move(sink)) {}

LoggingMiddleware::LoggingMiddleware(std::shared_ptr<common::logging::JsonLogger> logger)
    : logger_(std::move(logger)) {}

bool LoggingMiddleware::is_sensitive_auth_route(const std::string& path) noexcept {
    return path.starts_with("/auth") || path.starts_with("/api/v1/auth");
}

void LoggingMiddleware::process(const httplib::Request& req, httplib::Response& res, const NextHandler& next) {
    auto start_time = std::chrono::steady_clock::now();

    next(req, res);

    auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start_time);

    std::string req_id;
    if (res.has_header(RequestIdMiddleware::k_request_id_header)) {
        req_id = res.get_header_value(RequestIdMiddleware::k_request_id_header);
    }

    if (logger_) {
        common::logging::LogFields fields = {
            {"method", req.method},
            {"route_group", std::string(MetricsMiddleware::classify_route_group(req.path))},
            {"status", std::to_string(res.status)},
            {"duration_ms", std::to_string(elapsed.count())},
        };
        if (!req_id.empty()) {
            fields.emplace_back("request_id", req_id);
        }
        logger_->log(level_for_status(res.status), "HTTP request completed", fields);
        return;
    }

    std::string line = "[HTTP] " + req.method + " " + req.path + " -> " + std::to_string(res.status) + " (" +
                       std::to_string(elapsed.count()) + "ms)";
    if (!req_id.empty()) {
        line += " [" + req_id + "]";
    }

    if (sink_) {
        sink_(line);
    } else {
        std::cout << line << "\n";
    }
}

} // namespace securecloud::gateway::http
