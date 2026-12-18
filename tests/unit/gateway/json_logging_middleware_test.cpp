#include "http/middleware/logging_middleware.hpp"
#include "http/middleware/request_id_middleware.hpp"
#include "http/middleware/tracing_middleware.hpp"
#include "securecloud/logging/json_logger.hpp"
#include "securecloud/tracing/trace_context.hpp"

#include <gtest/gtest.h>
#include <httplib.h>
#include <memory>
#include <string>
#include <vector>

namespace securecloud::gateway::http::test {
namespace {

TEST(JsonLoggingMiddlewareTest, LogsStructuredJsonWithTraceIdRequestIdAndZeroUrlPii) {
    std::vector<std::string> lines;
    common::logging::JsonLoggerConfig log_cfg;
    log_cfg.service_name = "gateway";
    log_cfg.min_level = common::logging::LogLevel::Info;
    log_cfg.format = common::logging::LogFormat::Json;
    log_cfg.sink = [&](const std::string& line) { lines.push_back(line); };

    auto logger = std::make_shared<common::logging::JsonLogger>(std::move(log_cfg));

    RequestIdMiddleware req_id_mw;
    TracingMiddleware tracing_mw(nullptr);
    LoggingMiddleware logging_mw(logger);

    const std::string incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    httplib::Request req;
    httplib::Response res;
    req.method = "POST";
    req.path = "/api/v1/conversations/01930000-0000-7000-8000-000000000099/messages";
    req.set_header("traceparent", "00-" + incoming_trace_id + "-00f067aa0ba902b7-01");
    req.set_header("X-Request-ID", "01930000-0000-7000-8000-222222222222");

    req_id_mw.process(req, res, [&](const httplib::Request& r1, httplib::Response& s1) {
        tracing_mw.process(r1, s1, [&](const httplib::Request& r2, httplib::Response& s2) {
            logging_mw.process(r2, s2, [](const httplib::Request&, httplib::Response& s3) { s3.status = 401; });
        });
    });

    ASSERT_EQ(lines.size(), 1U);
    const std::string& line = lines.front();
    EXPECT_NE(line.find("\"level\":\"WARN\""), std::string::npos);
    EXPECT_NE(line.find("\"service\":\"gateway\""), std::string::npos);
    EXPECT_NE(line.find("\"trace_id\":\"" + incoming_trace_id + "\""), std::string::npos);
    EXPECT_NE(line.find("\"span_id\":\""), std::string::npos);
    EXPECT_NE(line.find("\"request_id\":\"01930000-0000-7000-8000-222222222222\""), std::string::npos);
    EXPECT_NE(line.find("\"route_group\":\"messaging\""), std::string::npos);
    EXPECT_NE(line.find("\"status\":\"401\""), std::string::npos);
    EXPECT_EQ(line.find("01930000-0000-7000-8000-000000000099"), std::string::npos);
}

} // namespace
} // namespace securecloud::gateway::http::test
