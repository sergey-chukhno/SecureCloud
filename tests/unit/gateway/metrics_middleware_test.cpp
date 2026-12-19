#include "http/middleware/metrics_middleware.hpp"
#include "securecloud/metrics/metrics_registry.hpp"

#include <gtest/gtest.h>
#include <httplib.h>
#include <memory>
#include <string>

namespace securecloud::gateway::http::test {
namespace {

TEST(MetricsMiddlewareTest, RecordsGoldenSignalsAndSecurityRejectionsWithoutPii) {
    auto registry = std::make_shared<common::metrics::MetricsRegistry>("gateway", "1.1.0");
    MetricsMiddleware middleware(registry);

    // 1. Successful messaging request containing a high-cardinality UUID path
    {
        httplib::Request req;
        httplib::Response res;
        req.method = "POST";
        req.path = "/api/v1/conversations/01930000-0000-7000-8000-000000000099/messages";
        middleware.process(req, res, [](const httplib::Request&, httplib::Response& r) { r.status = 200; });
    }

    // 2. Brute-force HTTP 429 on auth route
    {
        httplib::Request req;
        httplib::Response res;
        req.method = "POST";
        req.path = "/api/v1/auth/login";
        middleware.process(req, res, [](const httplib::Request&, httplib::Response& r) { r.status = 429; });
    }

    // 3. Unauthorized HTTP 401 on files route
    {
        httplib::Request req;
        httplib::Response res;
        req.method = "GET";
        req.path = "/api/v1/files/secret-file-id-12345";
        middleware.process(req, res, [](const httplib::Request&, httplib::Response& r) { r.status = 401; });
    }

    const std::string out = registry->render_prometheus_text();

    EXPECT_NE(out.find("securecloud_gateway_http_requests_total{method=\"POST\",route_group=\"messaging\",status_class="
                       "\"2xx\"} 1"),
              std::string::npos);
    EXPECT_NE(
        out.find(
            "securecloud_gateway_http_requests_total{method=\"POST\",route_group=\"auth\",status_class=\"4xx\"} 1"),
        std::string::npos);
    EXPECT_NE(out.find("securecloud_gateway_rate_limit_rejections_total{route_group=\"auth\"} 1"), std::string::npos);
    EXPECT_NE(out.find("securecloud_gateway_auth_rejections_total{route_group=\"files\",status=\"401\"} 1"),
              std::string::npos);
    EXPECT_NE(out.find("securecloud_gateway_http_in_flight_requests 0"), std::string::npos);
    EXPECT_NE(out.find("securecloud_gateway_http_request_duration_seconds_count{route_group=\"messaging\"} 1"),
              std::string::npos);

    // Zero PII / high-cardinality path IDs in Prometheus labels
    EXPECT_EQ(out.find("01930000-0000-7000-8000-000000000099"), std::string::npos);
    EXPECT_EQ(out.find("secret-file-id-12345"), std::string::npos);
}

TEST(MetricsMiddlewareTest, PreInitializesSecurityCountersToZeroAtStartup) {
    auto registry = std::make_shared<common::metrics::MetricsRegistry>("gateway", "1.1.0");
    MetricsMiddleware middleware(registry);
    (void)middleware;

    const std::string out = registry->render_prometheus_text();
    EXPECT_NE(out.find("securecloud_gateway_auth_rejections_total{route_group=\"auth\",status=\"401\"} 0"),
              std::string::npos);
    EXPECT_NE(out.find("securecloud_gateway_rate_limit_rejections_total{route_group=\"auth\"} 0"), std::string::npos);
    EXPECT_NE(out.find("securecloud_gateway_auth_rejections_total{route_group=\"other\",status=\"401\"} 0"),
              std::string::npos);
    EXPECT_NE(out.find("securecloud_gateway_rate_limit_rejections_total{route_group=\"other\"} 0"), std::string::npos);
    EXPECT_NE(out.find("securecloud_gateway_http_requests_total{method=\"GET\",route_group=\"users\",status_class="
                       "\"5xx\"} 0"),
              std::string::npos);
    EXPECT_NE(out.find("securecloud_gateway_http_requests_total{method=\"POST\",route_group=\"auth\",status_class="
                       "\"5xx\"} 0"),
              std::string::npos);
}

} // namespace
} // namespace securecloud::gateway::http::test
