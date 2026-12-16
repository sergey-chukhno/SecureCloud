#include "securecloud/configuration/common_service_config.hpp"
#include "securecloud/configuration/configuration_source.hpp"
#include "securecloud/metrics/metrics_http_server.hpp"
#include "securecloud/metrics/metrics_registry.hpp"

#include <gtest/gtest.h>
#include <httplib.h>
#include <memory>
#include <string>
#include <thread>
#include <vector>

namespace securecloud::common::metrics::test {
namespace {

TEST(MetricsRegistryTest, BaselineServiceMetricsAndUptime) {
    MetricsRegistry registry("gateway", "1.1.0-test");
    const std::string output = registry.render_prometheus_text();

    EXPECT_NE(output.find("securecloud_build_info{service=\"gateway\",version=\"1.1.0-test\"} 1"), std::string::npos);
    EXPECT_NE(output.find("securecloud_service_up{service=\"gateway\"} 1"), std::string::npos);
    EXPECT_NE(output.find("securecloud_process_uptime_seconds{service=\"gateway\"}"), std::string::npos);

    registry.set_up(false);
    const std::string down_output = registry.render_prometheus_text();
    EXPECT_NE(down_output.find("securecloud_service_up{service=\"gateway\"} 0"), std::string::npos);
}

TEST(MetricsRegistryTest, CounterGaugeHistogramAndLabelEscaping) {
    MetricsRegistry registry("auth", "1.1.0");

    auto c1 = registry.counter("sc_test_requests_total", "Total requests.", {{"route", "/login"}, {"method", "POST"}});
    auto c2 = registry.counter("sc_test_requests_total", "Total requests.", {{"method", "GET"}, {"route", "/health"}});
    c1->increment(3);
    c2->increment(2);

    auto g = registry.gauge("sc_test_queue_depth", "Queue depth.", {{"note", "line1\n\"quoted\"\\slash"}});
    g->set(10.0);
    g->increment(2.5);
    g->decrement(0.5);

    auto h = registry.histogram("sc_test_latency_seconds", "Latency.", {{"op", "verify"}}, {0.01, 0.1, 1.0});
    h->observe(0.005);
    h->observe(0.05);
    h->observe(2.0);

    const std::string out = registry.render_prometheus_text();

    // Verify single HELP/TYPE header for multi-series family
    const size_t first_help = out.find("# HELP sc_test_requests_total");
    ASSERT_NE(first_help, std::string::npos);
    EXPECT_EQ(out.find("# HELP sc_test_requests_total", first_help + 1), std::string::npos);

    EXPECT_NE(out.find("sc_test_requests_total{method=\"POST\",route=\"/login\"} 3"), std::string::npos);
    EXPECT_NE(out.find("sc_test_requests_total{method=\"GET\",route=\"/health\"} 2"), std::string::npos);
    EXPECT_NE(out.find("sc_test_queue_depth{note=\"line1\\n\\\"quoted\\\"\\\\slash\"} 12"), std::string::npos);

    // Histogram cumulative counts: 0.005 -> <=0.01 (1), 0.05 -> <=0.1 (2), 2.0 -> +Inf (3)
    EXPECT_NE(out.find("sc_test_latency_seconds_bucket{op=\"verify\",le=\"0.01\"} 1"), std::string::npos);
    EXPECT_NE(out.find("sc_test_latency_seconds_bucket{op=\"verify\",le=\"0.1\"} 2"), std::string::npos);
    EXPECT_NE(out.find("sc_test_latency_seconds_bucket{op=\"verify\",le=\"1\"} 2"), std::string::npos);
    EXPECT_NE(out.find("sc_test_latency_seconds_bucket{op=\"verify\",le=\"+Inf\"} 3"), std::string::npos);
    EXPECT_NE(out.find("sc_test_latency_seconds_count{op=\"verify\"} 3"), std::string::npos);

    // Invalid Prometheus name rejected
    EXPECT_THROW((void)registry.counter("123-invalid-name", "bad"), std::invalid_argument);
}

TEST(MetricsRegistryTest, CustomCollectorComposition) {
    MetricsRegistry registry("audit", "1.1.0");
    registry.register_collector("custom_domain", []() {
        return "# HELP custom_audit_events_total Domain events.\n"
               "# TYPE custom_audit_events_total counter\n"
               "custom_audit_events_total 42\n";
    });

    const std::string out = registry.render_prometheus_text();
    EXPECT_NE(out.find("custom_audit_events_total 42"), std::string::npos);
}

TEST(MetricsRegistryTest, ConcurrentUpdatesThreadSafe) {
    MetricsRegistry registry("messaging", "1.1.0");
    auto counter = registry.counter("sc_concurrent_total", "Concurrent counter.");
    auto hist = registry.histogram("sc_concurrent_seconds", "Concurrent histogram.", {}, {0.01, 0.1});

    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&]() {
            for (int i = 0; i < 250; ++i) {
                counter->increment();
                hist->observe(0.005);
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }

    EXPECT_EQ(counter->value(), 1000U);
    EXPECT_EQ(hist->snapshot().total_count, 1000U);
}

TEST(MetricsHttpServerTest, LiveScrapeMetricsAndHealthz) {
    auto registry = std::make_shared<MetricsRegistry>("gateway", "1.1.0");
    auto reqs = registry->counter("securecloud_test_scraped_total", "Scraped counter.", {{"env", "test"}});
    reqs->increment(7);
    registry->register_collector("extra", []() { return "securecloud_custom_probe 1\n"; });

    MetricsHttpServerConfig cfg;
    cfg.bind_host = "127.0.0.1";
    cfg.port = 0; // Ephemeral port

    MetricsHttpServer server(registry, cfg);
    ASSERT_TRUE(server.start());
    ASSERT_GT(server.bound_port(), 0);

    httplib::Client client("127.0.0.1", static_cast<int>(server.bound_port()));
    client.set_connection_timeout(2, 0);
    client.set_read_timeout(2, 0);

    auto metrics_res = client.Get("/metrics");
    ASSERT_TRUE(metrics_res);
    EXPECT_EQ(metrics_res->status, 200);
    EXPECT_NE(metrics_res->get_header_value("Content-Type").find("text/plain; version=0.0.4"), std::string::npos);
    EXPECT_NE(metrics_res->body.find("securecloud_service_up{service=\"gateway\"} 1"), std::string::npos);
    EXPECT_NE(metrics_res->body.find("securecloud_test_scraped_total{env=\"test\"} 7"), std::string::npos);
    EXPECT_NE(metrics_res->body.find("securecloud_custom_probe 1"), std::string::npos);

    auto health_res = client.Get("/healthz");
    ASSERT_TRUE(health_res);
    EXPECT_EQ(health_res->status, 200);
    EXPECT_NE(health_res->body.find("\"status\":\"ok\""), std::string::npos);
    EXPECT_NE(health_res->body.find("\"service\":\"gateway\""), std::string::npos);

    auto post_res = client.Post("/metrics", "", "text/plain");
    ASSERT_TRUE(post_res);
    EXPECT_EQ(post_res->status, 405);

    auto not_found_res = client.Get("/unknown-path");
    ASSERT_TRUE(not_found_res);
    EXPECT_EQ(not_found_res->status, 404);

    server.stop();
    EXPECT_FALSE(server.is_running());
}

TEST(CommonServiceConfigMetricsTest, LoadsServiceSpecificMetricsPortAndHost) {
    configuration::InMemoryConfigurationSource source({
        {"SECURECLOUD_GATEWAY_METRICS_PORT", "9101"},
        {"SECURECLOUD_GATEWAY_METRICS_HOST", "127.0.0.1"},
    });
    configuration::ValidationResult errors;
    auto cfg = configuration::CommonServiceConfig::load(source, "gateway", "Gateway Service", 50051, errors);
    EXPECT_TRUE(errors.is_valid());
    EXPECT_EQ(cfg.metrics_port, 9101);
    EXPECT_EQ(cfg.metrics_host, "127.0.0.1");
    EXPECT_EQ(cfg.metrics_listen_address(), "127.0.0.1:9101");

    configuration::InMemoryConfigurationSource disabled_source({
        {"SECURECLOUD_AUTH_METRICS_PORT", "0"},
    });
    configuration::ValidationResult disabled_errors;
    auto disabled_cfg =
        configuration::CommonServiceConfig::load(disabled_source, "auth", "Auth Service", 50052, disabled_errors);
    EXPECT_TRUE(disabled_errors.is_valid());
    EXPECT_EQ(disabled_cfg.metrics_port, 0);
}

} // namespace
} // namespace securecloud::common::metrics::test
