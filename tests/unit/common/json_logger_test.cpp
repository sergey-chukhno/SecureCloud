#include "securecloud/configuration/common_service_config.hpp"
#include "securecloud/configuration/configuration_source.hpp"
#include "securecloud/logging/json_logger.hpp"
#include "securecloud/tracing/trace_context.hpp"

#include <gtest/gtest.h>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace securecloud::common::logging::test {
namespace {

TEST(JsonLoggerTest, EmitsValidNdjsonWithTraceEnrichmentAndEscaping) {
    std::vector<std::string> lines;
    JsonLoggerConfig cfg;
    cfg.service_name = "gateway";
    cfg.min_level = LogLevel::Info;
    cfg.format = LogFormat::Json;
    cfg.sink = [&](const std::string& line) { lines.push_back(line); };

    JsonLogger logger(std::move(cfg));

    const auto ctx = tracing::TraceContext::create_root(true);
    {
        tracing::CurrentTraceScope scope(ctx);
        logger.info("Request \"accepted\"\nnext", {{"route_group", "auth"}, {"status", "200"}});
    }

    ASSERT_EQ(lines.size(), 1U);
    const std::string& line = lines.front();
    EXPECT_TRUE(line.starts_with("{"));
    EXPECT_TRUE(line.ends_with("}"));
    EXPECT_NE(line.find("\"level\":\"INFO\""), std::string::npos);
    EXPECT_NE(line.find("\"service\":\"gateway\""), std::string::npos);
    EXPECT_NE(line.find("\"trace_id\":\"" + ctx.trace_id + "\""), std::string::npos);
    EXPECT_NE(line.find("\"span_id\":\"" + ctx.span_id + "\""), std::string::npos);
    EXPECT_NE(line.find("\"msg\":\"Request \\\"accepted\\\"\\nnext\""), std::string::npos);
    EXPECT_NE(line.find("\"route_group\":\"auth\""), std::string::npos);
}

TEST(JsonLoggerTest, FiltersLogsBelowMinimumLevel) {
    std::vector<std::string> lines;
    JsonLoggerConfig cfg;
    cfg.service_name = "auth";
    cfg.min_level = LogLevel::Warn;
    cfg.format = LogFormat::Json;
    cfg.sink = [&](const std::string& line) { lines.push_back(line); };

    JsonLogger logger(std::move(cfg));
    logger.debug("debug msg");
    logger.info("info msg");
    logger.warn("warn msg");
    logger.error("error msg");

    ASSERT_EQ(lines.size(), 2U);
    EXPECT_NE(lines[0].find("\"level\":\"WARN\""), std::string::npos);
    EXPECT_NE(lines[1].find("\"level\":\"ERROR\""), std::string::npos);
}

TEST(JsonLoggerTest, RedactsSensitiveKeysAndScrubsBearerTokens) {
    std::vector<std::string> lines;
    JsonLoggerConfig cfg;
    cfg.service_name = "auth";
    cfg.min_level = LogLevel::Debug;
    cfg.format = LogFormat::Json;
    cfg.sink = [&](const std::string& line) { lines.push_back(line); };

    JsonLogger logger(std::move(cfg));
    const std::string dummy_refresh = "dummy_refresh_aaa";
    logger.warn("Auth failed with Bearer eyJhbGciOiJFZERTQSJ9.secret.sig on header",
                {
                    {"password", "SuperSecret#2026"},
                    {"refresh_token", dummy_refresh}, // gitleaks:allow
                    {"Authorization", "Bearer topsecretjwt"},
                    {"master_key", "deadbeef"},
                    {"totp_code", "123456"},
                    {"safe_field", "ok"},
                });

    ASSERT_EQ(lines.size(), 1U);
    const std::string& line = lines.front();
    EXPECT_EQ(line.find("SuperSecret#2026"), std::string::npos);
    EXPECT_EQ(line.find(dummy_refresh), std::string::npos);
    EXPECT_EQ(line.find("topsecretjwt"), std::string::npos);
    EXPECT_EQ(line.find("deadbeef"), std::string::npos);
    EXPECT_EQ(line.find("123456"), std::string::npos);
    EXPECT_EQ(line.find("eyJhbGciOiJFZERTQSJ9"), std::string::npos);
    EXPECT_NE(line.find("Bearer [REDACTED]"), std::string::npos);
    EXPECT_NE(line.find("\"password\":\"[REDACTED]\""), std::string::npos);
    EXPECT_NE(line.find("\"safe_field\":\"ok\""), std::string::npos);
}

TEST(JsonLoggerTest, ConcurrentThreadsProduceCompleteNonInterleavedLines) {
    std::vector<std::string> lines;
    JsonLoggerConfig cfg;
    cfg.service_name = "messaging";
    cfg.min_level = LogLevel::Info;
    cfg.format = LogFormat::Json;
    cfg.sink = [&](const std::string& line) { lines.push_back(line); };

    JsonLogger logger(std::move(cfg));

    std::vector<std::thread> threads;
    for (int t = 0; t < 4; ++t) {
        threads.emplace_back([&logger, t]() {
            for (int i = 0; i < 100; ++i) {
                logger.info("concurrent event", {{"worker", std::to_string(t)}, {"seq", std::to_string(i)}});
            }
        });
    }
    for (auto& th : threads) {
        th.join();
    }

    ASSERT_EQ(lines.size(), 400U);
    for (const auto& l : lines) {
        EXPECT_TRUE(l.starts_with("{"));
        EXPECT_TRUE(l.ends_with("}"));
    }
}

TEST(CommonServiceConfigLoggingTest, LoadsLogLevelAndFormat) {
    configuration::InMemoryConfigurationSource source({
        {"SECURECLOUD_LOG_LEVEL", "DEBUG"},
        {"SECURECLOUD_LOG_FORMAT", "json"},
    });
    configuration::ValidationResult errors;
    auto cfg = configuration::CommonServiceConfig::load(source, "gateway", "Gateway Service", 50051, errors);
    EXPECT_TRUE(errors.is_valid());
    EXPECT_EQ(cfg.log_level, "DEBUG");
    EXPECT_EQ(cfg.log_format, "json");
}

} // namespace
} // namespace securecloud::common::logging::test
