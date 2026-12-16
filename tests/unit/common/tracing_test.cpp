#include "securecloud/configuration/common_service_config.hpp"
#include "securecloud/configuration/configuration_source.hpp"
#include "securecloud/tracing/trace_context.hpp"
#include "securecloud/tracing/tracer.hpp"

#include <gtest/gtest.h>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace securecloud::common::tracing::test {
namespace {

TEST(TraceContextTest, GeneratesParsesAndDerivesChildTraceparent) {
    const TraceContext root = TraceContext::create_root(true);
    EXPECT_TRUE(root.is_valid());
    EXPECT_TRUE(root.is_sampled());

    const std::string header = root.to_traceparent();
    EXPECT_EQ(header.size(), TraceContext::k_traceparent_len);
    EXPECT_TRUE(header.starts_with("00-"));
    EXPECT_TRUE(header.ends_with("-01"));

    const auto parsed = TraceContext::parse_traceparent(header);
    ASSERT_TRUE(parsed.has_value());
    EXPECT_EQ(parsed->trace_id, root.trace_id);
    EXPECT_EQ(parsed->span_id, root.span_id);
    EXPECT_EQ(parsed->trace_flags, root.trace_flags);

    const TraceContext child = root.create_child();
    EXPECT_TRUE(child.is_valid());
    EXPECT_EQ(child.trace_id, root.trace_id);
    EXPECT_NE(child.span_id, root.span_id);
    EXPECT_EQ(child.trace_flags, root.trace_flags);
}

TEST(TraceContextTest, RejectsMalformedAndAllZeroTraceparent) {
    EXPECT_FALSE(TraceContext::parse_traceparent("").has_value());
    EXPECT_FALSE(TraceContext::parse_traceparent("invalid").has_value());
    // Version ff is invalid per W3C Trace Context
    EXPECT_FALSE(
        TraceContext::parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01").has_value());
    // All-zero trace_id
    EXPECT_FALSE(
        TraceContext::parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01").has_value());
    // All-zero span_id
    EXPECT_FALSE(
        TraceContext::parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01").has_value());
    // Uppercase hex rejected
    EXPECT_FALSE(
        TraceContext::parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01").has_value());
}

TEST(TraceContextTest, CurrentTraceScopeNestingAndRestoration) {
    EXPECT_EQ(current_trace_context(), nullptr);

    const TraceContext outer = TraceContext::create_root(true);
    {
        CurrentTraceScope outer_scope(outer);
        ASSERT_NE(current_trace_context(), nullptr);
        EXPECT_EQ(current_trace_context()->span_id, outer.span_id);

        const TraceContext inner = outer.create_child();
        {
            CurrentTraceScope inner_scope(inner);
            ASSERT_NE(current_trace_context(), nullptr);
            EXPECT_EQ(current_trace_context()->trace_id, outer.trace_id);
            EXPECT_EQ(current_trace_context()->span_id, inner.span_id);
        }

        ASSERT_NE(current_trace_context(), nullptr);
        EXPECT_EQ(current_trace_context()->span_id, outer.span_id);
    }

    EXPECT_EQ(current_trace_context(), nullptr);
}

TEST(TracerTest, SerializesValidOtlpJsonAndFlushesOnShutdown) {
    std::mutex sink_mutex;
    std::vector<std::string> payloads;

    TracerConfig cfg;
    cfg.service_name = "gateway";
    cfg.service_version = "1.1.0-test";
    cfg.flush_interval_ms = 50;
    cfg.export_sink = [&](const std::string& json) {
        std::scoped_lock lock(sink_mutex);
        payloads.push_back(json);
    };

    auto tracer = std::make_shared<Tracer>(std::move(cfg));
    tracer->start();

    const TraceContext root = TraceContext::create_root(true);
    const TraceContext child = root.create_child();
    {
        ScopedSpan span(tracer, "HTTP POST messaging", SpanKind::Server, child, root.span_id);
        span.set_attribute("http.method", "POST");
        span.set_attribute("http.status_code", "200");
        span.set_status(SpanStatus::Ok);
    }

    tracer->shutdown();

    EXPECT_EQ(tracer->exported_spans_count(), 1U);
    ASSERT_EQ(payloads.size(), 1U);
    const std::string& json = payloads.front();
    EXPECT_NE(json.find("\"resourceSpans\""), std::string::npos);
    EXPECT_NE(json.find("\"service.name\""), std::string::npos);
    EXPECT_NE(json.find("\"gateway\""), std::string::npos);
    EXPECT_NE(json.find(child.trace_id), std::string::npos);
    EXPECT_NE(json.find(child.span_id), std::string::npos);
    EXPECT_NE(json.find(root.span_id), std::string::npos);
    EXPECT_NE(json.find("HTTP POST messaging"), std::string::npos);
}

TEST(TracerTest, BoundedQueueDropsSafelyWithoutBlocking) {
    TracerConfig cfg;
    cfg.service_name = "auth";
    cfg.max_queue_size = 2;
    cfg.export_sink = [](const std::string&) {};
    // Intentionally do not call start() so queue stays bounded and fills deterministically
    Tracer tracer(std::move(cfg));

    for (int i = 0; i < 5; ++i) {
        SpanData s;
        s.trace_id = TraceContext::generate_trace_id();
        s.span_id = TraceContext::generate_span_id();
        s.name = "test-span";
        tracer.record_span(std::move(s));
    }

    EXPECT_EQ(tracer.dropped_spans_count(), 3U);
}

TEST(CommonServiceConfigTracingTest, LoadsOtlpEndpointAndSampleRatio) {
    configuration::InMemoryConfigurationSource source({
        {"SECURECLOUD_OTLP_ENDPOINT", "http://jaeger:4318/v1/traces"},
        {"SECURECLOUD_TRACE_SAMPLE_RATIO", "0.25"},
    });
    configuration::ValidationResult errors;
    auto cfg = configuration::CommonServiceConfig::load(source, "gateway", "Gateway Service", 50051, errors);
    EXPECT_TRUE(errors.is_valid());
    EXPECT_EQ(cfg.otlp_endpoint, "http://jaeger:4318/v1/traces");
    EXPECT_DOUBLE_EQ(cfg.trace_sample_ratio, 0.25);

    configuration::InMemoryConfigurationSource bad_source({
        {"SECURECLOUD_TRACE_SAMPLE_RATIO", "1.5"},
    });
    configuration::ValidationResult bad_errors;
    (void)configuration::CommonServiceConfig::load(bad_source, "gateway", "Gateway Service", 50051, bad_errors);
    EXPECT_FALSE(bad_errors.is_valid());
}

} // namespace
} // namespace securecloud::common::tracing::test
