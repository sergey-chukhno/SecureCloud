#include "grpc/client_call_context.hpp"
#include "http/middleware/request_id_middleware.hpp"
#include "http/middleware/tracing_middleware.hpp"
#include "securecloud/tracing/trace_context.hpp"
#include "securecloud/tracing/tracer.hpp"

#include <gtest/gtest.h>
#include <httplib.h>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace securecloud::gateway::http::test {
namespace {

TEST(TracingMiddlewareTest, PreservesIncomingTraceparentLinksRequestIdAndPropagatesToGrpc) {
    std::mutex sink_mutex;
    std::vector<std::string> exported;

    common::tracing::TracerConfig cfg;
    cfg.service_name = "gateway";
    cfg.flush_interval_ms = 50;
    cfg.export_sink = [&](const std::string& json) {
        std::scoped_lock lock(sink_mutex);
        exported.push_back(json);
    };

    auto tracer = std::make_shared<common::tracing::Tracer>(std::move(cfg));
    tracer->start();

    RequestIdMiddleware req_id_mw;
    TracingMiddleware tracing_mw(tracer);

    const std::string incoming_trace_id = "4bf92f3577b34da6a3ce929d0e0e4736";
    const std::string incoming_parent_span = "00f067aa0ba902b7";
    const std::string incoming_tp = "00-" + incoming_trace_id + "-" + incoming_parent_span + "-01";

    httplib::Request req;
    httplib::Response res;
    req.method = "POST";
    req.path = "/api/v1/conversations/01930000-0000-7000-8000-000000000077/messages";
    req.set_header("traceparent", incoming_tp);
    req.set_header("X-Request-ID", "01930000-0000-7000-8000-111111111111");

    std::string grpc_propagated_tp;
    req_id_mw.process(req, res, [&](const httplib::Request& r1, httplib::Response& s1) {
        tracing_mw.process(r1, s1, [&](const httplib::Request&, httplib::Response& s2) {
            grpc::ClientCallContext call_ctx;
            grpc_propagated_tp = call_ctx.traceparent();
            s2.status = 200;
        });
    });

    tracer->shutdown();

    // 1. Response echoes W3C traceparent with preserved trace_id
    ASSERT_TRUE(res.has_header("traceparent"));
    const auto resp_tp = common::tracing::TraceContext::parse_traceparent(res.get_header_value("traceparent"));
    ASSERT_TRUE(resp_tp.has_value());
    EXPECT_EQ(resp_tp->trace_id, incoming_trace_id);
    EXPECT_NE(resp_tp->span_id, incoming_parent_span);

    // 2. Outgoing gRPC ClientCallContext automatically inherited trace_id with a child span_id
    const auto grpc_tp = common::tracing::TraceContext::parse_traceparent(grpc_propagated_tp);
    ASSERT_TRUE(grpc_tp.has_value());
    EXPECT_EQ(grpc_tp->trace_id, incoming_trace_id);
    EXPECT_NE(grpc_tp->span_id, resp_tp->span_id);

    // 3. Exported OTLP span links X-Request-ID, parentSpanId, bounded route_group, and ZERO URL PII
    ASSERT_EQ(exported.size(), 1U);
    const std::string& json = exported.front();
    EXPECT_NE(json.find(incoming_trace_id), std::string::npos);
    EXPECT_NE(json.find(incoming_parent_span), std::string::npos);
    EXPECT_NE(json.find("01930000-0000-7000-8000-111111111111"), std::string::npos);
    EXPECT_NE(json.find("HTTP POST messaging"), std::string::npos);
    EXPECT_EQ(json.find("01930000-0000-7000-8000-000000000077"), std::string::npos);
}

TEST(TracingMiddlewareTest, CreatesRootTraceWhenHeaderMissingAndMarks5xxError) {
    std::mutex sink_mutex;
    std::vector<std::string> exported;

    common::tracing::TracerConfig cfg;
    cfg.service_name = "gateway";
    cfg.flush_interval_ms = 50;
    cfg.export_sink = [&](const std::string& json) {
        std::scoped_lock lock(sink_mutex);
        exported.push_back(json);
    };

    auto tracer = std::make_shared<common::tracing::Tracer>(std::move(cfg));
    tracer->start();

    TracingMiddleware tracing_mw(tracer);
    httplib::Request req;
    httplib::Response res;
    req.method = "GET";
    req.path = "/api/v1/files/abc";

    tracing_mw.process(req, res, [](const httplib::Request&, httplib::Response& s) { s.status = 503; });

    tracer->shutdown();

    ASSERT_TRUE(res.has_header("traceparent"));
    EXPECT_TRUE(common::tracing::TraceContext::parse_traceparent(res.get_header_value("traceparent")).has_value());
    ASSERT_EQ(exported.size(), 1U);
    EXPECT_NE(exported.front().find("\"status\":{\"code\":2}"), std::string::npos);
}

} // namespace
} // namespace securecloud::gateway::http::test
