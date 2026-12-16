#include "http/middleware/tracing_middleware.hpp"

#include "http/middleware/metrics_middleware.hpp"
#include "http/middleware/request_id_middleware.hpp"
#include "securecloud/tracing/trace_context.hpp"

#include <httplib.h>
#include <string>
#include <utility>

namespace securecloud::gateway::http {

namespace {

constexpr int k_http_server_error_min = 500;
constexpr const char* k_traceparent_header = "traceparent";

} // namespace

TracingMiddleware::TracingMiddleware(std::shared_ptr<common::tracing::Tracer> tracer) : tracer_(std::move(tracer)) {}

void TracingMiddleware::process(const httplib::Request& req, httplib::Response& res, const NextHandler& next) {
    common::tracing::TraceContext active_context;
    std::string parent_span_id;

    if (req.has_header(k_traceparent_header)) {
        const auto parsed =
            common::tracing::TraceContext::parse_traceparent(req.get_header_value(k_traceparent_header));
        if (parsed.has_value()) {
            parent_span_id = parsed->span_id;
            active_context = parsed->create_child();
        }
    }

    if (!active_context.is_valid()) {
        const bool sampled = tracer_ ? tracer_->should_sample() : true;
        active_context = common::tracing::TraceContext::create_root(sampled);
    }

    const std::string traceparent_value = active_context.to_traceparent();
    res.set_header(k_traceparent_header, traceparent_value);

    const std::string route_group(MetricsMiddleware::classify_route_group(req.path));
    const std::string span_name = "HTTP " + req.method + " " + route_group;

    common::tracing::ScopedSpan span(tracer_, span_name, common::tracing::SpanKind::Server, active_context,
                                     std::move(parent_span_id));
    span.set_attribute("http.method", req.method);
    span.set_attribute("http.route_group", route_group);
    if (res.has_header(RequestIdMiddleware::k_request_id_header)) {
        span.set_attribute("http.request_id", res.get_header_value(RequestIdMiddleware::k_request_id_header));
    }

    next(req, res);

    if (!res.has_header(k_traceparent_header)) {
        res.set_header(k_traceparent_header, traceparent_value);
    }

    span.set_attribute("http.status_code", std::to_string(res.status));
    if (res.status >= k_http_server_error_min) {
        span.set_status(common::tracing::SpanStatus::Error);
    } else {
        span.set_status(common::tracing::SpanStatus::Ok);
    }
}

} // namespace securecloud::gateway::http
