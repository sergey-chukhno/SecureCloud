#pragma once

#include "securecloud/grpc/caller_context.hpp"
#include "securecloud/tracing/trace_context.hpp"
#include "securecloud/tracing/tracer.hpp"

#include <grpcpp/server_context.h>
#include <memory>
#include <string>
#include <utility>

namespace securecloud::common::tracing {

/// Creates a SERVER ScopedSpan for an incoming gRPC RPC, automatically linking to the
/// caller's W3C traceparent metadata (or starting a root span if none was provided).
[[nodiscard]] inline std::unique_ptr<ScopedSpan> start_grpc_server_span(const ::grpc::ServerContext* context,
                                                                        std::string rpc_name) {
    auto tracer = Tracer::global_tracer();
    const auto caller = rpc::extract_caller_context(context);

    TraceContext active;
    std::string parent_span_id;
    if (!caller.traceparent.empty()) {
        const auto parsed = TraceContext::parse_traceparent(caller.traceparent);
        if (parsed.has_value()) {
            parent_span_id = parsed->span_id;
            active = parsed->create_child();
        }
    }
    if (!active.is_valid()) {
        const bool sampled = tracer ? tracer->should_sample() : true;
        active = TraceContext::create_root(sampled);
    }

    auto span =
        std::make_unique<ScopedSpan>(std::move(tracer), std::move(rpc_name), SpanKind::Server, active, parent_span_id);
    span->set_attribute("rpc.system", "grpc");
    span->set_attribute("rpc.peer_service", caller.peer_identity);
    if (!caller.correlation_id.empty()) {
        span->set_attribute("http.request_id", caller.correlation_id);
    }
    return span;
}

/// Creates a CLIENT ScopedSpan for an outgoing gRPC call whose child traceparent was
/// already injected into metadata, linking back to the current thread-local parent span.
[[nodiscard]] inline std::unique_ptr<ScopedSpan>
start_grpc_client_span(std::string_view injected_traceparent, std::string rpc_name, std::string target_service) {
    auto tracer = Tracer::global_tracer();
    const auto parsed = TraceContext::parse_traceparent(injected_traceparent);
    if (!parsed.has_value()) {
        return nullptr;
    }

    std::string parent_span_id;
    if (const auto* active = current_trace_context(); active != nullptr && active->is_valid()) {
        parent_span_id = active->span_id;
    }

    auto span =
        std::make_unique<ScopedSpan>(std::move(tracer), std::move(rpc_name), SpanKind::Client, *parsed, parent_span_id);
    span->set_attribute("rpc.system", "grpc");
    span->set_attribute("peer.service", std::move(target_service));
    return span;
}

} // namespace securecloud::common::tracing
