#pragma once

#include "http/middleware/middleware.hpp"
#include "securecloud/tracing/tracer.hpp"

#include <memory>

namespace securecloud::gateway::http {

/// Middleware implementing W3C Trace Context (traceparent) extraction, response echo,
/// thread-local propagation into downstream mTLS gRPC calls, and OTLP SERVER span recording.
class TracingMiddleware : public Middleware {
  public:
    explicit TracingMiddleware(std::shared_ptr<common::tracing::Tracer> tracer);

    void process(const httplib::Request& req, httplib::Response& res, const NextHandler& next) override;

  private:
    std::shared_ptr<common::tracing::Tracer> tracer_;
};

} // namespace securecloud::gateway::http
