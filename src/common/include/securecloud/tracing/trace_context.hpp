#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace securecloud::common::tracing {

/// Canonical W3C Trace Context HTTP & gRPC metadata header key.
inline constexpr std::string_view k_header_traceparent = "traceparent";

/// W3C Trace Context v0 value representing an active distributed trace span.
/// Wire format: "00-<32-hex-trace-id>-<16-hex-span-id>-<2-hex-flags>" (55 chars).
struct TraceContext {
    static constexpr uint8_t k_flag_sampled = 0x01U;
    static constexpr size_t k_trace_id_hex_len = 32;
    static constexpr size_t k_span_id_hex_len = 16;
    static constexpr size_t k_traceparent_len = 55;

    std::string trace_id;
    std::string span_id;
    uint8_t trace_flags{k_flag_sampled};

    [[nodiscard]] bool is_valid() const noexcept;
    [[nodiscard]] bool is_sampled() const noexcept { return (trace_flags & k_flag_sampled) != 0U; }

    /// Formats this context as a canonical W3C traceparent header string.
    [[nodiscard]] std::string to_traceparent() const;

    /// Parses and strictly validates a W3C traceparent header value.
    [[nodiscard]] static std::optional<TraceContext> parse_traceparent(std::string_view header);

    /// Creates a new root TraceContext with cryptographically random trace_id and span_id.
    [[nodiscard]] static TraceContext create_root(bool sampled = true);

    /// Derives a child TraceContext sharing trace_id and trace_flags with a fresh span_id.
    [[nodiscard]] TraceContext create_child() const;

    /// Generates a non-zero 128-bit (32 hex char) trace ID.
    [[nodiscard]] static std::string generate_trace_id();

    /// Generates a non-zero 64-bit (16 hex char) span ID.
    [[nodiscard]] static std::string generate_span_id();
};

/// Returns the active thread-local TraceContext, or nullptr if none is bound.
[[nodiscard]] const TraceContext* current_trace_context() noexcept;

/// RAII scope guard binding a TraceContext to the current thread and restoring the prior context on exit.
class CurrentTraceScope {
  public:
    explicit CurrentTraceScope(TraceContext context) noexcept;
    ~CurrentTraceScope() noexcept;

    CurrentTraceScope(const CurrentTraceScope&) = delete;
    CurrentTraceScope& operator=(const CurrentTraceScope&) = delete;
    CurrentTraceScope(CurrentTraceScope&&) = delete;
    CurrentTraceScope& operator=(CurrentTraceScope&&) = delete;

    [[nodiscard]] const TraceContext& context() const noexcept { return active_; }

  private:
    TraceContext active_;
    const TraceContext* previous_{nullptr};
};

} // namespace securecloud::common::tracing
