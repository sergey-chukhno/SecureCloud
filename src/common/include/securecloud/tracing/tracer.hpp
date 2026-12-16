#pragma once

#include "securecloud/tracing/trace_context.hpp"

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace securecloud::common::tracing {

/// OTLP SpanKind enum values per OpenTelemetry specification.
enum class SpanKind : uint8_t { Internal = 1, Server = 2, Client = 3 };

/// OTLP StatusCode enum values per OpenTelemetry specification.
enum class SpanStatus : uint8_t { Unset = 0, Ok = 1, Error = 2 };

struct SpanData {
    std::string trace_id;
    std::string span_id;
    std::string parent_span_id;
    std::string name;
    SpanKind kind{SpanKind::Internal};
    uint64_t start_time_unix_nano{0};
    uint64_t end_time_unix_nano{0};
    SpanStatus status{SpanStatus::Unset};
    std::vector<std::pair<std::string, std::string>> attributes;
};

struct TracerConfig {
    static constexpr size_t k_default_max_queue_size = 2048;
    static constexpr size_t k_default_max_batch_size = 64;
    static constexpr int k_default_flush_interval_ms = 2000;
    static constexpr int k_default_http_timeout_ms = 2000;

    std::string service_name{};
    std::string service_version{};
    std::string otlp_endpoint{}; // e.g. "http://jaeger:4318/v1/traces"; empty = local no-op
    double sample_ratio{1.0};
    size_t max_queue_size{k_default_max_queue_size};
    size_t max_batch_size{k_default_max_batch_size};
    int flush_interval_ms{k_default_flush_interval_ms};
    int http_timeout_ms{k_default_http_timeout_ms};
    std::function<void(const std::string&)> export_sink{}; // Optional test override
};

/// Non-blocking, fail-open OTLP/HTTP JSON span batcher and exporter.
///
/// Never blocks request threads when the collector is unreachable or unconfigured.
class Tracer {
  public:
    explicit Tracer(TracerConfig config);
    ~Tracer();

    Tracer(const Tracer&) = delete;
    Tracer& operator=(const Tracer&) = delete;
    Tracer(Tracer&&) = delete;
    Tracer& operator=(Tracer&&) = delete;

    /// Starts the background batch export worker (no-op if no endpoint or sink is configured).
    void start();

    /// Flushes remaining queued spans and stops the background worker. Idempotent.
    void shutdown();

    /// Enqueues a finished span into the bounded buffer (drops if full; never blocks).
    void record_span(SpanData span);

    /// Evaluates whether a new root trace should be sampled according to sample_ratio.
    [[nodiscard]] bool should_sample() const noexcept;

    [[nodiscard]] const std::string& service_name() const noexcept { return config_.service_name; }
    [[nodiscard]] uint64_t exported_spans_count() const noexcept {
        return exported_spans_.load(std::memory_order_relaxed);
    }
    [[nodiscard]] uint64_t dropped_spans_count() const noexcept {
        return dropped_spans_.load(std::memory_order_relaxed);
    }

    /// Serializes a batch of spans into standard OTLP/HTTP JSON (ExportTraceServiceRequest).
    [[nodiscard]] static std::string serialize_otlp_json(std::string_view service_name,
                                                         std::string_view service_version,
                                                         const std::vector<SpanData>& spans);

    static void set_global_tracer(std::shared_ptr<Tracer> tracer);
    [[nodiscard]] static std::shared_ptr<Tracer> global_tracer();

  private:
    void export_loop();
    void flush_batch(const std::vector<SpanData>& batch);
    void post_otlp_http(const std::string& json_payload) const;

    TracerConfig config_;
    std::atomic<bool> running_{false};
    std::atomic<uint64_t> exported_spans_{0};
    mutable std::atomic<uint64_t> dropped_spans_{0};
    mutable std::atomic<uint64_t> sample_counter_{0};

    std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<SpanData> queue_;
    std::thread worker_;
};

/// RAII span recorder that binds the active TraceContext to the current thread and submits
/// the completed SpanData to the Tracer upon destruction.
class ScopedSpan {
  public:
    ScopedSpan(std::shared_ptr<Tracer> tracer, std::string name, SpanKind kind, TraceContext active_context,
               std::string parent_span_id = {});
    ~ScopedSpan();

    ScopedSpan(const ScopedSpan&) = delete;
    ScopedSpan& operator=(const ScopedSpan&) = delete;
    ScopedSpan(ScopedSpan&&) = delete;
    ScopedSpan& operator=(ScopedSpan&&) = delete;

    void set_attribute(std::string key, std::string value);
    void set_status(SpanStatus status) noexcept { status_ = status; }
    [[nodiscard]] const TraceContext& context() const noexcept { return scope_.context(); }

  private:
    std::shared_ptr<Tracer> tracer_;
    CurrentTraceScope scope_;
    SpanData data_;
    SpanStatus status_{SpanStatus::Ok};
};

} // namespace securecloud::common::tracing
