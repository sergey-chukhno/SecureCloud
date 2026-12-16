#pragma once

#include <atomic>
#include <chrono>
#include <cstdint>
#include <functional>
#include <iosfwd>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace securecloud::common::metrics {

using Label = std::pair<std::string, std::string>;
using Labels = std::vector<Label>;

/// Default Prometheus HTTP/gRPC latency histogram buckets in seconds.
[[nodiscard]] std::vector<double> default_latency_buckets();

/// Escapes a Prometheus label value per the Prometheus Text Exposition specification.
[[nodiscard]] std::string escape_label_value(std::string_view raw);

/// Validates that a metric or label name matches Prometheus identifier rules.
[[nodiscard]] bool is_valid_prometheus_name(std::string_view name) noexcept;

/// Thread-safe monotonically increasing integer counter.
class Counter {
  public:
    Counter() = default;

    void increment(uint64_t delta = 1) noexcept { value_.fetch_add(delta, std::memory_order_relaxed); }

    [[nodiscard]] uint64_t value() const noexcept { return value_.load(std::memory_order_relaxed); }

  private:
    std::atomic<uint64_t> value_{0};
};

/// Thread-safe floating-point gauge supporting set, increment, and decrement.
class Gauge {
  public:
    Gauge() = default;

    void set(double val) noexcept { value_.store(val, std::memory_order_relaxed); }

    void increment(double delta = 1.0) noexcept {
        double current = value_.load(std::memory_order_relaxed);
        while (!value_.compare_exchange_weak(current, current + delta, std::memory_order_relaxed)) {
        }
    }

    void decrement(double delta = 1.0) noexcept { increment(-delta); }

    [[nodiscard]] double value() const noexcept { return value_.load(std::memory_order_relaxed); }

  private:
    std::atomic<double> value_{0.0};
};

/// Thread-safe Prometheus histogram with fixed upper-bound buckets.
class Histogram {
  public:
    explicit Histogram(std::vector<double> upper_bounds = default_latency_buckets());

    /// Observes a single sample (e.g., request duration in seconds).
    void observe(double value) noexcept;

    struct Snapshot {
        std::vector<double> upper_bounds;
        std::vector<uint64_t> cumulative_counts;
        uint64_t total_count{0};
        double sum{0.0};
    };

    [[nodiscard]] Snapshot snapshot() const;

  private:
    std::vector<double> upper_bounds_;
    mutable std::mutex mutex_;
    std::vector<uint64_t> bucket_counts_;
    uint64_t total_count_{0};
    double sum_{0.0};
};

/// RAII helper that records elapsed wall-clock duration in seconds into a Histogram on destruction.
class ScopedTimer {
  public:
    explicit ScopedTimer(std::shared_ptr<Histogram> histogram) noexcept
        : histogram_(std::move(histogram)), start_(std::chrono::steady_clock::now()) {}

    ~ScopedTimer() noexcept {
        if (histogram_) {
            const auto elapsed = std::chrono::steady_clock::now() - start_;
            const double seconds = std::chrono::duration<double>(elapsed).count();
            histogram_->observe(seconds);
        }
    }

    ScopedTimer(const ScopedTimer&) = delete;
    ScopedTimer& operator=(const ScopedTimer&) = delete;
    ScopedTimer(ScopedTimer&&) = delete;
    ScopedTimer& operator=(ScopedTimer&&) = delete;

  private:
    std::shared_ptr<Histogram> histogram_;
    std::chrono::steady_clock::time_point start_;
};

/// Central thread-safe Prometheus / OpenMetrics registry for a SecureCloud microservice.
///
/// Automatically exposes:
///   - securecloud_build_info{service="...",version="..."} 1
///   - securecloud_service_up{service="..."} 0|1
///   - securecloud_process_uptime_seconds{service="..."} <seconds>
///
/// Supports registering custom collectors so existing domain metrics (outbox lag,
/// ClickHouse flush counters, presence stats) are rendered cleanly in the same scrape.
class MetricsRegistry {
  public:
    explicit MetricsRegistry(std::string service_name, std::string version = "");

    [[nodiscard]] const std::string& service_name() const noexcept { return service_name_; }

    void set_up(bool up) noexcept { up_.store(up, std::memory_order_relaxed); }
    [[nodiscard]] bool is_up() const noexcept { return up_.load(std::memory_order_relaxed); }

    /// Creates or retrieves a Counter series identified by (name, labels).
    std::shared_ptr<Counter> counter(const std::string& name, const std::string& help, const Labels& labels = {});

    /// Creates or retrieves a Gauge series identified by (name, labels).
    std::shared_ptr<Gauge> gauge(const std::string& name, const std::string& help, const Labels& labels = {});

    /// Creates or retrieves a Histogram series identified by (name, labels).
    std::shared_ptr<Histogram> histogram(const std::string& name, const std::string& help, const Labels& labels = {},
                                         std::vector<double> buckets = default_latency_buckets());

    /// Registers a custom Prometheus text collector invoked on each scrape.
    void register_collector(std::string collector_name, std::function<std::string()> collector);

    /// Renders all registered metrics and custom collectors in Prometheus text format v0.0.4.
    [[nodiscard]] std::string render_prometheus_text() const;

  private:
    enum class MetricType : uint8_t { Counter, Gauge, Histogram };

    struct MetricFamily {
        MetricType type{MetricType::Counter};
        std::string help;
        std::map<Labels, std::shared_ptr<Counter>> counters;
        std::map<Labels, std::shared_ptr<Gauge>> gauges;
        std::map<Labels, std::shared_ptr<Histogram>> histograms;
    };

    static Labels normalize_labels(const Labels& labels);
    static std::string format_labels(const Labels& labels);
    static std::string format_double(double value);
    static void render_family(std::ostringstream& oss, const std::string& name, const MetricFamily& family);
    static void render_histogram(std::ostringstream& oss, const std::string& name, const Labels& labels,
                                 const Histogram::Snapshot& snap);

    std::string service_name_;
    std::string version_;
    std::chrono::steady_clock::time_point start_time_;
    std::atomic<bool> up_{true};

    mutable std::mutex mutex_;
    std::map<std::string, MetricFamily> families_;
    std::map<std::string, std::function<std::string()>> collectors_;
};

} // namespace securecloud::common::metrics
