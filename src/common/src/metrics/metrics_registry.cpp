#include "securecloud/metrics/metrics_registry.hpp"

#include "securecloud/common/version.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <iomanip>
#include <ranges>
#include <sstream>
#include <stdexcept>

namespace securecloud::common::metrics {

namespace {

constexpr std::array<double, 10> k_default_latency_buckets = {0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0};
constexpr int k_double_precision = 12;

} // namespace

std::vector<double> default_latency_buckets() {
    return {k_default_latency_buckets.begin(), k_default_latency_buckets.end()};
}

std::string escape_label_value(std::string_view raw) {
    std::string escaped;
    escaped.reserve(raw.size());
    for (const char ch : raw) {
        switch (ch) {
        case '\\':
            escaped += "\\\\";
            break;
        case '"':
            escaped += "\\\"";
            break;
        case '\n':
            escaped += "\\n";
            break;
        default:
            escaped.push_back(ch);
            break;
        }
    }
    return escaped;
}

bool is_valid_prometheus_name(std::string_view name) noexcept {
    if (name.empty()) {
        return false;
    }
    const auto is_alpha = [](char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == ':';
    };
    const auto is_alnum = [&](char c) { return is_alpha(c) || (c >= '0' && c <= '9'); };
    if (!is_alpha(name.front())) {
        return false;
    }
    for (size_t i = 1; i < name.size(); ++i) {
        if (!is_alnum(name[i])) {
            return false;
        }
    }
    return true;
}

Histogram::Histogram(std::vector<double> upper_bounds) : upper_bounds_(std::move(upper_bounds)) {
    std::ranges::sort(upper_bounds_);
    auto dup = std::ranges::unique(upper_bounds_);
    upper_bounds_.erase(dup.begin(), dup.end());
    bucket_counts_.assign(upper_bounds_.size(), 0);
}

void Histogram::observe(double value) noexcept {
    if (std::isnan(value) || value < 0.0) {
        value = 0.0;
    }
    std::scoped_lock lock(mutex_);
    for (size_t i = 0; i < upper_bounds_.size(); ++i) {
        if (value <= upper_bounds_[i]) {
            ++bucket_counts_[i];
        }
    }
    ++total_count_;
    sum_ += value;
}

Histogram::Snapshot Histogram::snapshot() const {
    std::scoped_lock lock(mutex_);
    Snapshot snap;
    snap.upper_bounds = upper_bounds_;
    snap.cumulative_counts = bucket_counts_;
    snap.total_count = total_count_;
    snap.sum = sum_;
    return snap;
}

MetricsRegistry::MetricsRegistry(std::string service_name, std::string version)
    : service_name_(std::move(service_name)),
      version_(version.empty() ? std::string(common::get_version_string()) : std::move(version)),
      start_time_(std::chrono::steady_clock::now()) {}

Labels MetricsRegistry::normalize_labels(const Labels& labels) {
    Labels sorted = labels;
    std::ranges::sort(sorted, [](const Label& a, const Label& b) { return a.first < b.first; });
    return sorted;
}

std::string MetricsRegistry::format_labels(const Labels& labels) {
    if (labels.empty()) {
        return {};
    }
    std::ostringstream oss;
    oss << '{';
    for (size_t i = 0; i < labels.size(); ++i) {
        if (i > 0) {
            oss << ',';
        }
        oss << labels[i].first << "=\"" << escape_label_value(labels[i].second) << '"';
    }
    oss << '}';
    return oss.str();
}

std::string MetricsRegistry::format_double(double value) {
    if (std::isnan(value)) {
        return "NaN";
    }
    if (std::isinf(value)) {
        return value > 0 ? "+Inf" : "-Inf";
    }
    std::ostringstream oss;
    oss << std::setprecision(k_double_precision) << value;
    return oss.str();
}

std::shared_ptr<Counter> MetricsRegistry::counter(const std::string& name, const std::string& help,
                                                  const Labels& labels) {
    if (!is_valid_prometheus_name(name)) {
        throw std::invalid_argument("Invalid Prometheus counter name: " + name);
    }
    const Labels key = normalize_labels(labels);
    std::scoped_lock lock(mutex_);
    auto& family = families_[name];
    if (family.help.empty()) {
        family.type = MetricType::Counter;
        family.help = help;
    } else if (family.type != MetricType::Counter) {
        throw std::logic_error("Metric family type mismatch for: " + name);
    }
    auto& entry = family.counters[key];
    if (!entry) {
        entry = std::make_shared<Counter>();
    }
    return entry;
}

std::shared_ptr<Gauge> MetricsRegistry::gauge(const std::string& name, const std::string& help, const Labels& labels) {
    if (!is_valid_prometheus_name(name)) {
        throw std::invalid_argument("Invalid Prometheus gauge name: " + name);
    }
    const Labels key = normalize_labels(labels);
    std::scoped_lock lock(mutex_);
    auto& family = families_[name];
    if (family.help.empty()) {
        family.type = MetricType::Gauge;
        family.help = help;
    } else if (family.type != MetricType::Gauge) {
        throw std::logic_error("Metric family type mismatch for: " + name);
    }
    auto& entry = family.gauges[key];
    if (!entry) {
        entry = std::make_shared<Gauge>();
    }
    return entry;
}

std::shared_ptr<Histogram> MetricsRegistry::histogram(const std::string& name, const std::string& help,
                                                      const Labels& labels, std::vector<double> buckets) {
    if (!is_valid_prometheus_name(name)) {
        throw std::invalid_argument("Invalid Prometheus histogram name: " + name);
    }
    const Labels key = normalize_labels(labels);
    std::scoped_lock lock(mutex_);
    auto& family = families_[name];
    if (family.help.empty()) {
        family.type = MetricType::Histogram;
        family.help = help;
    } else if (family.type != MetricType::Histogram) {
        throw std::logic_error("Metric family type mismatch for: " + name);
    }
    auto& entry = family.histograms[key];
    if (!entry) {
        entry = std::make_shared<Histogram>(std::move(buckets));
    }
    return entry;
}

void MetricsRegistry::register_collector(std::string collector_name, std::function<std::string()> collector) {
    std::scoped_lock lock(mutex_);
    collectors_[std::move(collector_name)] = std::move(collector);
}

void MetricsRegistry::render_family(std::ostringstream& oss, const std::string& name, const MetricFamily& family) {
    oss << "# HELP " << name << " " << family.help << "\n";
    switch (family.type) {
    case MetricType::Counter:
        oss << "# TYPE " << name << " counter\n";
        for (const auto& [labels, ctr] : family.counters) {
            oss << name << format_labels(labels) << " " << ctr->value() << "\n";
        }
        break;
    case MetricType::Gauge:
        oss << "# TYPE " << name << " gauge\n";
        for (const auto& [labels, g] : family.gauges) {
            oss << name << format_labels(labels) << " " << format_double(g->value()) << "\n";
        }
        break;
    case MetricType::Histogram:
        oss << "# TYPE " << name << " histogram\n";
        for (const auto& [labels, h] : family.histograms) {
            render_histogram(oss, name, labels, h->snapshot());
        }
        break;
    }
}

void MetricsRegistry::render_histogram(std::ostringstream& oss, const std::string& name, const Labels& labels,
                                       const Histogram::Snapshot& snap) {
    for (size_t i = 0; i < snap.upper_bounds.size(); ++i) {
        Labels bucket_labels = labels;
        bucket_labels.emplace_back("le", format_double(snap.upper_bounds[i]));
        oss << name << "_bucket" << format_labels(bucket_labels) << " " << snap.cumulative_counts[i] << "\n";
    }
    Labels inf_labels = labels;
    inf_labels.emplace_back("le", "+Inf");
    oss << name << "_bucket" << format_labels(inf_labels) << " " << snap.total_count << "\n";
    oss << name << "_sum" << format_labels(labels) << " " << format_double(snap.sum) << "\n";
    oss << name << "_count" << format_labels(labels) << " " << snap.total_count << "\n";
}

std::string MetricsRegistry::render_prometheus_text() const {
    std::ostringstream oss;

    // 1. Uniform baseline service metrics
    const std::string escaped_service = escape_label_value(service_name_);
    const std::string escaped_version = escape_label_value(version_);
    const double uptime_seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - start_time_).count();

    oss << "# HELP securecloud_build_info Build and version metadata for this SecureCloud microservice.\n"
        << "# TYPE securecloud_build_info gauge\n"
        << "securecloud_build_info{service=\"" << escaped_service << "\",version=\"" << escaped_version << "\"} 1\n"
        << "# HELP securecloud_service_up Indicates whether this SecureCloud microservice is serving traffic.\n"
        << "# TYPE securecloud_service_up gauge\n"
        << "securecloud_service_up{service=\"" << escaped_service << "\"} " << (is_up() ? 1 : 0) << "\n"
        << "# HELP securecloud_process_uptime_seconds Elapsed uptime of this service process in seconds.\n"
        << "# TYPE securecloud_process_uptime_seconds gauge\n"
        << "securecloud_process_uptime_seconds{service=\"" << escaped_service << "\"} " << format_double(uptime_seconds)
        << "\n";

    // Snapshot registered families and collectors under mutex
    std::vector<std::function<std::string()>> collector_fns;
    {
        std::scoped_lock lock(mutex_);
        for (const auto& [name, family] : families_) {
            render_family(oss, name, family);
        }
        collector_fns.reserve(collectors_.size());
        for (const auto& [_, fn] : collectors_) {
            if (fn) {
                collector_fns.push_back(fn);
            }
        }
    }

    // 2. Invoke custom collectors outside registry lock to avoid lock inversion
    for (const auto& fn : collector_fns) {
        std::string extra = fn();
        if (!extra.empty()) {
            oss << extra;
            if (extra.back() != '\n') {
                oss << '\n';
            }
        }
    }

    return oss.str();
}

} // namespace securecloud::common::metrics
