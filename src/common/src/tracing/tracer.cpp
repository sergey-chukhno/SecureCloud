#include "securecloud/tracing/tracer.hpp"

#include "securecloud/common/version.hpp"

#include <chrono>
#include <iomanip>
#include <sstream>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#endif

namespace securecloud::common::tracing {

namespace {

constexpr uint64_t k_sample_granularity = 10000;
constexpr int k_ms_per_sec = 1000;
constexpr int k_us_per_ms = 1000;
constexpr uint16_t k_default_http_port = 80;
constexpr unsigned int k_control_char_limit = 0x20U;
constexpr int k_hex_escape_width = 4;

std::mutex g_global_tracer_mutex;
std::shared_ptr<Tracer> g_global_tracer;

uint64_t now_unix_nanos() noexcept {
    const auto now = std::chrono::system_clock::now().time_since_epoch();
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(now).count());
}

std::string escape_json(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (const char ch : raw) {
        switch (ch) {
        case '"':
            out += "\\\"";
            break;
        case '\\':
            out += "\\\\";
            break;
        case '\n':
            out += "\\n";
            break;
        case '\r':
            out += "\\r";
            break;
        case '\t':
            out += "\\t";
            break;
        default: {
            const auto code = static_cast<unsigned char>(ch);
            if (code < k_control_char_limit) {
                std::ostringstream oss;
                oss << "\\u" << std::hex << std::setw(k_hex_escape_width) << std::setfill('0')
                    << static_cast<unsigned int>(code);
                out += oss.str();
            } else {
                out.push_back(ch);
            }
            break;
        }
        }
    }
    return out;
}

struct ParsedHttpUrl {
    std::string host;
    uint16_t port{k_default_http_port};
    std::string path{"/v1/traces"};
    bool valid{false};
};

ParsedHttpUrl parse_http_url(std::string_view url) {
    ParsedHttpUrl parsed;
    constexpr std::string_view k_http_prefix = "http://";
    if (!url.starts_with(k_http_prefix)) {
        return parsed;
    }
    const std::string_view remainder = url.substr(k_http_prefix.size());
    const size_t slash_pos = remainder.find('/');
    const std::string_view authority =
        (slash_pos == std::string_view::npos) ? remainder : remainder.substr(0, slash_pos);
    if (slash_pos != std::string_view::npos) {
        parsed.path.assign(remainder.substr(slash_pos));
    }

    const size_t colon_pos = authority.rfind(':');
    if (colon_pos != std::string_view::npos) {
        parsed.host.assign(authority.substr(0, colon_pos));
        try {
            const int port_val = std::stoi(std::string(authority.substr(colon_pos + 1)));
            if (port_val <= 0 || port_val > UINT16_MAX) {
                return parsed;
            }
            parsed.port = static_cast<uint16_t>(port_val);
        } catch (...) {
            return parsed;
        }
    } else {
        parsed.host.assign(authority);
    }

    parsed.valid = !parsed.host.empty();
    return parsed;
}

void send_http_post(const ParsedHttpUrl& url, const std::string& body, int timeout_ms) {
#ifdef _WIN32
    struct WinsockInit {
        WinsockInit() noexcept {
            WSADATA wsa_data{};
            (void)::WSAStartup(MAKEWORD(2, 2), &wsa_data);
        }
        ~WinsockInit() noexcept { ::WSACleanup(); }
    };
    static WinsockInit init;
#endif

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    const std::string port_str = std::to_string(url.port);
    addrinfo* res = nullptr;
    if (::getaddrinfo(url.host.c_str(), port_str.c_str(), &hints, &res) != 0 || res == nullptr) {
        return;
    }

    std::ostringstream req_stream;
    req_stream << "POST " << url.path << " HTTP/1.1\r\n"
               << "Host: " << url.host << ":" << url.port << "\r\n"
               << "Content-Type: application/json\r\n"
               << "Content-Length: " << body.size() << "\r\n"
               << "Connection: close\r\n\r\n"
               << body;
    const std::string request = req_stream.str();

    for (addrinfo* p = res; p != nullptr; p = p->ai_next) {
#ifdef _WIN32
        const SOCKET sock = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock == INVALID_SOCKET) {
            continue;
        }
        const DWORD tv = static_cast<DWORD>(timeout_ms > 0 ? timeout_ms : k_ms_per_sec);
        (void)::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        (void)::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
        if (::connect(sock, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) {
            size_t sent = 0;
            while (sent < request.size()) {
                const int n = ::send(sock, request.data() + sent, static_cast<int>(request.size() - sent), 0);
                if (n <= 0) {
                    break;
                }
                sent += static_cast<size_t>(n);
            }
            ::closesocket(sock);
            break;
        }
        ::closesocket(sock);
#else
        const int sock = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
        if (sock < 0) {
            continue;
        }
        timeval tv{};
        tv.tv_sec = timeout_ms / k_ms_per_sec;
        tv.tv_usec = (timeout_ms % k_ms_per_sec) * k_us_per_ms;
        (void)::setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        (void)::setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (::connect(sock, p->ai_addr, p->ai_addrlen) == 0) {
            size_t sent = 0;
            while (sent < request.size()) {
#ifdef MSG_NOSIGNAL
                const ssize_t n = ::send(sock, request.data() + sent, request.size() - sent, MSG_NOSIGNAL);
#else
                const ssize_t n = ::send(sock, request.data() + sent, request.size() - sent, 0);
#endif
                if (n <= 0) {
                    break;
                }
                sent += static_cast<size_t>(n);
            }
            ::close(sock);
            break;
        }
        ::close(sock);
#endif
    }
    ::freeaddrinfo(res);
}

void append_span_json(std::ostringstream& oss, const SpanData& span) {
    oss << R"({"traceId":")" << escape_json(span.trace_id) << R"(","spanId":")" << escape_json(span.span_id) << '"';
    if (!span.parent_span_id.empty()) {
        oss << R"(,"parentSpanId":")" << escape_json(span.parent_span_id) << '"';
    }
    oss << R"(,"name":")" << escape_json(span.name) << R"(","kind":)" << static_cast<unsigned int>(span.kind)
        << R"(,"startTimeUnixNano":")" << span.start_time_unix_nano << R"(","endTimeUnixNano":")"
        << span.end_time_unix_nano << R"(","attributes":[)";

    for (size_t i = 0; i < span.attributes.size(); ++i) {
        if (i > 0) {
            oss << ',';
        }
        oss << R"({"key":")" << escape_json(span.attributes[i].first) << R"(","value":{"stringValue":")"
            << escape_json(span.attributes[i].second) << R"("}})";
    }

    oss << R"(],"status":{"code":)" << static_cast<unsigned int>(span.status) << "}}";
}

} // namespace

Tracer::Tracer(TracerConfig config) : config_(std::move(config)) {
    if (config_.service_version.empty()) {
        config_.service_version = common::get_version_string();
    }
}

Tracer::~Tracer() {
    shutdown();
}

void Tracer::start() {
    if (config_.otlp_endpoint.empty() && !config_.export_sink) {
        return;
    }
    if (running_.exchange(true, std::memory_order_acq_rel)) {
        return;
    }
    worker_ = std::thread(&Tracer::export_loop, this);
}

void Tracer::shutdown() {
    if (!running_.exchange(false, std::memory_order_acq_rel)) {
        return;
    }
    cv_.notify_all();
    if (worker_.joinable()) {
        worker_.join();
    }
}

void Tracer::record_span(SpanData span) {
    if (config_.otlp_endpoint.empty() && !config_.export_sink) {
        return;
    }
    bool should_notify = false;
    {
        std::scoped_lock lock(mutex_);
        if (queue_.size() >= config_.max_queue_size) {
            dropped_spans_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        queue_.push_back(std::move(span));
        should_notify = (queue_.size() >= config_.max_batch_size);
    }
    if (should_notify) {
        cv_.notify_one();
    }
}

bool Tracer::should_sample() const noexcept {
    if (config_.sample_ratio <= 0.0) {
        return false;
    }
    if (config_.sample_ratio >= 1.0) {
        return true;
    }
    const auto threshold = static_cast<uint64_t>(config_.sample_ratio * static_cast<double>(k_sample_granularity));
    const uint64_t seq = sample_counter_.fetch_add(1, std::memory_order_relaxed) % k_sample_granularity;
    return seq < threshold;
}

std::string Tracer::serialize_otlp_json(std::string_view service_name, std::string_view service_version,
                                        const std::vector<SpanData>& spans) {
    std::ostringstream oss;
    oss << R"({"resourceSpans":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":")"
        << escape_json(service_name) << R"("}},{"key":"service.version","value":{"stringValue":")"
        << escape_json(service_version) << R"("}}]},"scopeSpans":[{"scope":{"name":"securecloud.tracing","version":")"
        << escape_json(service_version) << R"("},"spans":[)";

    for (size_t i = 0; i < spans.size(); ++i) {
        if (i > 0) {
            oss << ',';
        }
        append_span_json(oss, spans[i]);
    }

    oss << "]}]}]}";
    return oss.str();
}

void Tracer::set_global_tracer(std::shared_ptr<Tracer> tracer) {
    std::scoped_lock lock(g_global_tracer_mutex);
    g_global_tracer = std::move(tracer);
}

std::shared_ptr<Tracer> Tracer::global_tracer() {
    std::scoped_lock lock(g_global_tracer_mutex);
    return g_global_tracer;
}

void Tracer::export_loop() {
    const auto wait_interval = std::chrono::milliseconds(config_.flush_interval_ms);
    while (true) {
        std::vector<SpanData> batch;
        {
            std::unique_lock lock(mutex_);
            cv_.wait_for(lock, wait_interval, [this] {
                return !running_.load(std::memory_order_acquire) || queue_.size() >= config_.max_batch_size;
            });

            const size_t count = std::min(queue_.size(), config_.max_batch_size);
            batch.reserve(count);
            for (size_t i = 0; i < count; ++i) {
                batch.push_back(std::move(queue_.front()));
                queue_.pop_front();
            }

            if (batch.empty() && !running_.load(std::memory_order_acquire)) {
                break;
            }
        }

        if (!batch.empty()) {
            flush_batch(batch);
        }
    }
}

void Tracer::flush_batch(const std::vector<SpanData>& batch) {
    const std::string payload = serialize_otlp_json(config_.service_name, config_.service_version, batch);
    if (config_.export_sink) {
        config_.export_sink(payload);
    } else if (!config_.otlp_endpoint.empty()) {
        post_otlp_http(payload);
    }
    exported_spans_.fetch_add(batch.size(), std::memory_order_relaxed);
}

void Tracer::post_otlp_http(const std::string& json_payload) const {
    try {
        const ParsedHttpUrl parsed = parse_http_url(config_.otlp_endpoint);
        if (!parsed.valid) {
            return;
        }
        send_http_post(parsed, json_payload, config_.http_timeout_ms);
    } catch (...) {
        // Fail-open telemetry: record drop without disrupting service execution
        dropped_spans_.fetch_add(1, std::memory_order_relaxed);
    }
}

ScopedSpan::ScopedSpan(std::shared_ptr<Tracer> tracer, std::string name, SpanKind kind, TraceContext active_context,
                       std::string parent_span_id)
    : tracer_(std::move(tracer)), scope_(std::move(active_context)) {
    data_.trace_id = scope_.context().trace_id;
    data_.span_id = scope_.context().span_id;
    data_.parent_span_id = std::move(parent_span_id);
    data_.name = std::move(name);
    data_.kind = kind;
    data_.start_time_unix_nano = now_unix_nanos();
}

ScopedSpan::~ScopedSpan() {
    try {
        if (!tracer_ || !scope_.context().is_sampled()) {
            return;
        }
        data_.end_time_unix_nano = now_unix_nanos();
        data_.status = status_;
        tracer_->record_span(std::move(data_));
    } catch (...) {
        // Never throw from RAII span destructor
        status_ = SpanStatus::Error;
    }
}

void ScopedSpan::set_attribute(std::string key, std::string value) {
    data_.attributes.emplace_back(std::move(key), std::move(value));
}

} // namespace securecloud::common::tracing
