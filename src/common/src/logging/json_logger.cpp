#include "securecloud/logging/json_logger.hpp"

#include "securecloud/tracing/trace_context.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <chrono>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <sstream>

namespace securecloud::common::logging {

namespace {

constexpr unsigned int k_control_char_limit = 0x20U;
constexpr int k_hex_escape_width = 4;
constexpr int k_ms_width = 3;
constexpr int64_t k_ms_per_sec = 1000;
constexpr size_t k_timestamp_buf_size = 32;
constexpr std::string_view k_redacted_value = "[REDACTED]";

constexpr std::array<std::string_view, 10> k_sensitive_key_substrings = {
    "password", "token", "secret", "authorization", "cookie", "private_key", "master_key", "kek", "totp", "passphrase",
};

std::mutex g_global_logger_mutex;
std::shared_ptr<JsonLogger> g_global_logger;

bool equals_ignore_case(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

std::string to_lower_ascii(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (const char ch : raw) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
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

std::string format_utc_timestamp() {
    const auto now = std::chrono::system_clock::now();
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()) % k_ms_per_sec;
    const std::time_t tt = std::chrono::system_clock::to_time_t(now);
    std::tm utc_tm{};
#ifdef _WIN32
    gmtime_s(&utc_tm, &tt);
#else
    gmtime_r(&tt, &utc_tm);
#endif
    std::array<char, k_timestamp_buf_size> buf{};
    const size_t written = std::strftime(buf.data(), buf.size(), "%Y-%m-%dT%H:%M:%S", &utc_tm);
    std::ostringstream oss;
    oss << std::string_view(buf.data(), written) << '.' << std::setw(k_ms_width) << std::setfill('0') << ms.count()
        << 'Z';
    return oss.str();
}

} // namespace

std::string_view to_string(LogLevel level) noexcept {
    switch (level) {
    case LogLevel::Debug:
        return "DEBUG";
    case LogLevel::Info:
        return "INFO";
    case LogLevel::Warn:
        return "WARN";
    case LogLevel::Error:
        return "ERROR";
    default:
        return "INFO";
    }
}

LogLevel parse_log_level(std::string_view raw) noexcept {
    if (equals_ignore_case(raw, "debug")) {
        return LogLevel::Debug;
    }
    if (equals_ignore_case(raw, "warn") || equals_ignore_case(raw, "warning")) {
        return LogLevel::Warn;
    }
    if (equals_ignore_case(raw, "error")) {
        return LogLevel::Error;
    }
    return LogLevel::Info;
}

LogFormat parse_log_format(std::string_view raw) noexcept {
    if (equals_ignore_case(raw, "text") || equals_ignore_case(raw, "plain")) {
        return LogFormat::Text;
    }
    return LogFormat::Json;
}

bool is_sensitive_log_key(std::string_view key) noexcept {
    try {
        const std::string lower = to_lower_ascii(key);
        return std::ranges::any_of(k_sensitive_key_substrings,
                                   [&lower](std::string_view token) { return lower.find(token) != std::string::npos; });
    } catch (...) {
        return true; // Fail closed on allocation error
    }
}

std::string scrub_bearer_tokens(std::string_view input) {
    std::string out;
    out.reserve(input.size());
    constexpr std::string_view k_bearer = "bearer ";
    const std::string lower = to_lower_ascii(input);

    size_t pos = 0;
    while (pos < input.size()) {
        const size_t found = lower.find(k_bearer, pos);
        if (found == std::string::npos) {
            out.append(input.substr(pos));
            break;
        }
        out.append(input.substr(pos, found - pos));
        out.append("Bearer ");
        out.append(k_redacted_value);

        size_t token_end = found + k_bearer.size();
        while (token_end < input.size() && std::isspace(static_cast<unsigned char>(input[token_end])) == 0 &&
               input[token_end] != '"' && input[token_end] != ',' && input[token_end] != '}') {
            ++token_end;
        }
        pos = token_end;
    }
    return out;
}

JsonLogger::JsonLogger(JsonLoggerConfig config) : config_(std::move(config)) {}

void JsonLogger::log(LogLevel level, std::string_view message, const LogFields& fields) const {
    if (static_cast<uint8_t>(level) < static_cast<uint8_t>(config_.min_level)) {
        return;
    }

    const std::string line = (config_.format == LogFormat::Json) ? format_json_line(level, message, fields)
                                                                 : format_text_line(level, message, fields);

    std::scoped_lock lock(mutex_);
    if (config_.sink) {
        config_.sink(line);
    } else {
        std::cout << line << '\n' << std::flush;
    }
}

std::string JsonLogger::format_json_line(LogLevel level, std::string_view message, const LogFields& fields) const {
    std::ostringstream oss;
    oss << R"({"ts":")" << format_utc_timestamp() << R"(","level":")" << to_string(level) << R"(","service":")"
        << escape_json(config_.service_name) << '"';

    if (const auto* trace = tracing::current_trace_context(); trace != nullptr && trace->is_valid()) {
        oss << R"(,"trace_id":")" << escape_json(trace->trace_id) << R"(","span_id":")" << escape_json(trace->span_id)
            << '"';
    }

    oss << R"(,"msg":")" << escape_json(scrub_bearer_tokens(message)) << '"';

    for (const auto& [k, v] : fields) {
        if (k.empty()) {
            continue;
        }
        const std::string safe_val = is_sensitive_log_key(k) ? std::string(k_redacted_value) : scrub_bearer_tokens(v);
        oss << ",\"" << escape_json(k) << "\":\"" << escape_json(safe_val) << '"';
    }

    oss << '}';
    return oss.str();
}

std::string JsonLogger::format_text_line(LogLevel level, std::string_view message, const LogFields& fields) const {
    std::ostringstream oss;
    oss << format_utc_timestamp() << " [" << to_string(level) << "] [" << config_.service_name << "] ";
    if (const auto* trace = tracing::current_trace_context(); trace != nullptr && trace->is_valid()) {
        oss << "[trace=" << trace->trace_id << " span=" << trace->span_id << "] ";
    }
    oss << scrub_bearer_tokens(message);
    for (const auto& [k, v] : fields) {
        if (k.empty()) {
            continue;
        }
        const std::string safe_val = is_sensitive_log_key(k) ? std::string(k_redacted_value) : scrub_bearer_tokens(v);
        oss << ' ' << k << '=' << safe_val;
    }
    return oss.str();
}

void JsonLogger::set_global_logger(std::shared_ptr<JsonLogger> logger) {
    std::scoped_lock lock(g_global_logger_mutex);
    g_global_logger = std::move(logger);
}

std::shared_ptr<JsonLogger> JsonLogger::global_logger() {
    std::scoped_lock lock(g_global_logger_mutex);
    return g_global_logger;
}

} // namespace securecloud::common::logging
