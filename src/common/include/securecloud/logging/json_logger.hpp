#pragma once

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace securecloud::common::logging {

enum class LogLevel : uint8_t { Debug = 0, Info = 1, Warn = 2, Error = 3 };

enum class LogFormat : uint8_t { Json = 0, Text = 1 };

using LogField = std::pair<std::string, std::string>;
using LogFields = std::vector<LogField>;

[[nodiscard]] std::string_view to_string(LogLevel level) noexcept;
[[nodiscard]] LogLevel parse_log_level(std::string_view raw) noexcept;
[[nodiscard]] LogFormat parse_log_format(std::string_view raw) noexcept;

/// Returns true if a structured log field key denotes a secret or credential that must be redacted.
[[nodiscard]] bool is_sensitive_log_key(std::string_view key) noexcept;

/// Scrubs any "Bearer <token>" sequences from free-form log messages.
[[nodiscard]] std::string scrub_bearer_tokens(std::string_view input);

struct JsonLoggerConfig {
    std::string service_name{};
    LogLevel min_level{LogLevel::Info};
    LogFormat format{LogFormat::Json};
    std::function<void(const std::string&)> sink{};
};

/// Thread-safe structured NDJSON / text logger with automatic W3C trace_id/span_id
/// enrichment (from CurrentTraceScope) and built-in secret/PII redaction.
class JsonLogger {
  public:
    explicit JsonLogger(JsonLoggerConfig config);

    void log(LogLevel level, std::string_view message, const LogFields& fields = {}) const;

    void debug(std::string_view message, const LogFields& fields = {}) const { log(LogLevel::Debug, message, fields); }
    void info(std::string_view message, const LogFields& fields = {}) const { log(LogLevel::Info, message, fields); }
    void warn(std::string_view message, const LogFields& fields = {}) const { log(LogLevel::Warn, message, fields); }
    void error(std::string_view message, const LogFields& fields = {}) const { log(LogLevel::Error, message, fields); }

    [[nodiscard]] LogLevel min_level() const noexcept { return config_.min_level; }
    [[nodiscard]] LogFormat format() const noexcept { return config_.format; }
    [[nodiscard]] const std::string& service_name() const noexcept { return config_.service_name; }

    static void set_global_logger(std::shared_ptr<JsonLogger> logger);
    [[nodiscard]] static std::shared_ptr<JsonLogger> global_logger();

  private:
    [[nodiscard]] std::string format_json_line(LogLevel level, std::string_view message, const LogFields& fields) const;
    [[nodiscard]] std::string format_text_line(LogLevel level, std::string_view message, const LogFields& fields) const;

    JsonLoggerConfig config_;
    mutable std::mutex mutex_;
};

} // namespace securecloud::common::logging
