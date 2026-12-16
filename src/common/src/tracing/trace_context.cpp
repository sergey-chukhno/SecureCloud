#include "securecloud/tracing/trace_context.hpp"

#include <array>
#include <openssl/rand.h>

namespace securecloud::common::tracing {

namespace {

constexpr size_t k_trace_id_bytes = 16;
constexpr size_t k_span_id_bytes = 8;
constexpr size_t k_hyphen_pos_1 = 2;
constexpr size_t k_hyphen_pos_2 = 35;
constexpr size_t k_hyphen_pos_3 = 52;
constexpr size_t k_trace_id_offset = 3;
constexpr size_t k_span_id_offset = 36;
constexpr size_t k_flags_offset = 53;
constexpr unsigned int k_nibble_shift = 4U;
constexpr unsigned int k_nibble_mask = 0x0FU;
constexpr uint8_t k_hex_letter_base = 10U;
constexpr std::string_view k_hex_chars = "0123456789abcdef";

thread_local const TraceContext* g_current_trace_context = nullptr;

bool is_lower_hex(char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

bool is_valid_non_zero_hex(std::string_view sv, size_t expected_len) noexcept {
    if (sv.size() != expected_len) {
        return false;
    }
    bool has_non_zero = false;
    for (const char ch : sv) {
        if (!is_lower_hex(ch)) {
            return false;
        }
        if (ch != '0') {
            has_non_zero = true;
        }
    }
    return has_non_zero;
}

std::optional<uint8_t> hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') {
        return static_cast<uint8_t>(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return static_cast<uint8_t>(k_hex_letter_base + static_cast<uint8_t>(c - 'a'));
    }
    return std::nullopt;
}

template <size_t N> std::string generate_random_hex() {
    std::array<uint8_t, N> bytes{};
    // Ensure non-zero output per W3C Trace Context spec
    bool non_zero = false;
    while (!non_zero) {
        (void)RAND_bytes(bytes.data(), static_cast<int>(bytes.size()));
        for (const uint8_t b : bytes) {
            if (b != 0U) {
                non_zero = true;
                break;
            }
        }
    }

    std::string hex;
    hex.reserve(N * 2);
    for (const uint8_t b : bytes) {
        hex.push_back(k_hex_chars[(static_cast<unsigned int>(b) >> k_nibble_shift) & k_nibble_mask]);
        hex.push_back(k_hex_chars[static_cast<unsigned int>(b) & k_nibble_mask]);
    }
    return hex;
}

} // namespace

bool TraceContext::is_valid() const noexcept {
    return is_valid_non_zero_hex(trace_id, k_trace_id_hex_len) && is_valid_non_zero_hex(span_id, k_span_id_hex_len);
}

std::string TraceContext::to_traceparent() const {
    std::string out;
    out.reserve(k_traceparent_len);
    out += "00-";
    out += trace_id;
    out.push_back('-');
    out += span_id;
    out.push_back('-');
    out.push_back(k_hex_chars[(static_cast<unsigned int>(trace_flags) >> k_nibble_shift) & k_nibble_mask]);
    out.push_back(k_hex_chars[static_cast<unsigned int>(trace_flags) & k_nibble_mask]);
    return out;
}

std::optional<TraceContext> TraceContext::parse_traceparent(std::string_view header) {
    if (header.size() != k_traceparent_len) {
        return std::nullopt;
    }
    if (header[k_hyphen_pos_1] != '-' || header[k_hyphen_pos_2] != '-' || header[k_hyphen_pos_3] != '-') {
        return std::nullopt;
    }

    // W3C Trace Context v0: version "ff" is invalid; accept "00"
    if (header[0] != '0' || header[1] != '0') {
        return std::nullopt;
    }

    const std::string_view trace_part = header.substr(k_trace_id_offset, k_trace_id_hex_len);
    const std::string_view span_part = header.substr(k_span_id_offset, k_span_id_hex_len);
    if (!is_valid_non_zero_hex(trace_part, k_trace_id_hex_len) ||
        !is_valid_non_zero_hex(span_part, k_span_id_hex_len)) {
        return std::nullopt;
    }

    const auto hi = hex_nibble(header[k_flags_offset]);
    const auto lo = hex_nibble(header[k_flags_offset + 1]);
    if (!hi.has_value() || !lo.has_value()) {
        return std::nullopt;
    }

    TraceContext ctx;
    ctx.trace_id.assign(trace_part);
    ctx.span_id.assign(span_part);
    ctx.trace_flags = static_cast<uint8_t>((static_cast<unsigned int>(*hi) << k_nibble_shift) | *lo);
    return ctx;
}

std::string TraceContext::generate_trace_id() {
    return generate_random_hex<k_trace_id_bytes>();
}

std::string TraceContext::generate_span_id() {
    return generate_random_hex<k_span_id_bytes>();
}

TraceContext TraceContext::create_root(bool sampled) {
    TraceContext ctx;
    ctx.trace_id = generate_trace_id();
    ctx.span_id = generate_span_id();
    ctx.trace_flags = sampled ? k_flag_sampled : 0U;
    return ctx;
}

TraceContext TraceContext::create_child() const {
    TraceContext child;
    child.trace_id = trace_id;
    child.span_id = generate_span_id();
    child.trace_flags = trace_flags;
    return child;
}

const TraceContext* current_trace_context() noexcept {
    return g_current_trace_context;
}

CurrentTraceScope::CurrentTraceScope(TraceContext context) noexcept
    : active_(std::move(context)), previous_(g_current_trace_context) {
    g_current_trace_context = &active_;
}

CurrentTraceScope::~CurrentTraceScope() noexcept {
    g_current_trace_context = previous_;
}

} // namespace securecloud::common::tracing
