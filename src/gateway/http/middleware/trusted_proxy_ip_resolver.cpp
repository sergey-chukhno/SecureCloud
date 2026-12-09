#include "http/middleware/trusted_proxy_ip_resolver.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>

namespace securecloud::gateway::http {
namespace {

[[nodiscard]] std::string_view trim_sv(std::string_view sv) noexcept {
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front())) != 0) {
        sv.remove_prefix(1);
    }
    while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back())) != 0) {
        sv.remove_suffix(1);
    }
    return sv;
}

[[nodiscard]] std::string_view strip_brackets(std::string_view sv) noexcept {
    sv = trim_sv(sv);
    if (sv.size() >= 2 && sv.front() == '[' && sv.back() == ']') {
        sv.remove_prefix(1);
        sv.remove_suffix(1);
    }
    return trim_sv(sv);
}

[[nodiscard]] bool parse_ipv4(std::string_view sv, std::array<uint8_t, 4>& out) noexcept {
    if (sv.empty()) {
        return false;
    }
    size_t start = 0;
    for (size_t octet_idx = 0; octet_idx < 4; ++octet_idx) {
        size_t dot = sv.find('.', start);
        if (octet_idx < 3 && dot == std::string_view::npos) {
            return false;
        }
        if (octet_idx == 3 && dot != std::string_view::npos) {
            return false;
        }
        std::string_view part = (octet_idx < 3) ? sv.substr(start, dot - start) : sv.substr(start);
        if (part.empty() || part.size() > 3) {
            return false;
        }
        // Disallow leading zeros (e.g., "01") to prevent octal ambiguity
        if (part.size() > 1 && part.front() == '0') {
            return false;
        }
        for (char c : part) {
            if (std::isdigit(static_cast<unsigned char>(c)) == 0) {
                return false;
            }
        }
        uint32_t val = 0;
        const auto [ptr, ec] = std::from_chars(part.data(), part.data() + part.size(), val);
        if (ec != std::errc{} || ptr != part.data() + part.size() || val > 255U) {
            return false;
        }
        out[octet_idx] = static_cast<uint8_t>(val);
        start = dot + 1;
    }
    return true;
}

[[nodiscard]] bool parse_ipv6_group(std::string_view group, uint16_t& out) noexcept {
    if (group.empty() || group.size() > 4) {
        return false;
    }
    uint32_t val = 0;
    for (char c : group) {
        uint32_t digit = 0;
        if (c >= '0' && c <= '9') {
            digit = static_cast<uint32_t>(c - '0');
        } else if (c >= 'a' && c <= 'f') {
            digit = static_cast<uint32_t>(c - 'a' + 10);
        } else if (c >= 'A' && c <= 'F') {
            digit = static_cast<uint32_t>(c - 'A' + 10);
        } else {
            return false;
        }
        val = (val << 4U) | digit;
    }
    out = static_cast<uint16_t>(val);
    return true;
}

[[nodiscard]] bool parse_ipv6(std::string_view sv, std::array<uint8_t, 16>& out) noexcept {
    if (sv.empty()) {
        return false;
    }
    // Strip optional zone id (e.g., fe80::1%eth0)
    if (const size_t pct = sv.find('%'); pct != std::string_view::npos) {
        sv = sv.substr(0, pct);
    }

    const size_t double_colon = sv.find("::");
    if (double_colon != std::string_view::npos && sv.find("::", double_colon + 2) != std::string_view::npos) {
        return false; // At most one "::" allowed
    }

    auto parse_side = [](std::string_view side, std::vector<uint16_t>& groups, bool allow_embedded_ipv4) -> bool {
        if (side.empty()) {
            return true;
        }
        size_t pos = 0;
        while (pos <= side.size()) {
            const size_t colon = side.find(':', pos);
            const std::string_view token =
                (colon == std::string_view::npos) ? side.substr(pos) : side.substr(pos, colon - pos);
            if (token.empty()) {
                return false;
            }
            if (allow_embedded_ipv4 && colon == std::string_view::npos && token.find('.') != std::string_view::npos) {
                std::array<uint8_t, 4> v4{};
                if (!parse_ipv4(token, v4)) {
                    return false;
                }
                groups.push_back(static_cast<uint16_t>((static_cast<uint16_t>(v4[0]) << 8U) | v4[1]));
                groups.push_back(static_cast<uint16_t>((static_cast<uint16_t>(v4[2]) << 8U) | v4[3]));
                return true;
            }
            uint16_t val = 0;
            if (!parse_ipv6_group(token, val)) {
                return false;
            }
            groups.push_back(val);
            if (colon == std::string_view::npos) {
                break;
            }
            pos = colon + 1;
        }
        return true;
    };

    std::vector<uint16_t> left;
    std::vector<uint16_t> right;
    if (double_colon == std::string_view::npos) {
        if (!parse_side(sv, left, true) || left.size() != 8U) {
            return false;
        }
    } else {
        const std::string_view lhs = sv.substr(0, double_colon);
        const std::string_view rhs = sv.substr(double_colon + 2);
        if (!parse_side(lhs, left, false) || !parse_side(rhs, right, true)) {
            return false;
        }
        if (left.size() + right.size() >= 8U) {
            return false;
        }
    }

    std::array<uint16_t, 8> full{};
    for (size_t i = 0; i < left.size(); ++i) {
        full[i] = left[i];
    }
    const size_t right_offset = 8U - right.size();
    for (size_t i = 0; i < right.size(); ++i) {
        full[right_offset + i] = right[i];
    }

    for (size_t i = 0; i < 8U; ++i) {
        out[i * 2U] = static_cast<uint8_t>((full[i] >> 8U) & 0xFFU);
        out[i * 2U + 1U] = static_cast<uint8_t>(full[i] & 0xFFU);
    }
    return true;
}

/// Parses IPv4 or IPv6, normalizing IPv4-mapped IPv6 (::ffff:a.b.c.d) to IPv4 so IPv4 CIDRs match consistently.
[[nodiscard]] bool parse_ip_normalized(std::string_view ip_str, bool& out_is_ipv6,
                                       std::array<uint8_t, 16>& out_bytes) noexcept {
    out_bytes.fill(0);
    const std::string_view clean = strip_brackets(ip_str);
    if (clean.empty()) {
        return false;
    }

    if (clean.find(':') == std::string_view::npos) {
        std::array<uint8_t, 4> v4{};
        if (!parse_ipv4(clean, v4)) {
            return false;
        }
        out_is_ipv6 = false;
        std::copy(v4.begin(), v4.end(), out_bytes.begin());
        return true;
    }

    std::array<uint8_t, 16> v6{};
    if (!parse_ipv6(clean, v6)) {
        return false;
    }

    // Check IPv4-mapped IPv6 prefix ::ffff:0:0/96
    bool is_v4_mapped = true;
    for (size_t i = 0; i < 10; ++i) {
        if (v6[i] != 0) {
            is_v4_mapped = false;
            break;
        }
    }
    if (is_v4_mapped && v6[10] == 0xFFU && v6[11] == 0xFFU) {
        out_is_ipv6 = false;
        out_bytes[0] = v6[12];
        out_bytes[1] = v6[13];
        out_bytes[2] = v6[14];
        out_bytes[3] = v6[15];
        return true;
    }

    out_is_ipv6 = true;
    out_bytes = v6;
    return true;
}

} // namespace

bool CidrBlock::matches(bool addr_is_ipv6, const std::array<uint8_t, 16>& addr_bytes) const noexcept {
    if (is_ipv6 != addr_is_ipv6) {
        return false;
    }
    const uint8_t full_bytes = static_cast<uint8_t>(prefix_len / 8U);
    const uint8_t rem_bits = static_cast<uint8_t>(prefix_len % 8U);

    for (uint8_t i = 0; i < full_bytes; ++i) {
        if (network[i] != addr_bytes[i]) {
            return false;
        }
    }
    if (rem_bits > 0U) {
        const uint8_t mask = static_cast<uint8_t>(0xFFU << (8U - rem_bits));
        if ((network[full_bytes] & mask) != (addr_bytes[full_bytes] & mask)) {
            return false;
        }
    }
    return true;
}

std::optional<CidrBlock> TrustedProxyIpResolver::parse_cidr(std::string_view cidr_str) {
    const std::string_view trimmed = trim_sv(cidr_str);
    if (trimmed.empty()) {
        return std::nullopt;
    }

    const size_t slash = trimmed.find('/');
    const std::string_view ip_part = (slash == std::string_view::npos) ? trimmed : trimmed.substr(0, slash);

    bool is_ipv6 = false;
    std::array<uint8_t, 16> bytes{};
    if (!parse_ip_normalized(ip_part, is_ipv6, bytes)) {
        return std::nullopt;
    }

    const uint8_t max_prefix = is_ipv6 ? 128U : 32U;
    uint8_t prefix_len = max_prefix;
    if (slash != std::string_view::npos) {
        const std::string_view prefix_part = trim_sv(trimmed.substr(slash + 1));
        if (prefix_part.empty()) {
            return std::nullopt;
        }
        for (char c : prefix_part) {
            if (std::isdigit(static_cast<unsigned char>(c)) == 0) {
                return std::nullopt;
            }
        }
        uint32_t parsed = 0;
        const auto [ptr, ec] = std::from_chars(prefix_part.data(), prefix_part.data() + prefix_part.size(), parsed);
        if (ec != std::errc{} || ptr != prefix_part.data() + prefix_part.size() || parsed > max_prefix) {
            return std::nullopt;
        }
        prefix_len = static_cast<uint8_t>(parsed);
    }

    CidrBlock block;
    block.is_ipv6 = is_ipv6;
    block.network = bytes;
    block.prefix_len = prefix_len;
    return block;
}

bool TrustedProxyIpResolver::is_valid_ip(std::string_view ip_str) {
    bool is_ipv6 = false;
    std::array<uint8_t, 16> bytes{};
    return parse_ip_normalized(ip_str, is_ipv6, bytes);
}

bool TrustedProxyIpResolver::is_loopback(std::string_view ip_str) {
    bool is_ipv6 = false;
    std::array<uint8_t, 16> bytes{};
    if (!parse_ip_normalized(ip_str, is_ipv6, bytes)) {
        return false;
    }
    if (!is_ipv6) {
        return bytes[0] == 127U; // 127.0.0.0/8
    }
    // ::1
    for (size_t i = 0; i < 15; ++i) {
        if (bytes[i] != 0U) {
            return false;
        }
    }
    return bytes[15] == 1U;
}

TrustedProxyIpResolver::TrustedProxyIpResolver(const std::vector<std::string>& trusted_cidrs) {
    trusted_blocks_.reserve(trusted_cidrs.size());
    for (const auto& entry : trusted_cidrs) {
        if (auto block = parse_cidr(entry); block.has_value()) {
            trusted_blocks_.push_back(*block);
        }
    }
}

bool TrustedProxyIpResolver::is_trusted_proxy(std::string_view ip_str) const {
    if (trusted_blocks_.empty()) {
        return false;
    }
    bool is_ipv6 = false;
    std::array<uint8_t, 16> bytes{};
    if (!parse_ip_normalized(ip_str, is_ipv6, bytes)) {
        return false;
    }
    for (const auto& block : trusted_blocks_) {
        if (block.matches(is_ipv6, bytes)) {
            return true;
        }
    }
    return false;
}

std::string TrustedProxyIpResolver::resolve_client_ip(std::string_view remote_addr,
                                                      std::string_view x_forwarded_for) const {
    const std::string_view clean_remote = strip_brackets(remote_addr);
    const std::string fallback_remote = clean_remote.empty() ? std::string("127.0.0.1") : std::string(clean_remote);

    // Fail-closed: never trust X-Forwarded-For unless the direct peer matches a configured trusted proxy CIDR.
    if (x_forwarded_for.empty() || !is_trusted_proxy(fallback_remote)) {
        return fallback_remote;
    }

    // Split X-Forwarded-For into hops and walk right-to-left (closest proxy first).
    std::vector<std::string_view> hops;
    size_t pos = 0;
    while (pos <= x_forwarded_for.size()) {
        const size_t comma = x_forwarded_for.find(',', pos);
        const std::string_view token =
            (comma == std::string_view::npos) ? x_forwarded_for.substr(pos) : x_forwarded_for.substr(pos, comma - pos);
        const std::string_view cleaned = strip_brackets(token);
        if (!cleaned.empty()) {
            hops.push_back(cleaned);
        }
        if (comma == std::string_view::npos) {
            break;
        }
        pos = comma + 1;
    }

    if (hops.empty()) {
        return fallback_remote;
    }

    std::string last_valid = fallback_remote;
    for (auto it = hops.rbegin(); it != hops.rend(); ++it) {
        if (!is_valid_ip(*it)) {
            // Malformed hop in XFF chain -> fail closed to last valid hop
            return last_valid;
        }
        last_valid = std::string(*it);
        if (!is_trusted_proxy(*it)) {
            return last_valid;
        }
    }
    return last_valid;
}

bool TrustedProxyIpResolver::is_direct_internal_probe(std::string_view remote_addr,
                                                      std::string_view x_forwarded_for) const {
    if (!trim_sv(x_forwarded_for).empty()) {
        return false;
    }
    const std::string_view clean_remote = strip_brackets(remote_addr);
    if (clean_remote.empty()) {
        return false;
    }
    return is_loopback(clean_remote) || is_trusted_proxy(clean_remote);
}

} // namespace securecloud::gateway::http
