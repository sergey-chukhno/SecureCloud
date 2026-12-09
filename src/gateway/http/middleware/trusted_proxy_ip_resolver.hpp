#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace securecloud::gateway::http {

/// Parsed IPv4 or IPv6 CIDR block (GW-011).
struct CidrBlock {
    bool is_ipv6{false};
    std::array<uint8_t, 16> network{};
    uint8_t prefix_len{0};

    [[nodiscard]] bool matches(bool addr_is_ipv6, const std::array<uint8_t, 16>& addr_bytes) const noexcept;
};

/// Fail-closed client IP resolver supporting CIDR-validated trusted proxies and
/// right-to-left X-Forwarded-For extraction (GW-011).
class TrustedProxyIpResolver {
  public:
    explicit TrustedProxyIpResolver(const std::vector<std::string>& trusted_cidrs = {});

    /// Parses an IPv4/IPv6 CIDR string (e.g., "10.0.0.0/8", "127.0.0.1", "2001:db8::/32").
    [[nodiscard]] static std::optional<CidrBlock> parse_cidr(std::string_view cidr_str);

    /// Validates whether a string is a well-formed IPv4 or IPv6 address (optional surrounding brackets).
    [[nodiscard]] static bool is_valid_ip(std::string_view ip_str);

    /// Returns true if the address is IPv4 loopback (127.0.0.0/8), IPv6 loopback (::1), or ::ffff:127.0.0.0/104.
    [[nodiscard]] static bool is_loopback(std::string_view ip_str);

    /// Returns true if ip_str matches any configured trusted proxy CIDR.
    [[nodiscard]] bool is_trusted_proxy(std::string_view ip_str) const;

    [[nodiscard]] bool has_trusted_proxies() const noexcept { return !trusted_blocks_.empty(); }

    /// Resolves the authoritative client IP:
    /// - If remote_addr is NOT a trusted proxy (or XFF is empty), returns remote_addr (fail-closed).
    /// - If remote_addr IS a trusted proxy, walks X-Forwarded-For right-to-left skipping trusted
    ///   proxy hops and returns the first untrusted client IP.
    [[nodiscard]] std::string resolve_client_ip(std::string_view remote_addr, std::string_view x_forwarded_for) const;

    /// Returns true only for direct internal/loopback health probes (no external X-Forwarded-For hop
    /// and direct peer is loopback or within trusted_proxy_cidrs).
    [[nodiscard]] bool is_direct_internal_probe(std::string_view remote_addr, std::string_view x_forwarded_for) const;

  private:
    std::vector<CidrBlock> trusted_blocks_;
};

} // namespace securecloud::gateway::http
