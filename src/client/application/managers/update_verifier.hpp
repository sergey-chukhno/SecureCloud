#pragma once

#include "application/client_error.hpp"

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace securecloud::client::application::managers {

struct SemVer {
    uint32_t major{0};
    uint32_t minor{0};
    uint32_t patch{0};

    [[nodiscard]] static std::optional<SemVer> parse(std::string_view text);
    [[nodiscard]] bool operator==(const SemVer& other) const noexcept = default;
    [[nodiscard]] auto operator<=>(const SemVer& other) const noexcept = default;
};

struct UpdateManifest {
    std::string version;
    std::string release_channel{"stable"};
    std::string platform; // e.g. "macos-arm64", "windows-x64", "linux-x64"
    int64_t published_at_unix_sec{0};
    int64_t expires_at_unix_sec{0};
    std::string artifact_url;
    std::string artifact_sha256_hex;
    uint64_t artifact_size_bytes{0};
    std::string signature_hex; // 64-byte Ed25519 signature over canonical_payload(), lowercase hex

    [[nodiscard]] std::string canonical_payload() const;
    [[nodiscard]] static ClientResult<UpdateManifest> from_json(std::string_view json_text);
};

enum class UpdateRejectionReason : uint8_t {
    None = 0,
    InvalidManifestFormat,
    InvalidSignature,
    ExpiredManifest,
    DowngradeOrSameVersion,
    PlatformMismatch,
    InsecureDownloadUrl,
    ArtifactSizeMismatch,
    ArtifactHashMismatch,
    ArtifactReadError
};

struct UpdateVerificationOutcome {
    bool valid{false};
    UpdateRejectionReason reason{UpdateRejectionReason::None};
    std::string message;
};

/**
 * @brief Zero-trust Ed25519 TUF-style software update verifier.
 *
 * Enforces five fail-closed release gates before any downloaded update artifact
 * can be staged or launched:
 *   1. Cryptographic Ed25519 signature verification against pinned root public key(s)
 *   2. Anti-freeze expiration window check (now <= expires_at_unix_sec)
 *   3. Anti-downgrade monotonic SemVer check (manifest.version > current_version)
 *   4. HTTPS-only artifact transport URL + OS/architecture platform match
 *   5. Exact artifact byte-size and constant-time SHA-256 verification
 */
class UpdateVerifier {
  public:
    UpdateVerifier(std::vector<std::string> trusted_ed25519_pubkeys_hex, std::string current_version,
                   std::string current_platform);

    [[nodiscard]] UpdateVerificationOutcome verify_manifest(const UpdateManifest& manifest, int64_t now_unix_sec) const;

    [[nodiscard]] UpdateVerificationOutcome verify_artifact_file(const UpdateManifest& manifest,
                                                                 const std::filesystem::path& artifact_path) const;

    [[nodiscard]] static std::string current_host_platform();

  private:
    [[nodiscard]] bool verify_ed25519_signature(std::string_view message, std::string_view signature_hex) const;

    std::vector<std::vector<uint8_t>> trusted_pubkeys_;
    std::string current_version_;
    std::string current_platform_;
};

} // namespace securecloud::client::application::managers
