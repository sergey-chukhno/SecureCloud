#include "application/managers/update_verifier.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <fstream>
#include <nlohmann/json.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <sstream>

namespace securecloud::client::application::managers {

namespace {

std::string to_lower_ascii(std::string_view sv) {
    std::string out;
    out.reserve(sv.size());
    for (char c : sv) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

bool hex_to_bytes(std::string_view hex, std::vector<uint8_t>& out) {
    if (hex.size() % 2 != 0) {
        return false;
    }
    out.clear();
    out.reserve(hex.size() / 2);
    auto nibble = [](char ch) -> int {
        if (ch >= '0' && ch <= '9') {
            return ch - '0';
        }
        if (ch >= 'a' && ch <= 'f') {
            return 10 + (ch - 'a');
        }
        if (ch >= 'A' && ch <= 'F') {
            return 10 + (ch - 'A');
        }
        return -1;
    };
    for (size_t i = 0; i < hex.size(); i += 2) {
        const int hi = nibble(hex[i]);
        const int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::string bytes_to_hex(const uint8_t* data, size_t len) {
    static constexpr char k_hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(k_hex[(data[i] >> 4U) & 0x0FU]);
        out.push_back(k_hex[data[i] & 0x0FU]);
    }
    return out;
}

} // namespace

std::optional<SemVer> SemVer::parse(std::string_view text) {
    if (!text.empty() && (text.front() == 'v' || text.front() == 'V')) {
        text.remove_prefix(1);
    }
    const auto sep_pos = text.find_first_of("-+");
    if (sep_pos != std::string_view::npos) {
        text = text.substr(0, sep_pos);
    }

    const auto dot1 = text.find('.');
    if (dot1 == std::string_view::npos) {
        return std::nullopt;
    }
    const auto dot2 = text.find('.', dot1 + 1);
    if (dot2 == std::string_view::npos || text.find('.', dot2 + 1) != std::string_view::npos) {
        return std::nullopt;
    }

    auto parse_part = [](std::string_view part, uint32_t& out) -> bool {
        if (part.empty() || part.size() > 9) {
            return false;
        }
        uint32_t val = 0;
        for (char c : part) {
            if (!std::isdigit(static_cast<unsigned char>(c))) {
                return false;
            }
            val = val * 10U + static_cast<uint32_t>(c - '0');
        }
        out = val;
        return true;
    };

    SemVer sv;
    if (!parse_part(text.substr(0, dot1), sv.major) || !parse_part(text.substr(dot1 + 1, dot2 - dot1 - 1), sv.minor) ||
        !parse_part(text.substr(dot2 + 1), sv.patch)) {
        return std::nullopt;
    }
    return sv;
}

std::string UpdateManifest::canonical_payload() const {
    std::ostringstream oss;
    oss << "v1\n"
        << "version=" << version << "\n"
        << "channel=" << release_channel << "\n"
        << "platform=" << platform << "\n"
        << "published_at=" << published_at_unix_sec << "\n"
        << "expires_at=" << expires_at_unix_sec << "\n"
        << "artifact_url=" << artifact_url << "\n"
        << "artifact_sha256=" << to_lower_ascii(artifact_sha256_hex) << "\n"
        << "artifact_size=" << artifact_size_bytes << "\n";
    return oss.str();
}

ClientResult<UpdateManifest> UpdateManifest::from_json(std::string_view json_text) {
    try {
        const auto j = nlohmann::json::parse(json_text);
        if (!j.is_object()) {
            return ClientResult<UpdateManifest>::error(
                ClientError::validation("Update manifest JSON must be an object"));
        }
        UpdateManifest m;
        m.version = j.at("version").get<std::string>();
        m.release_channel = j.value("release_channel", std::string("stable"));
        m.platform = j.at("platform").get<std::string>();
        m.published_at_unix_sec = j.at("published_at_unix_sec").get<int64_t>();
        m.expires_at_unix_sec = j.at("expires_at_unix_sec").get<int64_t>();
        m.artifact_url = j.at("artifact_url").get<std::string>();
        m.artifact_sha256_hex = to_lower_ascii(j.at("artifact_sha256_hex").get<std::string>());
        m.artifact_size_bytes = j.at("artifact_size_bytes").get<uint64_t>();
        m.signature_hex = to_lower_ascii(j.at("signature_hex").get<std::string>());
        return ClientResult<UpdateManifest>::ok(std::move(m));
    } catch (const std::exception& ex) {
        return ClientResult<UpdateManifest>::error(
            ClientError::validation(std::string("Malformed update manifest: ") + ex.what()));
    }
}

UpdateVerifier::UpdateVerifier(std::vector<std::string> trusted_ed25519_pubkeys_hex, std::string current_version,
                               std::string current_platform)
    : current_version_(std::move(current_version)), current_platform_(std::move(current_platform)) {
    for (const auto& hex_key : trusted_ed25519_pubkeys_hex) {
        std::vector<uint8_t> raw;
        if (hex_to_bytes(hex_key, raw) && raw.size() == 32) {
            trusted_pubkeys_.push_back(std::move(raw));
        }
    }
}

std::string UpdateVerifier::current_host_platform() {
#if defined(__APPLE__)
#if defined(__aarch64__) || defined(_M_ARM64)
    return "macos-arm64";
#else
    return "macos-x64";
#endif
#elif defined(_WIN32)
    return "windows-x64";
#else
#if defined(__aarch64__)
    return "linux-arm64";
#else
    return "linux-x64";
#endif
#endif
}

bool UpdateVerifier::verify_ed25519_signature(std::string_view message, std::string_view signature_hex) const {
    std::vector<uint8_t> sig_bytes;
    if (!hex_to_bytes(signature_hex, sig_bytes) || sig_bytes.size() != 64) {
        return false;
    }
    if (trusted_pubkeys_.empty()) {
        return false;
    }

    for (const auto& pub : trusted_pubkeys_) {
        EVP_PKEY* pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pub.data(), pub.size());
        if (pkey == nullptr) {
            continue;
        }
        EVP_MD_CTX* md_ctx = EVP_MD_CTX_new();
        bool verified = false;
        if (md_ctx != nullptr) {
            if (EVP_DigestVerifyInit(md_ctx, nullptr, nullptr, nullptr, pkey) == 1) {
                verified =
                    EVP_DigestVerify(md_ctx, sig_bytes.data(), sig_bytes.size(),
                                     reinterpret_cast<const unsigned char*>(message.data()), message.size()) == 1;
            }
            EVP_MD_CTX_free(md_ctx);
        }
        EVP_PKEY_free(pkey);
        if (verified) {
            return true;
        }
    }
    return false;
}

UpdateVerificationOutcome UpdateVerifier::verify_manifest(const UpdateManifest& manifest, int64_t now_unix_sec) const {
    // 1. Cryptographic Ed25519 signature verification over canonical manifest payload
    const std::string canonical = manifest.canonical_payload();
    if (!verify_ed25519_signature(canonical, manifest.signature_hex)) {
        return UpdateVerificationOutcome{.valid = false,
                                         .reason = UpdateRejectionReason::InvalidSignature,
                                         .message =
                                             "Ed25519 signature verification failed against pinned release root keys"};
    }

    // 2. Anti-freeze expiration window enforcement
    if (manifest.expires_at_unix_sec <= manifest.published_at_unix_sec || now_unix_sec > manifest.expires_at_unix_sec) {
        return UpdateVerificationOutcome{.valid = false,
                                         .reason = UpdateRejectionReason::ExpiredManifest,
                                         .message = "Update manifest has expired (anti-freeze protection)"};
    }

    // 3. Anti-downgrade monotonic SemVer enforcement
    const auto current_sv = SemVer::parse(current_version_);
    const auto target_sv = SemVer::parse(manifest.version);
    if (!current_sv.has_value() || !target_sv.has_value()) {
        return UpdateVerificationOutcome{.valid = false,
                                         .reason = UpdateRejectionReason::InvalidManifestFormat,
                                         .message = "Invalid SemVer format in current or manifest version"};
    }
    if (*target_sv <= *current_sv) {
        return UpdateVerificationOutcome{
            .valid = false,
            .reason = UpdateRejectionReason::DowngradeOrSameVersion,
            .message = "Manifest version is older than or equal to installed version (anti-downgrade protection)"};
    }

    // 4. Platform match and HTTPS-only artifact transport
    if (manifest.platform != current_platform_) {
        return UpdateVerificationOutcome{.valid = false,
                                         .reason = UpdateRejectionReason::PlatformMismatch,
                                         .message = "Manifest target platform does not match current host platform"};
    }
    if (!manifest.artifact_url.starts_with("https://")) {
        return UpdateVerificationOutcome{.valid = false,
                                         .reason = UpdateRejectionReason::InsecureDownloadUrl,
                                         .message = "Artifact download URL must strictly use HTTPS"};
    }

    // 5. Sanity check expected SHA-256 hex and non-zero artifact size
    std::vector<uint8_t> hash_bytes;
    if (!hex_to_bytes(manifest.artifact_sha256_hex, hash_bytes) || hash_bytes.size() != 32 ||
        manifest.artifact_size_bytes == 0) {
        return UpdateVerificationOutcome{.valid = false,
                                         .reason = UpdateRejectionReason::InvalidManifestFormat,
                                         .message = "Invalid artifact SHA-256 digest or zero artifact size"};
    }

    return UpdateVerificationOutcome{
        .valid = true, .reason = UpdateRejectionReason::None, .message = "Manifest verified"};
}

UpdateVerificationOutcome UpdateVerifier::verify_artifact_file(const UpdateManifest& manifest,
                                                               const std::filesystem::path& artifact_path) const {
    std::error_code ec;
    if (!std::filesystem::exists(artifact_path, ec) || !std::filesystem::is_regular_file(artifact_path, ec)) {
        return UpdateVerificationOutcome{.valid = false,
                                         .reason = UpdateRejectionReason::ArtifactReadError,
                                         .message = "Downloaded update artifact does not exist or is unreadable"};
    }

    const uint64_t actual_size = std::filesystem::file_size(artifact_path, ec);
    if (ec || actual_size != manifest.artifact_size_bytes) {
        return UpdateVerificationOutcome{.valid = false,
                                         .reason = UpdateRejectionReason::ArtifactSizeMismatch,
                                         .message = "Downloaded artifact size does not match signed manifest"};
    }

    std::ifstream file(artifact_path, std::ios::binary);
    if (!file.is_open()) {
        return UpdateVerificationOutcome{.valid = false,
                                         .reason = UpdateRejectionReason::ArtifactReadError,
                                         .message = "Failed to open downloaded artifact for SHA-256 verification"};
    }

    EVP_MD_CTX* md_ctx = EVP_MD_CTX_new();
    if (md_ctx == nullptr || EVP_DigestInit_ex(md_ctx, EVP_sha256(), nullptr) != 1) {
        if (md_ctx != nullptr) {
            EVP_MD_CTX_free(md_ctx);
        }
        return UpdateVerificationOutcome{.valid = false,
                                         .reason = UpdateRejectionReason::ArtifactReadError,
                                         .message = "Failed to initialize OpenSSL SHA-256 context"};
    }

    std::array<char, 65536> buf{};
    while (file.good()) {
        file.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        const auto n = file.gcount();
        if (n > 0) {
            EVP_DigestUpdate(md_ctx, buf.data(), static_cast<size_t>(n));
        }
    }

    std::array<uint8_t, 32> digest{};
    unsigned int digest_len = 0;
    EVP_DigestFinal_ex(md_ctx, digest.data(), &digest_len);
    EVP_MD_CTX_free(md_ctx);

    const std::string computed_hex = bytes_to_hex(digest.data(), digest.size());
    const std::string expected_hex = to_lower_ascii(manifest.artifact_sha256_hex);

    if (expected_hex.size() != computed_hex.size() ||
        CRYPTO_memcmp(computed_hex.data(), expected_hex.data(), computed_hex.size()) != 0) {
        return UpdateVerificationOutcome{.valid = false,
                                         .reason = UpdateRejectionReason::ArtifactHashMismatch,
                                         .message = "Downloaded artifact SHA-256 mismatch against signed manifest"};
    }

    return UpdateVerificationOutcome{
        .valid = true, .reason = UpdateRejectionReason::None, .message = "Artifact SHA-256 and size verified"};
}

} // namespace securecloud::client::application::managers
