#include "application/managers/update_verifier.hpp"
#include "infrastructure/adapters/native_secure_storage.hpp"
#include "securecloud/configuration/secret_string.hpp"

#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <openssl/evp.h>
#include <string>
#include <vector>

namespace securecloud::client::test {
namespace {

using application::managers::SemVer;
using application::managers::UpdateManifest;
using application::managers::UpdateRejectionReason;
using application::managers::UpdateVerifier;
using common::configuration::SecretString;
using infrastructure::adapters::NativeSecureStorage;

std::string to_hex(const uint8_t* data, size_t len) {
    static constexpr char k_hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(k_hex[(data[i] >> 4U) & 0x0FU]);
        out.push_back(k_hex[data[i] & 0x0FU]);
    }
    return out;
}

struct Ed25519TestKeypair {
    EVP_PKEY* pkey{nullptr};
    std::string pubkey_hex;

    Ed25519TestKeypair() {
        EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
        if (kctx != nullptr && EVP_PKEY_keygen_init(kctx) == 1) {
            EVP_PKEY_keygen(kctx, &pkey);
        }
        if (kctx != nullptr) {
            EVP_PKEY_CTX_free(kctx);
        }
        if (pkey != nullptr) {
            std::array<uint8_t, 32> raw_pub{};
            size_t len = raw_pub.size();
            EVP_PKEY_get_raw_public_key(pkey, raw_pub.data(), &len);
            pubkey_hex = to_hex(raw_pub.data(), len);
        }
    }

    ~Ed25519TestKeypair() {
        if (pkey != nullptr) {
            EVP_PKEY_free(pkey);
        }
    }

    [[nodiscard]] std::string sign_hex(std::string_view message) const {
        EVP_MD_CTX* md_ctx = EVP_MD_CTX_new();
        std::array<uint8_t, 64> sig{};
        size_t sig_len = sig.size();
        if (md_ctx != nullptr && EVP_DigestSignInit(md_ctx, nullptr, nullptr, nullptr, pkey) == 1) {
            EVP_DigestSign(md_ctx, sig.data(), &sig_len, reinterpret_cast<const unsigned char*>(message.data()),
                           message.size());
        }
        if (md_ctx != nullptr) {
            EVP_MD_CTX_free(md_ctx);
        }
        return to_hex(sig.data(), sig_len);
    }
};

std::string sha256_string_hex(std::string_view data) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    std::array<uint8_t, 32> digest{};
    unsigned int len = 0;
    EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr);
    EVP_DigestUpdate(ctx, data.data(), data.size());
    EVP_DigestFinal_ex(ctx, digest.data(), &len);
    EVP_MD_CTX_free(ctx);
    return to_hex(digest.data(), digest.size());
}

TEST(NativeSecureStorageTest, RoundTripStoreUpdateListDeleteAndPanicPurge) {
    const auto suffix = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    const std::string test_service = "org.securecloud.client.test." + suffix;
    const auto temp_dir = std::filesystem::temp_directory_path() / ("sc_native_keystore_" + suffix);

    struct Cleanup {
        std::filesystem::path dir;
        ~Cleanup() {
            std::error_code ec;
            std::filesystem::remove_all(dir, ec);
        }
    } cleanup{temp_dir};

    NativeSecureStorage storage(test_service, temp_dir);
    EXPECT_FALSE(NativeSecureStorage::backend_name().empty());

    // Store & verify round-trip
    const auto store_res = storage.store_secret("vault_master_key", SecretString("super-secret-master-key-001"));
    if (store_res.is_error()) {
        // On headless CI macOS runners without an unlocked login keychain, SecItemAdd can return
        // errSecInteractionNotAllowed.
        GTEST_SKIP() << "OS Keychain unavailable in headless runner: " << store_res.error().user_message();
    }

    const auto has_res = storage.has_secret("vault_master_key");
    ASSERT_TRUE(has_res.is_ok());
    EXPECT_TRUE(has_res.value());

    const auto get_res = storage.get_secret("vault_master_key");
    ASSERT_TRUE(get_res.is_ok());
    EXPECT_EQ(get_res.value().expose_unredacted_secret(), "super-secret-master-key-001");

    // Overwrite existing secret (update path)
    ASSERT_TRUE(storage.store_secret("vault_master_key", SecretString("rotated-master-key-002")).is_ok());
    const auto rotated = storage.get_secret("vault_master_key");
    ASSERT_TRUE(rotated.is_ok());
    EXPECT_EQ(rotated.value().expose_unredacted_secret(), "rotated-master-key-002");

    // Store second secret and verify listing
    ASSERT_TRUE(storage.store_secret("session_refresh_token", SecretString("jwt-refresh-canary-999")).is_ok());
    const auto keys = storage.list_secret_keys();
    ASSERT_TRUE(keys.is_ok());
    EXPECT_EQ(keys.value().size(), 2U);

    // Delete single secret
    ASSERT_TRUE(storage.delete_secret("session_refresh_token").is_ok());
    const auto has_deleted = storage.has_secret("session_refresh_token");
    ASSERT_TRUE(has_deleted.is_ok());
    EXPECT_FALSE(has_deleted.value());

    // Emergency panic purge wipes all remaining secrets cleanly
    const auto purged = storage.purge_all_secrets();
    ASSERT_TRUE(purged.is_ok());
    EXPECT_EQ(purged.value(), 1U);

    const auto empty_keys = storage.list_secret_keys();
    ASSERT_TRUE(empty_keys.is_ok());
    EXPECT_TRUE(empty_keys.value().empty());
}

TEST(UpdateVerifierTest, VerifiesValidEd25519SignedManifestAndArtifactSha256) {
    Ed25519TestKeypair keypair;
    ASSERT_NE(keypair.pkey, nullptr);

    const auto suffix = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
    const auto artifact_path = std::filesystem::temp_directory_path() / ("sc_update_pkg_" + suffix + ".dmg");
    const std::string fake_binary = "SECURECLOUD-SIGNED-RELEASE-BINARY-PAYLOAD-V1.2.0";
    {
        std::ofstream out(artifact_path, std::ios::binary);
        out.write(fake_binary.data(), static_cast<std::streamsize>(fake_binary.size()));
    }
    struct FileCleanup {
        std::filesystem::path p;
        ~FileCleanup() {
            std::error_code ec;
            std::filesystem::remove(p, ec);
        }
    } cleanup{artifact_path};

    UpdateManifest manifest;
    manifest.version = "1.2.0";
    manifest.release_channel = "stable";
    manifest.platform = "macos-arm64";
    manifest.published_at_unix_sec = 1750000000;
    manifest.expires_at_unix_sec = 1752592000;
    manifest.artifact_url = "https://github.com/sergey-chukhno/SecureCloud/releases/download/v1.2.0/SecureCloud.dmg";
    manifest.artifact_sha256_hex = sha256_string_hex(fake_binary);
    manifest.artifact_size_bytes = fake_binary.size();
    manifest.signature_hex = keypair.sign_hex(manifest.canonical_payload());

    UpdateVerifier verifier({keypair.pubkey_hex}, "1.0.0", "macos-arm64");

    const auto m_res = verifier.verify_manifest(manifest, 1750001000);
    EXPECT_TRUE(m_res.valid) << m_res.message;
    EXPECT_EQ(m_res.reason, UpdateRejectionReason::None);

    const auto a_res = verifier.verify_artifact_file(manifest, artifact_path);
    EXPECT_TRUE(a_res.valid) << a_res.message;
    EXPECT_EQ(a_res.reason, UpdateRejectionReason::None);

    // 1-bit artifact tamper must fail closed with ArtifactHashMismatch
    {
        std::string tampered = fake_binary;
        tampered[0] ^= 0x01;
        std::ofstream out(artifact_path, std::ios::binary | std::ios::trunc);
        out.write(tampered.data(), static_cast<std::streamsize>(tampered.size()));
    }
    const auto tamper_res = verifier.verify_artifact_file(manifest, artifact_path);
    EXPECT_FALSE(tamper_res.valid);
    EXPECT_EQ(tamper_res.reason, UpdateRejectionReason::ArtifactHashMismatch);
}

TEST(UpdateVerifierTest, RejectsTamperedManifestWrongKeyExpiredFreezeDowngradeAndInsecureUrl) {
    Ed25519TestKeypair trusted_key;
    Ed25519TestKeypair attacker_key;
    UpdateVerifier verifier({trusted_key.pubkey_hex}, "1.1.0", "windows-x64");

    auto make_signed = [&](const Ed25519TestKeypair& kp, std::string ver, int64_t exp, std::string url) {
        UpdateManifest m;
        m.version = std::move(ver);
        m.release_channel = "stable";
        m.platform = "windows-x64";
        m.published_at_unix_sec = 1750000000;
        m.expires_at_unix_sec = exp;
        m.artifact_url = std::move(url);
        m.artifact_sha256_hex = std::string(64, 'a');
        m.artifact_size_bytes = 4096;
        m.signature_hex = kp.sign_hex(m.canonical_payload());
        return m;
    };

    // 1. 1-bit manifest tamper -> InvalidSignature
    {
        auto m = make_signed(trusted_key, "1.2.0", 1752592000, "https://example.com/app.exe");
        m.artifact_size_bytes = 4097;
        const auto res = verifier.verify_manifest(m, 1750001000);
        EXPECT_FALSE(res.valid);
        EXPECT_EQ(res.reason, UpdateRejectionReason::InvalidSignature);
    }

    // 2. Signed by untrusted attacker key -> InvalidSignature
    {
        auto m = make_signed(attacker_key, "1.2.0", 1752592000, "https://example.com/app.exe");
        const auto res = verifier.verify_manifest(m, 1750001000);
        EXPECT_FALSE(res.valid);
        EXPECT_EQ(res.reason, UpdateRejectionReason::InvalidSignature);
    }

    // 3. Expired manifest (freeze attack) -> ExpiredManifest
    {
        auto m = make_signed(trusted_key, "1.2.0", 1750000500, "https://example.com/app.exe");
        const auto res = verifier.verify_manifest(m, 1750001000);
        EXPECT_FALSE(res.valid);
        EXPECT_EQ(res.reason, UpdateRejectionReason::ExpiredManifest);
    }

    // 4. Downgrade attack (1.0.9 < 1.1.0) -> DowngradeOrSameVersion
    {
        auto m = make_signed(trusted_key, "1.0.9", 1752592000, "https://example.com/app.exe");
        const auto res = verifier.verify_manifest(m, 1750001000);
        EXPECT_FALSE(res.valid);
        EXPECT_EQ(res.reason, UpdateRejectionReason::DowngradeOrSameVersion);
    }

    // 5. Insecure HTTP download URL -> InsecureDownloadUrl
    {
        auto m = make_signed(trusted_key, "1.2.0", 1752592000, "http://evil.example.com/app.exe");
        const auto res = verifier.verify_manifest(m, 1750001000);
        EXPECT_FALSE(res.valid);
        EXPECT_EQ(res.reason, UpdateRejectionReason::InsecureDownloadUrl);
    }
}

} // namespace
} // namespace securecloud::client::test
