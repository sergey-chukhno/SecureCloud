#pragma once

#include "application/interfaces/i_secure_storage.hpp"

#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace securecloud::client::infrastructure::adapters {

/**
 * @brief Cross-platform native OS secure storage implementing ISecureStorage.
 *
 * - macOS:   Security.framework Keychain Services (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly)
 * - Windows: Win32 DPAPI (CryptProtectData / CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN)
 * - Linux:   OpenSSL 3.x AES-256-GCM machine/user-bound encrypted keystore (0700 dir / 0600 files)
 */
class NativeSecureStorage final : public application::interfaces::ISecureStorage {
  public:
    explicit NativeSecureStorage(std::string service_id = "org.securecloud.client",
                                 std::filesystem::path storage_dir_override = {});
    ~NativeSecureStorage() override = default;

    NativeSecureStorage(const NativeSecureStorage&) = delete;
    NativeSecureStorage& operator=(const NativeSecureStorage&) = delete;

    application::ClientResult<void>
    store_secret(std::string_view key_id, const securecloud::common::configuration::SecretString& secret) override;

    application::ClientResult<securecloud::common::configuration::SecretString>
    get_secret(std::string_view key_id) override;

    application::ClientResult<void> delete_secret(std::string_view key_id) override;

    application::ClientResult<bool> has_secret(std::string_view key_id) override;

    application::ClientResult<std::vector<std::string>> list_secret_keys() override;

    application::ClientResult<std::size_t> purge_all_secrets() override;

    [[nodiscard]] const std::string& service_id() const noexcept { return service_id_; }
    [[nodiscard]] static std::string_view backend_name() noexcept;

  private:
    std::string service_id_;
    std::filesystem::path storage_dir_;
    mutable std::mutex mutex_;
};

} // namespace securecloud::client::infrastructure::adapters
