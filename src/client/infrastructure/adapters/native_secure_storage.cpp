#include "infrastructure/adapters/native_secure_storage.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#if defined(__APPLE__)
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#elif defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
// clang-format off
#include <windows.h>
#include <wincrypt.h>
#include <dpapi.h>
// clang-format on
#else
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace securecloud::client::infrastructure::adapters {

using application::ClientError;
using application::ClientResult;
using securecloud::common::configuration::SecretString;

namespace {

[[maybe_unused]] std::string hex_encode(std::string_view input) {
    static constexpr char k_hex[] = "0123456789abcdef";
    std::string out;
    out.reserve(input.size() * 2);
    for (char ch : input) {
        const auto c = static_cast<unsigned char>(ch);
        out.push_back(k_hex[(c >> 4U) & 0x0FU]);
        out.push_back(k_hex[c & 0x0FU]);
    }
    return out;
}

[[maybe_unused]] bool hex_decode(std::string_view hex, std::string& out) {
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
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    return true;
}

[[maybe_unused]] void secure_erase_file(const std::filesystem::path& path) {
    std::error_code ec;
    const auto sz = std::filesystem::file_size(path, ec);
    if (!ec && sz > 0 && sz <= (16ULL * 1024ULL * 1024ULL)) {
        std::fstream f(path, std::ios::binary | std::ios::in | std::ios::out);
        if (f.is_open()) {
            std::vector<char> zeros(static_cast<size_t>(sz), '\0');
            f.seekp(0);
            f.write(zeros.data(), static_cast<std::streamsize>(zeros.size()));
            f.flush();
            f.close();
        }
    }
    std::filesystem::remove(path, ec);
}

#if defined(__APPLE__)
CFStringRef make_cf_string(std::string_view sv) {
    return CFStringCreateWithBytes(kCFAllocatorDefault, reinterpret_cast<const UInt8*>(sv.data()),
                                   static_cast<CFIndex>(sv.size()), kCFStringEncodingUTF8, false);
}

std::string cf_string_to_std(CFStringRef cf) {
    if (cf == nullptr) {
        return {};
    }
    const CFIndex len = CFStringGetLength(cf);
    const CFIndex max_size = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
    std::string buf(static_cast<size_t>(max_size), '\0');
    if (!CFStringGetCString(cf, buf.data(), max_size, kCFStringEncodingUTF8)) {
        return {};
    }
    buf.resize(std::strlen(buf.c_str()));
    return buf;
}
#elif !defined(_WIN32)
std::filesystem::path default_linux_store_dir(const std::string& service_id) {
    if (const char* xdg = std::getenv("XDG_DATA_HOME"); xdg != nullptr && *xdg != '\0') {
        return std::filesystem::path(xdg) / "securecloud" / "keystore" / service_id;
    }
    if (const char* home = std::getenv("HOME"); home != nullptr && *home != '\0') {
        return std::filesystem::path(home) / ".local" / "share" / "securecloud" / "keystore" / service_id;
    }
    return std::filesystem::temp_directory_path() / "securecloud_keystore" / service_id;
}

std::array<uint8_t, 32> derive_linux_store_key(const std::string& service_id) {
    std::string material = "securecloud-linux-keystore-v1|" + service_id + "|" + std::to_string(::getuid()) + "|";
    std::ifstream mid("/etc/machine-id");
    if (mid.is_open()) {
        std::string line;
        std::getline(mid, line);
        material += line;
    } else {
        char host[256]{};
        if (::gethostname(host, sizeof(host) - 1) == 0) {
            material += host;
        }
    }
    std::array<uint8_t, 32> key{};
    SHA256(reinterpret_cast<const unsigned char*>(material.data()), material.size(), key.data());
    OPENSSL_cleanse(material.data(), material.size());
    return key;
}
#else
std::filesystem::path default_windows_store_dir(const std::string& service_id) {
    if (const char* local_app_data = std::getenv("LOCALAPPDATA");
        local_app_data != nullptr && *local_app_data != '\0') {
        return std::filesystem::path(local_app_data) / "SecureCloud" / "keystore" / service_id;
    }
    return std::filesystem::temp_directory_path() / "SecureCloud" / "keystore" / service_id;
}
#endif

} // namespace

NativeSecureStorage::NativeSecureStorage(std::string service_id, std::filesystem::path storage_dir_override)
    : service_id_(service_id.empty() ? std::string("org.securecloud.client") : std::move(service_id)),
      storage_dir_(std::move(storage_dir_override)) {
#if !defined(__APPLE__)
    if (storage_dir_.empty()) {
#if defined(_WIN32)
        storage_dir_ = default_windows_store_dir(service_id_);
#else
        storage_dir_ = default_linux_store_dir(service_id_);
#endif
    }
    std::error_code ec;
    std::filesystem::create_directories(storage_dir_, ec);
#if !defined(_WIN32)
    ::chmod(storage_dir_.c_str(), 0700);
#endif
#endif
}

std::string_view NativeSecureStorage::backend_name() noexcept {
#if defined(__APPLE__)
    return "macOS Keychain Services (Security.framework)";
#elif defined(_WIN32)
    return "Windows DPAPI (CryptProtectData)";
#else
    return "Linux AES-256-GCM Encrypted Keystore (0600)";
#endif
}

ClientResult<void> NativeSecureStorage::store_secret(std::string_view key_id, const SecretString& secret) {
    if (key_id.empty()) {
        return ClientResult<void>::error(ClientError::validation("Secret key_id cannot be empty"));
    }

    std::lock_guard<std::mutex> lock(mutex_);
    const std::string_view raw = secret.expose_unredacted_secret();

#if defined(__APPLE__)
    CFStringRef cf_service = make_cf_string(service_id_);
    CFStringRef cf_account = make_cf_string(key_id);
    CFDataRef cf_data =
        CFDataCreate(kCFAllocatorDefault, reinterpret_cast<const UInt8*>(raw.data()), static_cast<CFIndex>(raw.size()));

    CFMutableDictionaryRef query = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
                                                             &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, cf_service);
    CFDictionarySetValue(query, kSecAttrAccount, cf_account);
    CFDictionarySetValue(query, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
    CFDictionarySetValue(query, kSecValueData, cf_data);

    OSStatus status = SecItemAdd(query, nullptr);
    if (status == errSecDuplicateItem) {
        CFMutableDictionaryRef match_query = CFDictionaryCreateMutable(
            kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFDictionarySetValue(match_query, kSecClass, kSecClassGenericPassword);
        CFDictionarySetValue(match_query, kSecAttrService, cf_service);
        CFDictionarySetValue(match_query, kSecAttrAccount, cf_account);

        CFMutableDictionaryRef update_attrs = CFDictionaryCreateMutable(
            kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
        CFDictionarySetValue(update_attrs, kSecValueData, cf_data);

        status = SecItemUpdate(match_query, update_attrs);
        CFRelease(update_attrs);
        CFRelease(match_query);
    }

    CFRelease(query);
    CFRelease(cf_data);
    CFRelease(cf_account);
    CFRelease(cf_service);

    if (status != errSecSuccess) {
        return ClientResult<void>::error(ClientError::storage(
            "macOS Keychain store failed (OSStatus=" + std::to_string(static_cast<int>(status)) + ")"));
    }
    return ClientResult<void>::ok();

#elif defined(_WIN32)
    std::error_code ec;
    std::filesystem::create_directories(storage_dir_, ec);

    DATA_BLOB in_blob{};
    in_blob.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(raw.data()));
    in_blob.cbData = static_cast<DWORD>(raw.size());
    DATA_BLOB out_blob{};

    if (!CryptProtectData(&in_blob, L"SecureCloudSecret", nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                          &out_blob)) {
        return ClientResult<void>::error(ClientError::storage("Windows DPAPI CryptProtectData failed"));
    }

    const auto target = storage_dir_ / (hex_encode(key_id) + ".dpapi");
    std::ofstream out(target, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        LocalFree(out_blob.pbData);
        return ClientResult<void>::error(ClientError::storage("Failed to open DPAPI secret file for writing"));
    }
    out.write(reinterpret_cast<const char*>(out_blob.pbData), static_cast<std::streamsize>(out_blob.cbData));
    out.flush();
    out.close();
    LocalFree(out_blob.pbData);

    if (!out) {
        return ClientResult<void>::error(ClientError::storage("Failed to flush DPAPI secret file"));
    }
    return ClientResult<void>::ok();

#else
    std::error_code ec;
    std::filesystem::create_directories(storage_dir_, ec);
    ::chmod(storage_dir_.c_str(), 0700);

    auto key = derive_linux_store_key(service_id_);
    std::array<uint8_t, 12> iv{};
    if (RAND_bytes(iv.data(), static_cast<int>(iv.size())) != 1) {
        OPENSSL_cleanse(key.data(), key.size());
        return ClientResult<void>::error(ClientError::crypto("Failed to generate CSPRNG IV for keystore"));
    }

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        OPENSSL_cleanse(key.data(), key.size());
        return ClientResult<void>::error(ClientError::crypto("Failed to allocate EVP_CIPHER_CTX"));
    }

    std::vector<uint8_t> ciphertext(raw.size() + 16);
    std::array<uint8_t, 16> tag{};
    int len = 0;
    int total_len = 0;
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key.data(), iv.data()) == 1 &&
              EVP_EncryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(key_id.data()),
                                static_cast<int>(key_id.size())) == 1 &&
              EVP_EncryptUpdate(ctx, ciphertext.data(), &len, reinterpret_cast<const unsigned char*>(raw.data()),
                                static_cast<int>(raw.size())) == 1;
    total_len = len;
    if (ok) {
        ok = EVP_EncryptFinal_ex(ctx, ciphertext.data() + total_len, &len) == 1;
        total_len += len;
    }
    if (ok) {
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, static_cast<int>(tag.size()), tag.data()) == 1;
    }
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(key.data(), key.size());

    if (!ok) {
        return ClientResult<void>::error(ClientError::crypto("AES-256-GCM encryption failed for Linux keystore"));
    }
    ciphertext.resize(static_cast<size_t>(total_len));

    const auto target = storage_dir_ / (hex_encode(key_id) + ".scsec");
    std::ofstream out(target, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
        return ClientResult<void>::error(ClientError::storage("Failed to open Linux keystore file for writing"));
    }
    out.write(reinterpret_cast<const char*>(iv.data()), static_cast<std::streamsize>(iv.size()));
    out.write(reinterpret_cast<const char*>(tag.data()), static_cast<std::streamsize>(tag.size()));
    if (!ciphertext.empty()) {
        out.write(reinterpret_cast<const char*>(ciphertext.data()), static_cast<std::streamsize>(ciphertext.size()));
    }
    out.flush();
    out.close();
    ::chmod(target.c_str(), 0600);
    return ClientResult<void>::ok();
#endif
}

ClientResult<SecretString> NativeSecureStorage::get_secret(std::string_view key_id) {
    if (key_id.empty()) {
        return ClientResult<SecretString>::error(ClientError::validation("Secret key_id cannot be empty"));
    }

    std::lock_guard<std::mutex> lock(mutex_);

#if defined(__APPLE__)
    CFStringRef cf_service = make_cf_string(service_id_);
    CFStringRef cf_account = make_cf_string(key_id);

    CFMutableDictionaryRef query = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
                                                             &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, cf_service);
    CFDictionarySetValue(query, kSecAttrAccount, cf_account);
    CFDictionarySetValue(query, kSecReturnData, kCFBooleanTrue);
    CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitOne);

    CFTypeRef result = nullptr;
    const OSStatus status = SecItemCopyMatching(query, &result);
    CFRelease(query);
    CFRelease(cf_account);
    CFRelease(cf_service);

    if (status == errSecItemNotFound) {
        return ClientResult<SecretString>::error(ClientError::storage("Secret not found"));
    }
    if (status != errSecSuccess || result == nullptr) {
        return ClientResult<SecretString>::error(ClientError::storage(
            "macOS Keychain lookup failed (OSStatus=" + std::to_string(static_cast<int>(status)) + ")"));
    }

    auto* data = static_cast<CFDataRef>(result);
    const auto* ptr = reinterpret_cast<const char*>(CFDataGetBytePtr(data));
    const auto len = static_cast<size_t>(CFDataGetLength(data));
    std::string plain(ptr, len);
    CFRelease(result);

    SecretString secret(plain);
    OPENSSL_cleanse(plain.data(), plain.size());
    return ClientResult<SecretString>::ok(std::move(secret));

#elif defined(_WIN32)
    const auto target = storage_dir_ / (hex_encode(key_id) + ".dpapi");
    std::ifstream in(target, std::ios::binary);
    if (!in.is_open()) {
        return ClientResult<SecretString>::error(ClientError::storage("Secret not found"));
    }
    std::vector<BYTE> enc((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();

    DATA_BLOB in_blob{};
    in_blob.pbData = enc.data();
    in_blob.cbData = static_cast<DWORD>(enc.size());
    DATA_BLOB out_blob{};

    if (!CryptUnprotectData(&in_blob, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        return ClientResult<SecretString>::error(ClientError::crypto("Windows DPAPI CryptUnprotectData failed"));
    }

    std::string plain(reinterpret_cast<const char*>(out_blob.pbData), static_cast<size_t>(out_blob.cbData));
    OPENSSL_cleanse(out_blob.pbData, static_cast<size_t>(out_blob.cbData));
    LocalFree(out_blob.pbData);

    SecretString secret(plain);
    OPENSSL_cleanse(plain.data(), plain.size());
    return ClientResult<SecretString>::ok(std::move(secret));

#else
    const auto target = storage_dir_ / (hex_encode(key_id) + ".scsec");
    std::ifstream in(target, std::ios::binary);
    if (!in.is_open()) {
        return ClientResult<SecretString>::error(ClientError::storage("Secret not found"));
    }
    std::vector<uint8_t> blob((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();
    if (blob.size() < 28) {
        return ClientResult<SecretString>::error(ClientError::crypto("Corrupted Linux keystore record"));
    }

    auto key = derive_linux_store_key(service_id_);
    const uint8_t* iv = blob.data();
    const uint8_t* tag = blob.data() + 12;
    const uint8_t* ct = blob.data() + 28;
    const size_t ct_len = blob.size() - 28;

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (ctx == nullptr) {
        OPENSSL_cleanse(key.data(), key.size());
        return ClientResult<SecretString>::error(ClientError::crypto("Failed to allocate EVP_CIPHER_CTX"));
    }

    std::string plain(ct_len, '\0');
    int len = 0;
    int total_len = 0;
    bool ok =
        EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key.data(), iv) == 1 &&
        EVP_DecryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(key_id.data()),
                          static_cast<int>(key_id.size())) == 1 &&
        EVP_DecryptUpdate(ctx, reinterpret_cast<unsigned char*>(plain.data()), &len, ct, static_cast<int>(ct_len)) == 1;
    total_len = len;
    if (ok) {
        ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<uint8_t*>(tag)) == 1 &&
             EVP_DecryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(plain.data()) + total_len, &len) == 1;
        total_len += len;
    }
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(key.data(), key.size());

    if (!ok) {
        OPENSSL_cleanse(plain.data(), plain.size());
        return ClientResult<SecretString>::error(
            ClientError::crypto("AES-256-GCM authentication failed for Linux keystore"));
    }
    plain.resize(static_cast<size_t>(total_len));

    SecretString secret(plain);
    OPENSSL_cleanse(plain.data(), plain.size());
    return ClientResult<SecretString>::ok(std::move(secret));
#endif
}

ClientResult<void> NativeSecureStorage::delete_secret(std::string_view key_id) {
    if (key_id.empty()) {
        return ClientResult<void>::error(ClientError::validation("Secret key_id cannot be empty"));
    }

    std::lock_guard<std::mutex> lock(mutex_);

#if defined(__APPLE__)
    CFStringRef cf_service = make_cf_string(service_id_);
    CFStringRef cf_account = make_cf_string(key_id);

    CFMutableDictionaryRef query = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
                                                             &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, cf_service);
    CFDictionarySetValue(query, kSecAttrAccount, cf_account);

    const OSStatus status = SecItemDelete(query);
    CFRelease(query);
    CFRelease(cf_account);
    CFRelease(cf_service);

    if (status != errSecSuccess && status != errSecItemNotFound) {
        return ClientResult<void>::error(ClientError::storage(
            "macOS Keychain delete failed (OSStatus=" + std::to_string(static_cast<int>(status)) + ")"));
    }
    return ClientResult<void>::ok();
#elif defined(_WIN32)
    secure_erase_file(storage_dir_ / (hex_encode(key_id) + ".dpapi"));
    return ClientResult<void>::ok();
#else
    secure_erase_file(storage_dir_ / (hex_encode(key_id) + ".scsec"));
    return ClientResult<void>::ok();
#endif
}

ClientResult<bool> NativeSecureStorage::has_secret(std::string_view key_id) {
    const auto res = get_secret(key_id);
    if (res.is_ok()) {
        return ClientResult<bool>::ok(true);
    }
    if (res.error().user_message() == "Secret not found") {
        return ClientResult<bool>::ok(false);
    }
    return ClientResult<bool>::error(res.error());
}

ClientResult<std::vector<std::string>> NativeSecureStorage::list_secret_keys() {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<std::string> keys;

#if defined(__APPLE__)
    CFStringRef cf_service = make_cf_string(service_id_);
    CFMutableDictionaryRef query = CFDictionaryCreateMutable(kCFAllocatorDefault, 0, &kCFTypeDictionaryKeyCallBacks,
                                                             &kCFTypeDictionaryValueCallBacks);
    CFDictionarySetValue(query, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(query, kSecAttrService, cf_service);
    CFDictionarySetValue(query, kSecReturnAttributes, kCFBooleanTrue);
    CFDictionarySetValue(query, kSecMatchLimit, kSecMatchLimitAll);

    CFTypeRef result = nullptr;
    const OSStatus status = SecItemCopyMatching(query, &result);
    CFRelease(query);
    CFRelease(cf_service);

    if (status == errSecItemNotFound) {
        return ClientResult<std::vector<std::string>>::ok(std::move(keys));
    }
    if (status != errSecSuccess || result == nullptr) {
        return ClientResult<std::vector<std::string>>::error(ClientError::storage(
            "macOS Keychain list failed (OSStatus=" + std::to_string(static_cast<int>(status)) + ")"));
    }

    if (CFGetTypeID(result) == CFArrayGetTypeID()) {
        auto* arr = static_cast<CFArrayRef>(result);
        const CFIndex count = CFArrayGetCount(arr);
        for (CFIndex i = 0; i < count; ++i) {
            auto* dict = static_cast<CFDictionaryRef>(CFArrayGetValueAtIndex(arr, i));
            auto* acct = static_cast<CFStringRef>(CFDictionaryGetValue(dict, kSecAttrAccount));
            if (acct != nullptr) {
                keys.push_back(cf_string_to_std(acct));
            }
        }
    }
    CFRelease(result);
    std::sort(keys.begin(), keys.end());
    return ClientResult<std::vector<std::string>>::ok(std::move(keys));
#else
    std::error_code ec;
    if (!std::filesystem::exists(storage_dir_, ec)) {
        return ClientResult<std::vector<std::string>>::ok(std::move(keys));
    }
#if defined(_WIN32)
    constexpr std::string_view k_ext = ".dpapi";
#else
    constexpr std::string_view k_ext = ".scsec";
#endif
    for (const auto& entry : std::filesystem::directory_iterator(storage_dir_, ec)) {
        if (!entry.is_regular_file()) {
            continue;
        }
        const auto ext = entry.path().extension().string();
        if (ext == k_ext) {
            std::string decoded;
            if (hex_decode(entry.path().stem().string(), decoded)) {
                keys.push_back(std::move(decoded));
            }
        }
    }
    std::sort(keys.begin(), keys.end());
    return ClientResult<std::vector<std::string>>::ok(std::move(keys));
#endif
}

ClientResult<std::size_t> NativeSecureStorage::purge_all_secrets() {
    const auto listed = list_secret_keys();
    if (listed.is_error()) {
        return ClientResult<std::size_t>::error(listed.error());
    }
    const auto& keys = listed.value();
    std::size_t removed = 0;
    for (const auto& k : keys) {
        const auto del = delete_secret(k);
        if (del.is_ok()) {
            ++removed;
        }
    }
    return ClientResult<std::size_t>::ok(removed);
}

} // namespace securecloud::client::infrastructure::adapters
