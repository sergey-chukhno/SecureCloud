# Walkthrough: `CLIENT-016` — Native OS Keychain, Multi-Platform Installers & Ed25519 TUF Auto-Update

**Branch:** `feature/client-016-keychain-installers-tuf-update`
**Scope:** Native OS Keychain (`NativeSecureStorage`), zero-trust Ed25519 TUF update verifier (`UpdateVerifier`), multi-platform `CPack` + platform packaging scripts, and automated GitHub Release workflow (`.github/workflows/release.yml`).

---

## 1. Native OS Keychain (`NativeSecureStorage`)
Implements `ISecureStorage` across all three desktop operating systems (`src/client/infrastructure/adapters/native_secure_storage.{hpp,cpp}`):

| OS | Backend | Security Properties |
|---|---|---|
| **macOS** | `Security.framework` Keychain Services | `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` (non-iCloud-syncing), scoped by `kSecAttrService`, `OPENSSL_cleanse` on temporary buffers |
| **Windows** | Win32 DPAPI (`CryptProtectData` / `CryptUnprotectData`) | `CRYPTPROTECT_UI_FORBIDDEN`, per-user DPAPI encrypted `.dpapi` blobs in `%LOCALAPPDATA%\SecureCloud\keystore`, overwrite-before-unlink on delete/purge |
| **Linux** | OpenSSL 3.x AES-256-GCM Keystore | Machine + UID bound 256-bit key, `12 B` CSPRNG IV + `16 B` GCM tag + `key_id` AAD, `0700` dir / `0600` file permissions, zero D-Bus daemon requirement |

- **Opt-In Runtime Flag:** `SECURECLOUD_USE_NATIVE_KEYCHAIN=1` (via `ClientConfig::use_native_keychain` and `ClientBootstrap`), keeping unit tests isolated in `MemorySecureStorage` while production installs persist keys natively.
- **Emergency Panic Wipe:** `purge_all_secrets()` enumerates and removes every key under SecureCloud's service namespace (overwriting and unlinking encrypted keystore files on Windows/Linux).
- **Verified Live on macOS:** `NativeSecureStorageTest.RoundTripStoreUpdateListDeleteAndPanicPurge` — **PASS (83 ms)** against real macOS Keychain Services (`store -> has -> get -> rotate -> list -> delete -> purge_all_secrets`).

---

## 2. Ed25519 TUF-Style Auto-Update Verifier (`UpdateVerifier`)
Implemented in `src/client/application/managers/update_verifier.{hpp,cpp}` with OpenSSL 3.x `EVP_PKEY_ED25519` and paired with zero-dependency signer `scripts/sign-release-manifest.py`:

| Security Gate | Threat Mitigated | Test Verification |
|---|---|---|
| **1. Ed25519 Signature over Canonical Payload** | Tampered manifest / untrusted mirror | `InvalidSignature` on 1-bit tamper & attacker key |
| **2. Expiration Window (`now <= expires_at`)** | Freeze attack (serving stale signed manifest) | `ExpiredManifest` rejected fail-closed |
| **3. Monotonic SemVer (`target > current`)** | Downgrade attack (rolling back to older vulnerable version) | `DowngradeOrSameVersion` rejected fail-closed |
| **4. HTTPS-Only URL & Platform Match** | MITM / cross-platform binary confusion | `InsecureDownloadUrl` & `PlatformMismatch` rejected |
| **5. Exact Byte Size & Constant-Time SHA-256** | Corrupted or trojanized installer binary | `ArtifactHashMismatch` on 1-bit binary flip |

---

## 3. Native Multi-Platform Packaging & Release Automation
- **CMake `CPack`:** `cmake/modules/SecureCloudPackaging.cmake` + `src/client/packaging/Info.plist.in` (`NSHighResolutionCapable=true`, `org.securecloud.client`).
- **Platform Packagers:**
  - macOS: `scripts/package-macos.sh` (`SecureCloud.app` + `macdeployqt` + ad-hoc or Developer ID `codesign` + optional `notarytool` + `.dmg` + `.sha256`).
  - Windows: `scripts/package-windows.ps1` (`windeployqt` + MinGW/OpenSSL/SQLCipher runtime DLL bundling + optional Authenticode `signtool` + portable `.zip` + NSIS `SecureCloud-Setup-*.exe`).
  - Linux: `scripts/package-linux-appimage.sh` (`.AppDir` + `.desktop` launcher + `.tar.gz` + `.sha256`).
- **GitHub Release Pipeline (`.github/workflows/release.yml`):**
  Triggers on `v*.*.*` tags or manual `workflow_dispatch`, builds Release packages for macOS, Windows, and Linux in parallel, generates Ed25519 TUF `update-manifest-*.json` per platform, and publishes a Draft GitHub Release with all assets and checksums.
