#!/usr/bin/env bash
# SecureCloud macOS .app & .dmg Packager (CLIENT-016)
set -euo pipefail

BUILD_DIR="${1:-build/dev-debug}"
VERSION="${2:-1.0.0}"
OUT_DIR="${3:-dist/macos}"
BINARY="${BUILD_DIR}/src/client/securecloud-client"

if [[ ! -x "${BINARY}" ]]; then
    echo "[package-macos] ERROR: Client binary not found at ${BINARY}" >&2
    exit 1
fi

ARCH="$(uname -m)"
APP_NAME="SecureCloud.app"
STAGE_DIR="${OUT_DIR}/stage"
APP_DIR="${STAGE_DIR}/${APP_NAME}"
DMG_PATH="${OUT_DIR}/SecureCloud-${VERSION}-macos-${ARCH}.dmg"

rm -rf "${STAGE_DIR}" "${DMG_PATH}"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"

cp "${BINARY}" "${APP_DIR}/Contents/MacOS/securecloud-client"
chmod +x "${APP_DIR}/Contents/MacOS/securecloud-client"
if [[ -f "src/client/packaging/icons/SecureCloud.icns" ]]; then
    cp "src/client/packaging/icons/SecureCloud.icns" "${APP_DIR}/Contents/Resources/SecureCloud.icns"
fi
sed "s/@PROJECT_VERSION@/${VERSION}/g" src/client/packaging/Info.plist.in > "${APP_DIR}/Contents/Info.plist"

if command -v macdeployqt >/dev/null 2>&1; then
    echo "[package-macos] Running macdeployqt..."
    EXTRA_LIBPATH=""
    if [[ -d "/opt/homebrew/lib" ]]; then
        EXTRA_LIBPATH="-libpath=/opt/homebrew/lib"
    elif [[ -d "/usr/local/lib" ]]; then
        EXTRA_LIBPATH="-libpath=/usr/local/lib"
    fi
    macdeployqt "${APP_DIR}" -qmldir=src/client/ui/qml ${EXTRA_LIBPATH} -always-overwrite
else
    echo "[package-macos] WARN: macdeployqt not in PATH; bundle will rely on system Qt libraries"
fi

if [[ -n "${APPLE_DEVELOPER_ID:-}" ]]; then
    echo "[package-macos] Signing ${APP_NAME} with Developer ID..."
    codesign --force --deep --options runtime --timestamp --sign "${APPLE_DEVELOPER_ID}" "${APP_DIR}"
else
    echo "[package-macos] Ad-hoc signing ${APP_NAME} (set APPLE_DEVELOPER_ID for Developer ID signing)..."
    codesign --force --deep --sign - "${APP_DIR}" || true
fi

ln -sf /Applications "${STAGE_DIR}/Applications"
echo "[package-macos] Creating DMG at ${DMG_PATH}..."
hdiutil create -volname "SecureCloud ${VERSION}" -srcfolder "${STAGE_DIR}" -ov -format UDZO "${DMG_PATH}"

if [[ -n "${APPLE_NOTARY_PROFILE:-}" ]]; then
    echo "[package-macos] Submitting DMG for Apple notarization..."
    xcrun notarytool submit "${DMG_PATH}" --keychain-profile "${APPLE_NOTARY_PROFILE}" --wait
    xcrun stapler staple "${DMG_PATH}"
fi

shasum -a 256 "${DMG_PATH}" > "${DMG_PATH}.sha256"
echo "[package-macos] Done: ${DMG_PATH}"
