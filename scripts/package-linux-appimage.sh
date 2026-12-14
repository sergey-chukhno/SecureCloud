#!/usr/bin/env bash
# SecureCloud Linux Portable Bundle & AppDir Packager (CLIENT-016)
set -euo pipefail

BUILD_DIR="${1:-build/ci-linux-client}"
VERSION="${2:-1.0.0}"
OUT_DIR="${3:-dist/linux}"
BINARY="${BUILD_DIR}/src/client/securecloud-client"

if [[ ! -x "${BINARY}" ]]; then
    echo "[package-linux] ERROR: Client binary not found at ${BINARY}" >&2
    exit 1
fi

ARCH="$(uname -m)"
APPDIR="${OUT_DIR}/SecureCloud-${VERSION}-linux-${ARCH}.AppDir"
TAR_PATH="${OUT_DIR}/SecureCloud-${VERSION}-linux-${ARCH}.tar.gz"

rm -rf "${APPDIR}" "${TAR_PATH}"
mkdir -p "${APPDIR}/usr/bin" "${APPDIR}/usr/share/applications" "${APPDIR}/usr/share/icons/hicolor/512x512/apps"

cp "${BINARY}" "${APPDIR}/usr/bin/securecloud-client"
chmod +x "${APPDIR}/usr/bin/securecloud-client"
if [[ -f "src/client/packaging/icons/securecloud.png" ]]; then
    cp "src/client/packaging/icons/securecloud.png" "${APPDIR}/usr/share/icons/hicolor/512x512/apps/securecloud.png"
    cp "src/client/packaging/icons/securecloud.png" "${APPDIR}/securecloud.png"
fi

cat > "${APPDIR}/usr/share/applications/securecloud.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=SecureCloud
Comment=Zero-Trust End-to-End Encrypted Desktop Workstation
Exec=securecloud-client
Icon=securecloud
Categories=Network;InstantMessaging;Security;
Terminal=false
EOF

cat > "${APPDIR}/AppRun" <<'EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "${0}")")"
exec "${HERE}/usr/bin/securecloud-client" "$@"
EOF
chmod +x "${APPDIR}/AppRun"

tar -C "${OUT_DIR}" -czf "${TAR_PATH}" "$(basename "${APPDIR}")"
sha256sum "${TAR_PATH}" > "${TAR_PATH}.sha256"
echo "[package-linux] Done: ${TAR_PATH}"
