#!/usr/bin/env bash
# Build Linux .deb package AND universal rootless self-extracting .sh installer.
# Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail

VERSION="${1:-0.2.0}"
ARCH="${2:-amd64}"
BUILD_DIR="${3:-build}"
SHOWCASE_HEF="${4:-hef-showcase.hef}"
OUT_DIR="${5:-dist}"

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

mkdir -p "${OUT_DIR}"

# 1. Generate icons
ICON_DIR="${WORK_DIR}/icons"
python3 "${ROOT_DIR}/scripts/gen_icons.py" --out-dir "${ICON_DIR}"

# 2. Build Debian/Ubuntu .deb package
DEB_ROOT="${WORK_DIR}/deb"
mkdir -p \
  "${DEB_ROOT}/DEBIAN" \
  "${DEB_ROOT}/usr/bin" \
  "${DEB_ROOT}/usr/share/applications" \
  "${DEB_ROOT}/usr/share/mime/packages" \
  "${DEB_ROOT}/usr/share/hef/samples" \
  "${DEB_ROOT}/usr/share/icons/hicolor/scalable/apps" \
  "${DEB_ROOT}/usr/share/icons/hicolor/scalable/mimetypes"

install -m 0755 "${BUILD_DIR}/hef"          "${DEB_ROOT}/usr/bin/hef"
install -m 0755 "${BUILD_DIR}/hef-launcher" "${DEB_ROOT}/usr/bin/hef-launcher"
install -m 0644 "${ROOT_DIR}/installer/linux/hef-runner.desktop" "${DEB_ROOT}/usr/share/applications/hef-runner.desktop"
install -m 0644 "${ROOT_DIR}/installer/linux/hef-mime.xml"       "${DEB_ROOT}/usr/share/mime/packages/hef-mime.xml"
install -m 0644 "${ROOT_DIR}/assets/hef-icon.svg" "${DEB_ROOT}/usr/share/icons/hicolor/scalable/apps/hef-executable.svg"
install -m 0644 "${ROOT_DIR}/assets/hef-icon.svg" "${DEB_ROOT}/usr/share/icons/hicolor/scalable/mimetypes/application-x-hef-executable.svg"
install -m 0644 "${ROOT_DIR}/assets/hef-icon.svg" "${DEB_ROOT}/usr/share/icons/hicolor/scalable/mimetypes/application-x-hef-self.svg"

for sz in 32 48 64 128 256; do
  mkdir -p "${DEB_ROOT}/usr/share/icons/hicolor/${sz}x${sz}/apps"
  mkdir -p "${DEB_ROOT}/usr/share/icons/hicolor/${sz}x${sz}/mimetypes"
  install -m 0644 "${ICON_DIR}/hef-${sz}.png" "${DEB_ROOT}/usr/share/icons/hicolor/${sz}x${sz}/apps/hef-executable.png"
  install -m 0644 "${ICON_DIR}/hef-${sz}.png" "${DEB_ROOT}/usr/share/icons/hicolor/${sz}x${sz}/mimetypes/application-x-hef-executable.png"
  install -m 0644 "${ICON_DIR}/hef-${sz}.png" "${DEB_ROOT}/usr/share/icons/hicolor/${sz}x${sz}/mimetypes/application-x-hef-self.png"
done

if [[ -f "${SHOWCASE_HEF}" ]]; then
  install -m 0644 "${SHOWCASE_HEF}" "${DEB_ROOT}/usr/share/hef/samples/hef-showcase.hef"
fi

cat > "${DEB_ROOT}/DEBIAN/control" <<EOF
Package: hef-desktop
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${ARCH}
Depends: libc6, libx11-6, shared-mime-info, desktop-file-utils
Maintainer: Seregon <109359355+seregonwar@users.noreply.github.com>
Homepage: https://github.com/seregonwar/HEF
Description: HEF Desktop Runtime, CLI toolchain, and native .hef/.self file associations
 Registers the Heterogeneous Executable Format (.hef and .self) MIME types,
 desktop icons, and double-click launcher (hef-launcher) for native desktop execution.
EOF

cat > "${DEB_ROOT}/DEBIAN/postinst" <<'EOF'
#!/bin/sh
set -e
if command -v update-mime-database >/dev/null 2>&1; then
  update-mime-database /usr/share/mime >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
exit 0
EOF

cat > "${DEB_ROOT}/DEBIAN/postrm" <<'EOF'
#!/bin/sh
set -e
if command -v update-mime-database >/dev/null 2>&1; then
  update-mime-database /usr/share/mime >/dev/null 2>&1 || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database /usr/share/applications >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || true
fi
exit 0
EOF

chmod 0755 "${DEB_ROOT}/DEBIAN/postinst" "${DEB_ROOT}/DEBIAN/postrm"
DEB_OUT="${OUT_DIR}/hef-desktop_${VERSION}_${ARCH}.deb"
dpkg-deb --build --root-owner-group "${DEB_ROOT}" "${DEB_OUT}"

# 3. Build universal rootless self-extracting .sh installer (works on any Linux distro)
SH_STAGE="${WORK_DIR}/sh_payload"
mkdir -p "${SH_STAGE}/bin" "${SH_STAGE}/icons" "${SH_STAGE}/samples"
cp "${BUILD_DIR}/hef"          "${SH_STAGE}/bin/hef"
cp "${BUILD_DIR}/hef-launcher" "${SH_STAGE}/bin/hef-launcher"
cp "${ROOT_DIR}/installer/linux/hef-runner.desktop" "${SH_STAGE}/hef-runner.desktop"
cp "${ROOT_DIR}/installer/linux/hef-mime.xml"       "${SH_STAGE}/hef-mime.xml"
cp "${ROOT_DIR}/assets/hef-icon.svg"                "${SH_STAGE}/icons/hef-icon.svg"
for sz in 32 48 64 128 256; do
  cp "${ICON_DIR}/hef-${sz}.png" "${SH_STAGE}/icons/hef-${sz}.png"
done
if [[ -f "${SHOWCASE_HEF}" ]]; then
  cp "${SHOWCASE_HEF}" "${SH_STAGE}/samples/hef-showcase.hef"
fi

TAR_BLOB="${WORK_DIR}/payload.tar.gz"
tar -czf "${TAR_BLOB}" -C "${SH_STAGE}" .

SH_OUT="${OUT_DIR}/hef-desktop-${VERSION}-linux-${ARCH}.sh"
cat > "${SH_OUT}" <<'STUBEOF'
#!/usr/bin/env bash
# HEF Desktop Runtime - Universal Linux User Installer (no root required)
# Installs into ~/.local/bin and registers XDG MIME types, icons, and double-click launcher.
# Pass --uninstall to remove cleanly.
set -euo pipefail

PREFIX="${XDG_DATA_HOME:-$HOME/.local/share}"
BIN_DIR="$HOME/.local/bin"

if [[ "${1:-}" == "--uninstall" ]]; then
  rm -f "${BIN_DIR}/hef" "${BIN_DIR}/hef-launcher"
  rm -f "${PREFIX}/applications/hef-runner.desktop"
  rm -f "${PREFIX}/mime/packages/hef-mime.xml"
  rm -rf "${PREFIX}/hef"
  for sz in 32 48 64 128 256; do
    rm -f "${PREFIX}/icons/hicolor/${sz}x${sz}/apps/hef-executable.png"
    rm -f "${PREFIX}/icons/hicolor/${sz}x${sz}/mimetypes/application-x-hef-executable.png"
    rm -f "${PREFIX}/icons/hicolor/${sz}x${sz}/mimetypes/application-x-hef-self.png"
  done
  rm -f "${PREFIX}/icons/hicolor/scalable/apps/hef-executable.svg"
  rm -f "${PREFIX}/icons/hicolor/scalable/mimetypes/application-x-hef-executable.svg"
  rm -f "${PREFIX}/icons/hicolor/scalable/mimetypes/application-x-hef-self.svg"
  command -v update-mime-database >/dev/null 2>&1 && update-mime-database "${PREFIX}/mime" || true
  command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "${PREFIX}/applications" || true
  echo "HEF Desktop Runtime uninstalled."
  exit 0
fi

TMP_EXTRACT="$(mktemp -d)"
trap 'rm -rf "${TMP_EXTRACT}"' EXIT

ARCHIVE_LINE="$(awk '/^__HEF_PAYLOAD_BELOW__$/ {print NR + 1; exit 0;}' "$0")"
tail -n +"${ARCHIVE_LINE}" "$0" | tar -xzf - -C "${TMP_EXTRACT}"

mkdir -p \
  "${BIN_DIR}" \
  "${PREFIX}/applications" \
  "${PREFIX}/mime/packages" \
  "${PREFIX}/hef/samples" \
  "${PREFIX}/icons/hicolor/scalable/apps" \
  "${PREFIX}/icons/hicolor/scalable/mimetypes"

install -m 0755 "${TMP_EXTRACT}/bin/hef"          "${BIN_DIR}/hef"
install -m 0755 "${TMP_EXTRACT}/bin/hef-launcher" "${BIN_DIR}/hef-launcher"

# Point desktop Exec directly to absolute user bin path so GUI file managers find it even without ~/.local/bin in PATH
sed "s|Exec=hef-launcher|Exec=${BIN_DIR}/hef-launcher|g" "${TMP_EXTRACT}/hef-runner.desktop" \
  > "${PREFIX}/applications/hef-runner.desktop"
chmod 0644 "${PREFIX}/applications/hef-runner.desktop"

install -m 0644 "${TMP_EXTRACT}/hef-mime.xml"       "${PREFIX}/mime/packages/hef-mime.xml"
install -m 0644 "${TMP_EXTRACT}/icons/hef-icon.svg" "${PREFIX}/icons/hicolor/scalable/apps/hef-executable.svg"
install -m 0644 "${TMP_EXTRACT}/icons/hef-icon.svg" "${PREFIX}/icons/hicolor/scalable/mimetypes/application-x-hef-executable.svg"
install -m 0644 "${TMP_EXTRACT}/icons/hef-icon.svg" "${PREFIX}/icons/hicolor/scalable/mimetypes/application-x-hef-self.svg"

for sz in 32 48 64 128 256; do
  mkdir -p "${PREFIX}/icons/hicolor/${sz}x${sz}/apps" "${PREFIX}/icons/hicolor/${sz}x${sz}/mimetypes"
  install -m 0644 "${TMP_EXTRACT}/icons/hef-${sz}.png" "${PREFIX}/icons/hicolor/${sz}x${sz}/apps/hef-executable.png"
  install -m 0644 "${TMP_EXTRACT}/icons/hef-${sz}.png" "${PREFIX}/icons/hicolor/${sz}x${sz}/mimetypes/application-x-hef-executable.png"
  install -m 0644 "${TMP_EXTRACT}/icons/hef-${sz}.png" "${PREFIX}/icons/hicolor/${sz}x${sz}/mimetypes/application-x-hef-self.png"
done

if [[ -f "${TMP_EXTRACT}/samples/hef-showcase.hef" ]]; then
  install -m 0644 "${TMP_EXTRACT}/samples/hef-showcase.hef" "${PREFIX}/hef/samples/hef-showcase.hef"
fi

command -v update-mime-database >/dev/null 2>&1 && update-mime-database "${PREFIX}/mime" || true
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "${PREFIX}/applications" || true
command -v xdg-mime >/dev/null 2>&1 && xdg-mime default hef-runner.desktop application/x-hef-executable application/x-hef-self || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -f -t "${PREFIX}/icons/hicolor" >/dev/null 2>&1 || true

echo ""
echo "HEF Desktop Runtime installed successfully!"
echo "  Binaries : ${BIN_DIR}/hef-launcher , ${BIN_DIR}/hef"
echo "  Sample   : ${PREFIX}/hef/samples/hef-showcase.hef"
echo "  You can now double-click any .hef file in your file manager."
exit 0
__HEF_PAYLOAD_BELOW__
STUBEOF

cat "${TAR_BLOB}" >> "${SH_OUT}"
chmod 0755 "${SH_OUT}"

echo "Built Linux installers:"
ls -lh "${DEB_OUT}" "${SH_OUT}"
