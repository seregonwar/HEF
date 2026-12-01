#!/usr/bin/env bash
# Build macOS HEF Runner.app, .pkg installer (with LaunchServices registration),
# and drag-and-drop .dmg containing HEF Runner.app + hef-showcase.hef.
# Copyright (c) 2026 Seregon. SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail

VERSION="${1:-0.2.0}"
ARCH="${2:-arm64}"
BUILD_DIR="${3:-build}"
SHOWCASE_HEF="${4:-hef-showcase.hef}"
OUT_DIR="${5:-dist}"

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

mkdir -p "${OUT_DIR}"

# 1. Generate icons + macOS .icns
ICON_DIR="${WORK_DIR}/icons"
python3 "${ROOT_DIR}/scripts/gen_icons.py" --out-dir "${ICON_DIR}" --iconset
iconutil -c icns "${ICON_DIR}/hef.iconset" -o "${ICON_DIR}/hef.icns"

# 2. Assemble HEF Runner.app bundle
APP_ROOT="${WORK_DIR}/payload/Applications"
APP_BUNDLE="${APP_ROOT}/HEF Runner.app"
mkdir -p "${APP_BUNDLE}/Contents/MacOS" "${APP_BUNDLE}/Contents/Resources"

cp "${BUILD_DIR}/hef-launcher" "${APP_BUNDLE}/Contents/MacOS/hef-launcher"
cp "${BUILD_DIR}/hef"          "${APP_BUNDLE}/Contents/MacOS/hef"
chmod 0755 "${APP_BUNDLE}/Contents/MacOS/hef-launcher" "${APP_BUNDLE}/Contents/MacOS/hef"

cp "${ICON_DIR}/hef.icns" "${APP_BUNDLE}/Contents/Resources/hef.icns"
if [[ -f "${SHOWCASE_HEF}" ]]; then
  cp "${SHOWCASE_HEF}" "${APP_BUNDLE}/Contents/Resources/hef-showcase.hef"
fi

cat > "${APP_BUNDLE}/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleDisplayName</key>
  <string>HEF Runner</string>
  <key>CFBundleExecutable</key>
  <string>hef-launcher</string>
  <key>CFBundleIconFile</key>
  <string>hef</string>
  <key>CFBundleIdentifier</key>
  <string>io.seregonwar.hef.runner</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>HEF Runner</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
  <key>CFBundleDocumentTypes</key>
  <array>
    <dict>
      <key>CFBundleTypeExtensions</key>
      <array>
        <string>hef</string>
      </array>
      <key>CFBundleTypeIconFile</key>
      <string>hef</string>
      <key>CFBundleTypeName</key>
      <string>HEF Portable Executable</string>
      <key>CFBundleTypeRole</key>
      <string>Viewer</string>
      <key>LSHandlerRank</key>
      <string>Owner</string>
      <key>LSItemContentTypes</key>
      <array>
        <string>io.seregonwar.hef</string>
      </array>
    </dict>
    <dict>
      <key>CFBundleTypeExtensions</key>
      <array>
        <string>self</string>
      </array>
      <key>CFBundleTypeIconFile</key>
      <string>hef</string>
      <key>CFBundleTypeName</key>
      <string>HEF Self-Wrapped Executable</string>
      <key>CFBundleTypeRole</key>
      <string>Viewer</string>
      <key>LSHandlerRank</key>
      <string>Owner</string>
      <key>LSItemContentTypes</key>
      <array>
        <string>io.seregonwar.hef.self</string>
      </array>
    </dict>
  </array>
  <key>UTExportedTypeDeclarations</key>
  <array>
    <dict>
      <key>UTTypeConformsTo</key>
      <array>
        <string>public.data</string>
      </array>
      <key>UTTypeDescription</key>
      <string>HEF Portable Executable</string>
      <key>UTTypeIconFile</key>
      <string>hef</string>
      <key>UTTypeIdentifier</key>
      <string>io.seregonwar.hef</string>
      <key>UTTypeTagSpecification</key>
      <dict>
        <key>public.filename-extension</key>
        <array>
          <string>hef</string>
        </array>
        <key>public.mime-type</key>
        <string>application/x-hef-executable</string>
      </dict>
    </dict>
    <dict>
      <key>UTTypeConformsTo</key>
      <array>
        <string>public.data</string>
      </array>
      <key>UTTypeDescription</key>
      <string>HEF Self-Wrapped Executable</string>
      <key>UTTypeIconFile</key>
      <string>hef</string>
      <key>UTTypeIdentifier</key>
      <string>io.seregonwar.hef.self</string>
      <key>UTTypeTagSpecification</key>
      <dict>
        <key>public.filename-extension</key>
        <array>
          <string>self</string>
        </array>
        <key>public.mime-type</key>
        <string>application/x-hef-self</string>
      </dict>
    </dict>
  </array>
</dict>
</plist>
EOF

# Ad-hoc code sign bundle so macOS LaunchServices & Gatekeeper handle it cleanly
codesign --force --deep --sign - "${APP_BUNDLE}"

# 3. Build .pkg installer with LaunchServices registration & /usr/local/bin symlinks
SCRIPTS_DIR="${WORK_DIR}/scripts"
mkdir -p "${SCRIPTS_DIR}"
cat > "${SCRIPTS_DIR}/postinstall" <<'POSTEOF'
#!/usr/bin/env bash
set -euo pipefail
mkdir -p /usr/local/bin
ln -sf "/Applications/HEF Runner.app/Contents/MacOS/hef" /usr/local/bin/hef
ln -sf "/Applications/HEF Runner.app/Contents/MacOS/hef-launcher" /usr/local/bin/hef-launcher
LSREG="/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister"
if [[ -x "${LSREG}" ]]; then
  "${LSREG}" -f "/Applications/HEF Runner.app" || true
fi
exit 0
POSTEOF
chmod 0755 "${SCRIPTS_DIR}/postinstall"

PKG_OUT="${OUT_DIR}/HEF-Desktop-${VERSION}-macos-${ARCH}.pkg"
pkgbuild \
  --root "${WORK_DIR}/payload" \
  --scripts "${SCRIPTS_DIR}" \
  --identifier "io.seregonwar.hef.desktop" \
  --version "${VERSION}" \
  --install-location "/" \
  "${PKG_OUT}"

# 4. Build drag-and-drop .dmg with HEF Runner.app, /Applications link, and hef-showcase.hef
DMG_STAGE="${WORK_DIR}/dmg"
mkdir -p "${DMG_STAGE}"
cp -R "${APP_BUNDLE}" "${DMG_STAGE}/HEF Runner.app"
ln -s /Applications "${DMG_STAGE}/Applications"
if [[ -f "${SHOWCASE_HEF}" ]]; then
  cp "${SHOWCASE_HEF}" "${DMG_STAGE}/hef-showcase.hef"
fi

DMG_OUT="${OUT_DIR}/HEF-Desktop-${VERSION}-macos-${ARCH}.dmg"
rm -f "${DMG_OUT}"
hdiutil create -volname "HEF Desktop ${VERSION}" \
  -srcfolder "${DMG_STAGE}" \
  -ov -format UDZO \
  "${DMG_OUT}"

echo "Built macOS installers:"
ls -lh "${PKG_OUT}" "${DMG_OUT}"
