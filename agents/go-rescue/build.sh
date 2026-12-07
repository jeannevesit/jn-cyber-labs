#!/usr/bin/env bash
# Cross-compile JN AI for Windows (x64 + ARM64) AND macOS (ARM64 .app with custom .icns icon).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist/jn-ai-usb"
mkdir -p "${OUT_DIR}"

cd "${ROOT_DIR}/agents/go-rescue"

echo "1/4 Running go vet..."
go vet ./...

echo "2/4 Cross-compiling JN-AI.exe (Windows x64), JN-AI-ARM64.exe (Windows ARM64), and macOS ARM64..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o "${OUT_DIR}/JN-AI.exe" .
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags="-s -w" -o "${OUT_DIR}/JN-AI-ARM64.exe" .
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -ldflags="-s -w" -o "${OUT_DIR}/jn-ai-macos-arm64" .

echo "3/4 Packaging double-click macOS app (JN AI.app) with custom icon in /tmp..."
STAGE="$(mktemp -d /tmp/jn-ai-mac.XXXXXX)"
APP_TMP="${STAGE}/JN AI.app"
SCRIPT_TMP="${STAGE}/launcher.applescript"
cat > "${SCRIPT_TMP}" <<'APPLESCRIPT'
on run
	set appPath to POSIX path of (path to me)
	set binPath to appPath & "Contents/Resources/jn-ai-bin"
	do shell script "pkill -9 -f 'jn-rescue-bin|jn-ai-bin' 2>/dev/null || true; lsof -ti :8787 | xargs kill -9 2>/dev/null || true; sleep 0.3; export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; nohup " & quoted form of binPath & " >/tmp/jn-ai.log 2>&1 &"
	delay 0.7
	open location "http://127.0.0.1:8787"
end run
APPLESCRIPT

osacompile -o "${APP_TMP}" "${SCRIPT_TMP}"
cp "${OUT_DIR}/jn-ai-macos-arm64" "${APP_TMP}/Contents/Resources/jn-ai-bin"
chmod +x "${APP_TMP}/Contents/Resources/jn-ai-bin"

# Convert logo.png into native macOS .icns icon for JN AI.app
if [[ -f "${ROOT_DIR}/agents/go-rescue/logo.png" ]] && command -v iconutil >/dev/null 2>&1; then
  ICONSET="${STAGE}/JN-AI.iconset"
  mkdir -p "${ICONSET}"
  for sz in 16 32 64 128 256 512; do
    sips -z "${sz}" "${sz}" "${ROOT_DIR}/agents/go-rescue/logo.png" --out "${ICONSET}/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z "${sz2}" "${sz2}" "${ROOT_DIR}/agents/go-rescue/logo.png" --out "${ICONSET}/icon_${sz}x${sz}@2x.png" >/dev/null
  done
  iconutil -c icns "${ICONSET}" -o "${APP_TMP}/Contents/Resources/applet.icns"
fi

xattr -cr "${APP_TMP}" 2>/dev/null || true
codesign --force --deep --sign - "${APP_TMP}"
codesign --verify --deep --strict "${APP_TMP}"

rm -rf "${OUT_DIR}/JN AI.app"
cp -R "${APP_TMP}" "${OUT_DIR}/JN AI.app"
xattr -cr "${OUT_DIR}/JN AI.app" 2>/dev/null || true
rm -rf "${STAGE}"

echo "4/4 Creating portable README & ZIP release bundles..."
cat > "${OUT_DIR}/README-JN-AI.txt" <<'TXT'
========================================================================
PC & Mac Fix (JN AI) — Safe Security, Cleanup & AI Suite
Founded by Jean Neves · JN Cyber Labs · https://ai.jeannevesit.com
========================================================================

WINDOWS (ZERO-INSTALL):
1. Extract the ZIP folder and double-click "PC-Mac-Fix.exe" (Windows)
   or "PC-Mac-Fix-ARM64.exe" (Windows ARM64).
2. If Windows SmartScreen prompts on first run (independent open-source
   build), click "More info" -> "Run anyway".
3. Accept the Administrator prompt ("Yes") so Firewall, Defender,
   Registry Cleanup, DISM/SFC, and Winget updates can run cleanly.
4. Your browser opens automatically at http://127.0.0.1:8787

MACOS APPLE SILICON (M1 / M2 / M3 / M4):
- Unzip and double-click "JN AI.app" -> opens http://127.0.0.1:8787
- First-time macOS notice: System Settings -> Privacy & Security ->
  Open Anyway (or use the 1-Line Mac command on https://ai.jeannevesit.com).
TXT

ZIP_STAGE="$(mktemp -d /tmp/jn-ai-zips.XXXXXX)"
cp "${OUT_DIR}/JN-AI.exe" "${ZIP_STAGE}/PC-Mac-Fix.exe"
cp "${OUT_DIR}/README-JN-AI.txt" "${ZIP_STAGE}/README-PC-Mac-Fix.txt"
rm -f "${OUT_DIR}/PC-Mac-Fix-Windows.zip"
(cd "${ZIP_STAGE}" && zip -q "${OUT_DIR}/PC-Mac-Fix-Windows.zip" "PC-Mac-Fix.exe" "README-PC-Mac-Fix.txt")

rm -f "${ZIP_STAGE}/PC-Mac-Fix.exe"
cp "${OUT_DIR}/JN-AI-ARM64.exe" "${ZIP_STAGE}/PC-Mac-Fix-ARM64.exe"
rm -f "${OUT_DIR}/PC-Mac-Fix-Windows-ARM64.zip"
(cd "${ZIP_STAGE}" && zip -q "${OUT_DIR}/PC-Mac-Fix-Windows-ARM64.zip" "PC-Mac-Fix-ARM64.exe" "README-PC-Mac-Fix.txt")
rm -rf "${ZIP_STAGE}"

rm -f "${OUT_DIR}/PC-Mac-Fix-macOS-AppleSilicon.zip" "${OUT_DIR}/JN-AI-macOS.zip"
(cd "${OUT_DIR}" && zip -qr "${OUT_DIR}/PC-Mac-Fix-macOS-AppleSilicon.zip" "JN AI.app" "jn-ai-macos-arm64" "README-JN-AI.txt")

ls -lh "${OUT_DIR}"
