#!/usr/bin/env bash
# Cross-compile JN Sentinel native binaries and double-click macOS .app / Windows ZIP bundles.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist/agents"
mkdir -p "${OUT_DIR}"

LOCAL_IP="$(python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.connect(("10.255.255.255",1)); print(s.getsockname()[0]); s.close()' 2>/dev/null || echo '127.0.0.1')"
NEXUS_URL="http://${LOCAL_IP}:8000"

cd "${ROOT_DIR}/agents/go-sentinel"

echo "1/4 Cross-compiling native Go binaries..."
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -ldflags="-s -w" -o "${OUT_DIR}/jn-sentinel-macos-arm64" .
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags="-s -w" -o "${OUT_DIR}/jn-sentinel-windows-arm64.exe" .
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o "${OUT_DIR}/jn-sentinel-windows-amd64.exe" .

echo "2/4 Packaging native macOS double-click app (JN Sentinel.app)..."
APP_DIR="${OUT_DIR}/JN Sentinel.app"
rm -rf "${APP_DIR}"
mkdir -p "${APP_DIR}/Contents/MacOS" "${APP_DIR}/Contents/Resources"

cp "${OUT_DIR}/jn-sentinel-macos-arm64" "${APP_DIR}/Contents/MacOS/jn-sentinel-bin"
chmod +x "${APP_DIR}/Contents/MacOS/jn-sentinel-bin"

cat > "${APP_DIR}/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>JN Sentinel</string>
  <key>CFBundleDisplayName</key>
  <string>JN Sentinel</string>
  <key>CFBundleIdentifier</key>
  <string>com.jncyberlabs.sentinel</string>
  <key>CFBundleVersion</key>
  <string>0.1.0</string>
  <key>CFBundleExecutable</key>
  <string>jn-sentinel-launcher</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSUIElement</key>
  <false/>
</dict>
</plist>
PLIST

cat > "${APP_DIR}/Contents/MacOS/jn-sentinel-launcher" <<LAUNCHER
#!/usr/bin/env bash
set -uo pipefail
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:\$PATH"
HERE="\$(cd "\$(dirname "\$0")" && pwd)"
REPORT_FILE="\$HOME/Desktop/jn-sentinel-report-\$(hostname -s).json"
NEXUS_URL="http://127.0.0.1:8000"
LAN_URL="${NEXUS_URL}"

OUTPUT="\$("\$HERE/jn-sentinel-bin" -out "\$REPORT_FILE" -push "\$NEXUS_URL" 2>&1 || "\$HERE/jn-sentinel-bin" -out "\$REPORT_FILE" 2>&1)"
SUMMARY="\$(printf '%s\n' "\$OUTPUT" | head -n 12 | sed 's/"/\\"/g')"

CHOICE="\$(osascript -e "button returned of (display dialog \"JN Sentinel Host Scan Complete:\n\n\$SUMMARY\n\nReport saved to Desktop.\" with title \"JN Sentinel — JN Cyber Labs\" buttons {\"Close\", \"Open JN Nexus Dashboard\"} default button \"Open JN Nexus Dashboard\")" 2>/dev/null || true)"
if [[ "\$CHOICE" == "Open JN Nexus Dashboard" ]]; then
  open "\$NEXUS_URL" || open "\$LAN_URL"
fi
LAUNCHER
chmod +x "${APP_DIR}/Contents/MacOS/jn-sentinel-launcher"

(cd "${OUT_DIR}" && rm -f JN-Sentinel-macOS.zip && zip -rq JN-Sentinel-macOS.zip "JN Sentinel.app")

echo "3/4 Packaging Windows double-click ZIP bundles (preconfigured for ${NEXUS_URL})..."
for ARCH_PAIR in "arm64:JN-Sentinel-Windows-ARM64.zip:jn-sentinel-windows-arm64.exe" "amd64:JN-Sentinel-Windows-x64.zip:jn-sentinel-windows-amd64.exe"; do
  IFS=":" read -r _ ZIP_NAME EXE_NAME <<< "${ARCH_PAIR}"
  STAGE="$(mktemp -d)"
  cp "${OUT_DIR}/${EXE_NAME}" "${STAGE}/${EXE_NAME}"
  printf '%s\r\n' "${NEXUS_URL}" > "${STAGE}/jn-nexus-url.txt"
  cat > "${STAGE}/Start-JN-Sentinel.bat" <<BAT
@echo off
title JN Sentinel — JN Cyber Labs
echo Running JN Sentinel Host Security Scan...
"%~dp0${EXE_NAME}" -pause
BAT
  (cd "${STAGE}" && zip -rq "${OUT_DIR}/${ZIP_NAME}" .)
  rm -rf "${STAGE}"
done

echo "4/4 Done! Built artifacts:"
ls -lh "${OUT_DIR}"
