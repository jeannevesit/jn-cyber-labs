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

echo "2/4 Packaging native macOS double-click app (JN Sentinel.app via osacompile)..."
APP_STAGE="$(mktemp -d /tmp/jn-sentinel-stage.XXXXXX)"
APP_TMP="${APP_STAGE}/JN Sentinel.app"
APP_DIR="${OUT_DIR}/JN Sentinel.app"
rm -rf "${APP_DIR}"

SCRIPT_TMP="${APP_STAGE}/jn-sentinel.applescript"
cat > "${SCRIPT_TMP}" <<APPLESCRIPT
on run
	display notification "Scanning local security posture & packages..." with title "JN Sentinel — JN Cyber Labs"
	set appPath to POSIX path of (path to me)
	set binPath to appPath & "Contents/Resources/jn-sentinel-bin"
	set reportPath to (POSIX path of (path to desktop)) & "jn-sentinel-report.json"
	set nexusURL to "http://127.0.0.1:8000"
	set scanCmd to "export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; " & quoted form of binPath & " -out " & quoted form of reportPath & " -push " & quoted form of nexusURL & " 2>&1 || " & quoted form of binPath & " -out " & quoted form of reportPath & " 2>&1"
	try
		set scanOutput to do shell script scanCmd
	on error errMsg
		set scanOutput to "Scan error: " & errMsg
	end try
	set btn to button returned of (display dialog scanOutput & return & return & "Report saved to Desktop." with title "JN Sentinel — JN Cyber Labs" buttons {"Close", "Open JN Nexus Dashboard"} default button "Open JN Nexus Dashboard")
	if btn is "Open JN Nexus Dashboard" then
		open location nexusURL
	end if
end run
APPLESCRIPT

osacompile -o "${APP_TMP}" "${SCRIPT_TMP}"
cp "${OUT_DIR}/jn-sentinel-macos-arm64" "${APP_TMP}/Contents/Resources/jn-sentinel-bin"
chmod +x "${APP_TMP}/Contents/Resources/jn-sentinel-bin"
xattr -cr "${APP_TMP}" 2>/dev/null || true
codesign --force --deep --sign - "${APP_TMP}"
codesign --verify --deep --strict "${APP_TMP}"

(cd "${APP_STAGE}" && rm -f "${OUT_DIR}/JN-Sentinel-macOS.zip" && zip -rq "${OUT_DIR}/JN-Sentinel-macOS.zip" "JN Sentinel.app")
cp -R "${APP_TMP}" "${APP_DIR}"
xattr -cr "${APP_DIR}" 2>/dev/null || true
rm -rf "${APP_STAGE}"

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
