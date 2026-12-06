#!/usr/bin/env bash
# Cross-compile JN Rescue AI v2.0 for Windows (x64 + ARM64) AND macOS (ARM64 .app).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist/rescue-usb"
mkdir -p "${OUT_DIR}"

cd "${ROOT_DIR}/agents/go-rescue"

echo "1/4 Running go vet..."
go vet ./...

echo "2/4 Cross-compiling Windows x64, Windows ARM64, and macOS ARM64 binaries..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o "${OUT_DIR}/JN-Rescue-AI.exe" .
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags="-s -w" -o "${OUT_DIR}/JN-Rescue-AI-ARM64.exe" .
CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -ldflags="-s -w" -o "${OUT_DIR}/jn-rescue-macos-arm64" .

echo "3/4 Packaging double-click macOS app (JN Rescue AI.app) cleanly in /tmp..."
STAGE="$(mktemp -d /tmp/jn-rescue-mac.XXXXXX)"
APP_TMP="${STAGE}/JN Rescue AI.app"
SCRIPT_TMP="${STAGE}/launcher.applescript"
cat > "${SCRIPT_TMP}" <<'APPLESCRIPT'
on run
	set appPath to POSIX path of (path to me)
	set binPath to appPath & "Contents/Resources/jn-rescue-bin"
	do shell script "export PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin; nohup " & quoted form of binPath & " >/tmp/jn-rescue-ai.log 2>&1 &"
	delay 0.7
	open location "http://127.0.0.1:8787"
end run
APPLESCRIPT

osacompile -o "${APP_TMP}" "${SCRIPT_TMP}"
cp "${OUT_DIR}/jn-rescue-macos-arm64" "${APP_TMP}/Contents/Resources/jn-rescue-bin"
chmod +x "${APP_TMP}/Contents/Resources/jn-rescue-bin"
xattr -cr "${APP_TMP}" 2>/dev/null || true
codesign --force --deep --sign - "${APP_TMP}"
codesign --verify --deep --strict "${APP_TMP}"

rm -rf "${OUT_DIR}/JN Rescue AI.app"
cp -R "${APP_TMP}" "${OUT_DIR}/JN Rescue AI.app"
xattr -cr "${OUT_DIR}/JN Rescue AI.app" 2>/dev/null || true
rm -rf "${STAGE}"

echo "4/4 Creating portable README..."
cat > "${OUT_DIR}/README-USB.txt" <<'TXT'
========================================================================
JN RESCUE AI v2.0 — Portable Windows & macOS Security, Cleanup & AI USB
Founded by Jean Neves · JN Cyber Labs
========================================================================

WINDOWS (ANY PC — 100% STANDALONE):
1. Double-click "JN-Rescue-AI.exe" (Standard x64 PCs)
   or "JN-Rescue-AI-ARM64.exe" (UTM Windows on Apple Silicon Mac).
2. Click "Yes" on the Windows UAC Administrator prompt — the app auto-
   elevates so Firewall, Defender, SMBv1, Temp Cleanup & Winget fixes
   work out of the box!
3. Your browser opens automatically at http://127.0.0.1:8787

MACOS (DOUBLE-CLICK):
- Double-click "JN Rescue AI.app" -> opens http://127.0.0.1:8787 with
  the exact same UI, Cleanup, Home Network Audit & ChatGPT-style AI!

AI ASSISTANT + IMAGE / PDF / LOG UPLOAD:
- Works offline immediately with built-in diagnostic knowledge base.
- Auto-detects LM Studio (1234), Ollama (11434), or portable llama.cpp
  (8081) for 100% offline LLM chat.
- When online, paste a Gemini API key in Tab 5 (memory only, never saved
  to USB) to analyze uploaded screenshots, Excel images, PDFs & logs!
TXT

rm -f "${OUT_DIR}/Run-As-Admin.bat"
ls -lh "${OUT_DIR}"
