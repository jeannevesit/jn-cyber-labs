#!/usr/bin/env bash
# Cross-compile JN Rescue AI standalone portable Windows executables (x64 + ARM64).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
OUT_DIR="${ROOT_DIR}/dist/rescue-usb"
mkdir -p "${OUT_DIR}"

cd "${ROOT_DIR}/agents/go-rescue"

echo "1/3 Running go vet..."
go vet ./...

echo "2/3 Cross-compiling JN-Rescue-AI.exe (Windows x64) and JN-Rescue-AI-ARM64.exe (Windows ARM64)..."
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="-s -w" -o "${OUT_DIR}/JN-Rescue-AI.exe" .
CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -ldflags="-s -w" -o "${OUT_DIR}/JN-Rescue-AI-ARM64.exe" .

echo "3/3 Creating portable launcher & USB guide..."
cat > "${OUT_DIR}/Run-As-Admin.bat" <<'BAT'
@echo off
title JN Rescue AI — Elevated Launcher
powershell -NoProfile -Command "Start-Process -FilePath '%~dp0JN-Rescue-AI.exe' -Verb RunAs"
BAT

cat > "${OUT_DIR}/README-USB.txt" <<'TXT'
========================================================================
JN RESCUE AI — Portable Windows Security, Remediation & AI USB Toolkit
Founded by Jean Neves · JN Cyber Labs
========================================================================

HOW TO USE ON ANY WINDOWS PC (100% DISCONNECTED FROM YOUR MAC):
1. Double-click "JN-Rescue-AI.exe" (Standard x64 Windows PCs)
   OR double-click "Run-As-Admin.bat" to unlock Admin fixes (Firewall,
   SMBv1 hardening, and sfc /verifyonly).
   (For UTM Windows on Apple Silicon Mac, run "JN-Rescue-AI-ARM64.exe".)
2. Your browser opens automatically at http://127.0.0.1:8787
3. Click "Run Full Windows Scan" to inspect Defender, Firewall, SMBv1,
   Startup persistence items, Top Processes, Ports, and outdated apps.
4. Go to "2. Fix & Patch" to run Microsoft Defender Quick Scan, update
   virus signatures, upgrade outdated apps via winget, or repair Firewall.
5. Every scan report (.md & .json) and remediation audit log is saved
   automatically in the "Reports\" folder right on this USB drive.

OPTIONAL — 100% OFFLINE CONVERSATIONAL LLM (EXCEL / IT / SECURITY):
- Place portable llama-server.exe (from llama.cpp) + any small GGUF model
  (e.g., Qwen2.5-3B-Instruct-Q4_K_M.gguf) on this USB and launch:
    llama-server.exe -m Qwen2.5-3B-Instruct-Q4_K_M.gguf --port 8081
- JN Rescue AI automatically detects localhost:8081 (or Ollama on 11434
  / LM Studio on 1234) and uses it completely offline!
- When Wi-Fi is available, you can also paste a Gemini API key into the
  AI Assistant tab (kept in browser memory only, never written to USB).

SECURITY HYGIENE REMINDER:
Before plugging this USB into an infected third-party PC, keep personal
documents on a separate drive so active ransomware/malware cannot access them.
TXT

ls -lh "${OUT_DIR}"
