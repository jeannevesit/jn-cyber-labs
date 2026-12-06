#!/usr/bin/env bash
# JN Sentinel macOS One-Command Standalone Launcher
# Usage: bash jn-sentinel-macos.sh [http://<NEXUS_IP>:8000]
set -euo pipefail

NEXUS_URL="${1:-}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ -f "${SCRIPT_DIR}/jn-sentinel-agent.py" ]]; then
  if [[ -n "${NEXUS_URL}" ]]; then
    python3 "${SCRIPT_DIR}/jn-sentinel-agent.py" --push "${NEXUS_URL}"
  else
    python3 "${SCRIPT_DIR}/jn-sentinel-agent.py"
  fi
elif [[ -n "${NEXUS_URL}" ]]; then
  TMP_AGENT="$(mktemp /tmp/jn-sentinel-agent.XXXXXX.py)"
  trap 'rm -f "${TMP_AGENT}"' EXIT
  curl -fsSL "${NEXUS_URL%/}/api/sentinel/download/universal-py" -o "${TMP_AGENT}"
  python3 "${TMP_AGENT}" --push "${NEXUS_URL}"
else
  echo "Usage: bash jn-sentinel-macos.sh http://<JN_NEXUS_IP>:8000"
  exit 1
fi
