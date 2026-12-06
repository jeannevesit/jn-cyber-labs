#!/usr/bin/env python3
"""JN Sentinel Standalone Agent (Zero External Dependencies).

Works out-of-the-box on macOS, Windows, and Linux with Python 3.9+ standard library only.
Runs read-only host posture checks, local listening port audit, and live OSV.dev CVE lookup,
saves a JSON report, and optionally pushes results to a JN Nexus AI console.

Usage:
    python3 jn-sentinel-agent.py
    python3 jn-sentinel-agent.py --push http://192.168.1.183:8000
"""

from __future__ import annotations

import argparse
import datetime
import importlib.metadata
import json
import platform
import re
import shutil
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
SAFE_PKG_RE = re.compile(r"^[A-Za-z0-9._@+-]+$")

RISKY_PORTS: dict[int, tuple[str, str, str]] = {
    21: ("FTP", "high", "Disable FTP and migrate to SFTP."),
    23: ("Telnet", "critical", "Disable Telnet immediately and use SSH."),
    445: ("SMB", "high", "Restrict SMB to private VLANs and enforce SMBv3 signing."),
    3306: ("MySQL", "high", "Bind MySQL to localhost or private subnet."),
    3389: ("RDP", "high", "Restrict RDP behind VPN/Zero Trust and enforce MFA."),
    5432: ("PostgreSQL", "high", "Bind PostgreSQL to localhost or private subnet with TLS."),
    5900: ("VNC", "high", "Disable public VNC or tunnel strictly over SSH/VPN."),
    6379: ("Redis", "critical", "Bind Redis to 127.0.0.1 and require AUTH/ACL."),
}


def now_iso() -> str:
    return datetime.datetime.now(datetime.UTC).isoformat()


def run_cmd(cmd: list[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, "", str(exc)


def local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return str(s.getsockname()[0])
    except OSError:
        return "127.0.0.1"


def make_finding(
    title: str,
    severity: str,
    description: str,
    recommendation: str,
    source: str,
    destination: str | None = None,
    protocol: str | None = None,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "tool": "jn-sentinel",
        "title": title,
        "severity": severity,
        "description": description,
        "source": source,
        "destination": destination,
        "protocol": protocol,
        "evidence": evidence or {},
        "recommendation": recommendation,
        "timestamp": now_iso(),
    }


def scan_macos(hostname: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    rems: list[dict[str, Any]] = []
    os_pkgs = 0

    fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    if shutil.which(fw):
        rc, out, _ = run_cmd([fw, "--getglobalstate"])
        if rc == 0 and ("disabled" in out.lower() or "state = 0" in out.lower()):
            findings.append(
                make_finding(
                    "macOS Application Firewall is disabled",
                    "high",
                    f"socketfilterfw reports firewall disabled on {hostname}: '{out}'.",
                    "Enable the macOS Firewall in System Settings -> Network -> Firewall.",
                    hostname,
                )
            )
            rems.append(
                {
                    "id": "macos-enable-firewall",
                    "title": "Enable macOS Application Firewall (manual admin step)",
                    "ecosystem": "os",
                    "package": None,
                    "command": ["sudo", fw, "--setglobalstate", "on"],
                    "display_command": f"sudo {fw} --setglobalstate on",
                    "requires_admin": True,
                    "auto_applicable": False,
                    "risk_note": "Requires administrator privileges.",
                }
            )

    if shutil.which("spctl"):
        rc, out, err = run_cmd(["spctl", "--status"])
        if rc == 0 and "assessments disabled" in f"{out} {err}".lower():
            findings.append(
                make_finding(
                    "macOS Gatekeeper assessments disabled",
                    "high",
                    "Gatekeeper is disabled, allowing unsigned binaries without warning.",
                    "Re-enable Gatekeeper via 'sudo spctl --master-enable'.",
                    hostname,
                )
            )

    if shutil.which("csrutil"):
        rc, out, _ = run_cmd(["csrutil", "status"])
        if rc == 0 and "disabled" in out.lower():
            findings.append(
                make_finding(
                    "macOS System Integrity Protection (SIP) disabled",
                    "critical",
                    "SIP is disabled, reducing kernel and system directory protection.",
                    "Reboot into macOS Recovery and run 'csrutil enable'.",
                    hostname,
                )
            )

    if shutil.which("fdesetup"):
        rc, out, _ = run_cmd(["fdesetup", "status"])
        if rc == 0 and "filevault is off" in out.lower():
            findings.append(
                make_finding(
                    "macOS FileVault disk encryption is OFF",
                    "high",
                    "Full-disk encryption is disabled.",
                    "Enable FileVault in System Settings -> Privacy & Security -> FileVault.",
                    hostname,
                )
            )

    if shutil.which("brew"):
        rc, out, _ = run_cmd(["brew", "outdated", "--json=v2"], timeout=20)
        if rc == 0 and out:
            try:
                data = json.loads(out)
                formulae = data.get("formulae", [])
                os_pkgs = len(formulae) + len(data.get("casks", []))
                for item in formulae[:15]:
                    name = str(item.get("name", ""))
                    if not name or not SAFE_PKG_RE.fullmatch(name):
                        continue
                    installed = ", ".join(item.get("installed_versions", []))
                    current = str(item.get("current_version", "latest"))
                    findings.append(
                        make_finding(
                            f"Outdated Homebrew formula: {name} ({installed} -> {current})",
                            "low",
                            f"Package '{name}' is behind upstream release {current}.",
                            f"Upgrade with 'brew upgrade {name}'.",
                            hostname,
                            evidence={"package": name, "installed": installed, "latest": current},
                        )
                    )
                    rems.append(
                        {
                            "id": f"brew-upgrade-{name}",
                            "title": f"Upgrade Homebrew formula '{name}'",
                            "ecosystem": "homebrew",
                            "package": name,
                            "command": ["brew", "upgrade", name],
                            "display_command": f"brew upgrade {name}",
                            "requires_admin": False,
                            "auto_applicable": True,
                            "risk_note": "Upgrades Homebrew package.",
                        }
                    )
            except ValueError:
                pass

    return findings, rems, os_pkgs


def scan_windows(hostname: str) -> tuple[list[dict[str, Any]], list[dict[str, Any]], int]:
    findings: list[dict[str, Any]] = []
    rems: list[dict[str, Any]] = []
    os_pkgs = 0

    ps = shutil.which("powershell") or shutil.which("pwsh")
    if ps:
        rc, out, _ = run_cmd(
            [ps, "-NoProfile", "-Command", "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json"]
        )
        if rc == 0 and out:
            try:
                profiles = json.loads(out)
                if isinstance(profiles, dict):
                    profiles = [profiles]
                for prof in profiles:
                    if prof.get("Enabled") in (False, 0, "False"):
                        pname = str(prof.get("Name", "Unknown"))
                        findings.append(
                            make_finding(
                                f"Windows Firewall profile '{pname}' is disabled",
                                "high",
                                f"Firewall profile '{pname}' is disabled on {hostname}.",
                                f"Enable firewall profile '{pname}' via Set-NetFirewallProfile.",
                                hostname,
                            )
                        )
            except ValueError:
                pass

        rc, out, _ = run_cmd(
            [ps, "-NoProfile", "-Command", "Get-MpComputerStatus | Select-Object RealTimeProtectionEnabled | ConvertTo-Json"]
        )
        if rc == 0 and out:
            try:
                st = json.loads(out)
                if st.get("RealTimeProtectionEnabled") is False:
                    findings.append(
                        make_finding(
                            "Windows Defender Real-Time Protection disabled",
                            "critical",
                            f"Microsoft Defender Real-Time Protection is OFF on {hostname}.",
                            "Enable Microsoft Defender Real-Time Protection immediately.",
                            hostname,
                        )
                    )
            except ValueError:
                pass

        rc, out, _ = run_cmd(
            [ps, "-NoProfile", "-Command", "(Get-SmbServerConfiguration).EnableSMB1Protocol"]
        )
        if rc == 0 and out.lower() == "true":
            findings.append(
                make_finding(
                    "Legacy SMBv1 protocol enabled on Windows",
                    "critical",
                    "SMBv1 is deprecated and exposed to severe legacy vulnerabilities.",
                    "Disable SMBv1 via 'Set-SmbServerConfiguration -EnableSMB1Protocol $false'.",
                    hostname,
                )
            )

    if shutil.which("winget"):
        rc, out, _ = run_cmd(["winget", "upgrade", "--accept-source-agreements"], timeout=20)
        if rc == 0 and out:
            for line in out.splitlines():
                parts = re.split(r"\s{2,}", line.strip())
                if len(parts) >= 4 and "." in parts[1] and SAFE_PKG_RE.fullmatch(parts[1]):
                    pkg_id = parts[1]
                    os_pkgs += 1
                    findings.append(
                        make_finding(
                            f"Outdated Windows package: {pkg_id}",
                            "low",
                            f"winget reports update for '{pkg_id}' ({parts[2]} -> {parts[3]}).",
                            f"Upgrade with 'winget upgrade --id {pkg_id} --exact'.",
                            hostname,
                        )
                    )
                    rems.append(
                        {
                            "id": f"winget-upgrade-{pkg_id}",
                            "title": f"Upgrade Windows package '{pkg_id}'",
                            "ecosystem": "winget",
                            "package": pkg_id,
                            "command": ["winget", "upgrade", "--id", pkg_id, "--exact", "--accept-package-agreements"],
                            "display_command": f"winget upgrade --id {pkg_id} --exact",
                            "requires_admin": False,
                            "auto_applicable": True,
                            "risk_note": "Upgrades package via winget.",
                        }
                    )

    return findings, rems, os_pkgs


def scan_listening_ports(hostname: str, os_name: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, int]] = set()
    if os_name in ("Darwin", "Linux") and shutil.which("lsof"):
        rc, out, _ = run_cmd(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
        if rc == 0:
            for line in out.splitlines()[1:]:
                m = re.search(r"([*\[\]0-9a-fA-F.:]+):(\d+)\s+\(LISTEN\)", line)
                if not m:
                    continue
                addr, port = m.group(1), int(m.group(2))
                if port in RISKY_PORTS and addr in ("*", "0.0.0.0", "[::]", "::") and (addr, port) not in seen:
                    seen.add((addr, port))
                    svc, sev, rec = RISKY_PORTS[port]
                    findings.append(
                        make_finding(
                            f"Sensitive service '{svc}' listening on all interfaces (:{port})",
                            sev,
                            f"Host {hostname} exposes port {port} ({svc}) on '{addr}'.",
                            rec,
                            hostname,
                            destination=f"{addr}:{port}",
                            protocol="TCP",
                        )
                    )
    elif os_name == "Windows" and shutil.which("netstat"):
        rc, out, _ = run_cmd(["netstat", "-ano", "-p", "TCP"])
        if rc == 0:
            for line in out.splitlines():
                if "LISTENING" not in line:
                    continue
                parts = line.split()
                if len(parts) < 4 or ":" not in parts[1]:
                    continue
                addr, port_str = parts[1].rsplit(":", 1)
                if not port_str.isdigit():
                    continue
                port = int(port_str)
                if port in RISKY_PORTS and addr in ("0.0.0.0", "[::]") and (addr, port) not in seen:
                    seen.add((addr, port))
                    svc, sev, rec = RISKY_PORTS[port]
                    findings.append(
                        make_finding(
                            f"Sensitive service '{svc}' listening on all interfaces (:{port})",
                            sev,
                            f"Windows host {hostname} exposes port {port} ({svc}) on '{addr}'.",
                            rec,
                            hostname,
                            destination=f"{addr}:{port}",
                            protocol="TCP",
                        )
                    )
    return findings


def query_osv(hostname: str) -> tuple[int, list[dict[str, Any]], list[dict[str, Any]]]:
    pkgs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for dist in importlib.metadata.distributions():
        name = dist.metadata.get("Name")
        ver = dist.version
        if not name or not ver:
            continue
        if name.lower() in seen or name.lower() == "jn-cyber-labs":
            continue
        seen.add(name.lower())
        pkgs.append((name, ver))
        if len(pkgs) >= 80:
            break

    if not pkgs:
        return 0, [], []

    payload = json.dumps(
        {"queries": [{"version": v, "package": {"name": n, "ecosystem": "PyPI"}} for n, v in pkgs]}
    ).encode("utf-8")
    req = urllib.request.Request(
        OSV_BATCH_URL,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "jn-sentinel-standalone/0.1"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            results = json.loads(resp.read().decode("utf-8")).get("results", [])
    except (urllib.error.URLError, TimeoutError, ValueError):
        return len(pkgs), [], []

    findings: list[dict[str, Any]] = []
    rems: list[dict[str, Any]] = []
    for (name, ver), entry in zip(pkgs, results):
        vulns = entry.get("vulns") or []
        if not vulns:
            continue
        ids = [str(v.get("id", "UNKNOWN")) for v in vulns[:5]]
        findings.append(
            make_finding(
                f"Known vulnerability in Python package {name}=={ver}",
                "high",
                f"OSV.dev reported {len(vulns)} advisory/CVE(s): {', '.join(ids)}.",
                f"Upgrade '{name}' via pip.",
                hostname,
                evidence={"package": name, "version": ver, "advisories": ids},
            )
        )
        if SAFE_PKG_RE.fullmatch(name):
            rems.append(
                {
                    "id": f"pip-upgrade-{name.lower()}",
                    "title": f"Patch Python package '{name}' ({ver})",
                    "ecosystem": "pip",
                    "package": name,
                    "command": [sys.executable, "-m", "pip", "install", "--upgrade", name],
                    "display_command": f"pip install --upgrade {name}",
                    "requires_admin": False,
                    "auto_applicable": True,
                    "risk_note": "Upgrades package in active Python environment.",
                }
            )
    return len(pkgs), findings, rems


def push_report(url: str, report: dict[str, Any]) -> None:
    endpoint = f"{url.rstrip('/')}/api/sentinel/ingest"
    req = urllib.request.Request(
        endpoint,
        data=json.dumps(report).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        body = resp.read().decode("utf-8")
        print(f"[OK] Pushed report to {endpoint}: {body}")


def main() -> None:
    parser = argparse.ArgumentParser(description="JN Sentinel Standalone Host Vulnerability Scanner")
    parser.add_argument("--no-cves", action="store_true", help="Skip online OSV.dev CVE lookup.")
    parser.add_argument("--push", default=None, help="Push report to JN Nexus AI URL (e.g. http://192.168.1.183:8000).")
    parser.add_argument("--out", default=None, help="Output JSON report file path.")
    args = parser.parse_args()

    hostname = socket.gethostname()
    os_name = platform.system()
    findings: list[dict[str, Any]] = []
    rems: list[dict[str, Any]] = []
    os_pkgs = 0

    print(f"[JN Sentinel Standalone] Scanning {hostname} ({os_name} {platform.release()} {platform.machine()})...")

    if os_name == "Darwin":
        f, r, os_pkgs = scan_macos(hostname)
        findings.extend(f)
        rems.extend(r)
    elif os_name == "Windows":
        f, r, os_pkgs = scan_windows(hostname)
        findings.extend(f)
        rems.extend(r)

    findings.extend(scan_listening_ports(hostname, os_name))

    py_pkgs = 0
    if not args.no_cves:
        py_pkgs, cf, cr = query_osv(hostname)
        findings.extend(cf)
        rems.extend(cr)

    report = {
        "host": {
            "hostname": hostname,
            "os_name": os_name,
            "os_release": platform.release(),
            "os_version": platform.version(),
            "architecture": platform.machine(),
            "python_version": platform.python_version(),
            "local_ip": local_ip(),
        },
        "scanned_at": now_iso(),
        "checked_python_packages": py_pkgs,
        "checked_os_packages": os_pkgs,
        "cve_lookup_enabled": not args.no_cves,
        "findings": findings,
        "remediations": rems,
    }

    out_path = Path(args.out or f"jn-sentinel-report-{hostname}.json")
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print(f"Summary: {len(findings)} finding(s), {len(rems)} remediation action(s), {py_pkgs} Python pkgs checked.")
    for item in findings:
        print(f"  [{item['severity'].upper()}] {item['title']}")
    print(f"Saved report: {out_path.resolve()}")

    if args.push:
        try:
            push_report(args.push, report)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            print(f"[ERROR] Failed to push report: {exc}", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
