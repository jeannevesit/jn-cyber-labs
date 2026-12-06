"""Read-only cross-platform host posture, port, package & OSV.dev CVE scanner."""

from __future__ import annotations

import importlib.metadata
import json
import platform
import re
import shutil
import socket
import subprocess
import sys

import httpx

from jn_core.models import Finding, Severity
from jn_sentinel.models import HostProfile, HostScanReport, RemediationAction

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
SAFE_PKG_RE = re.compile(r"^[A-Za-z0-9._@+-]+$")
SAFE_WINGET_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._+-]*\.[A-Za-z0-9._+-]+$")

RISKY_LISTENING_PORTS: dict[int, tuple[str, Severity, str]] = {
    21: ("FTP", Severity.HIGH, "Disable FTP and migrate to SFTP."),
    23: ("Telnet", Severity.CRITICAL, "Disable Telnet immediately and use SSH."),
    445: ("SMB", Severity.HIGH, "Restrict SMB to private segmented interfaces and enforce SMBv3 signing."),
    3306: ("MySQL", Severity.HIGH, "Bind MySQL to 127.0.0.1 or private VPC subnet only."),
    3389: ("RDP", Severity.HIGH, "Restrict RDP behind VPN/IAP and enforce Network Level Authentication + MFA."),
    5432: ("PostgreSQL", Severity.HIGH, "Bind PostgreSQL to localhost or private subnet with TLS."),
    5900: ("VNC", Severity.HIGH, "Disable public VNC or tunnel strictly over SSH/VPN."),
    6379: ("Redis", Severity.CRITICAL, "Bind Redis to 127.0.0.1 and require AUTH/ACL."),
}


def _run_readonly(cmd: list[str], timeout: int = 12) -> tuple[int, str, str]:
    """Execute a fixed read-only command safely with shell=False."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout.strip(), proc.stderr.strip()
    except (OSError, subprocess.TimeoutExpired) as exc:
        return -1, "", str(exc)


def _get_local_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.connect(("10.255.255.255", 1))
            return str(sock.getsockname()[0])
    except OSError:
        return "127.0.0.1"


def collect_host_profile() -> HostProfile:
    """Gather basic OS and architecture metadata for the current host."""
    return HostProfile(
        hostname=socket.gethostname(),
        os_name=platform.system(),
        os_release=platform.release(),
        os_version=platform.version(),
        architecture=platform.machine(),
        python_version=platform.python_version(),
        local_ip=_get_local_ip(),
    )


def _scan_macos_posture(
    hostname: str,
) -> tuple[list[Finding], list[RemediationAction], int]:
    """Inspect macOS security controls and outdated Homebrew packages."""
    findings: list[Finding] = []
    remediations: list[RemediationAction] = []
    checked_os_pkgs = 0

    # 1. Application Firewall
    fw_bin = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    if shutil.which(fw_bin) or shutil.which("socketfilterfw"):
        rc, out, _ = _run_readonly([fw_bin, "--getglobalstate"])
        if rc == 0 and ("disabled" in out.lower() or "state = 0" in out.lower()):
            findings.append(
                Finding(
                    tool="jn-sentinel",
                    title="macOS Application Firewall is disabled",
                    severity=Severity.HIGH,
                    description=f"socketfilterfw reports firewall disabled on {hostname}: '{out}'.",
                    source=hostname,
                    recommendation="Enable the macOS Firewall in System Settings -> Network -> Firewall.",
                )
            )
            remediations.append(
                RemediationAction(
                    id="macos-enable-firewall",
                    title="Enable macOS Application Firewall (manual admin step)",
                    ecosystem="os",
                    command=["sudo", fw_bin, "--setglobalstate", "on"],
                    display_command=f"sudo {fw_bin} --setglobalstate on",
                    requires_admin=True,
                    auto_applicable=False,
                    risk_note="Requires administrator privileges; run manually in Terminal.",
                )
            )

    # 2. Gatekeeper
    if shutil.which("spctl"):
        rc, out, err = _run_readonly(["spctl", "--status"])
        combined = f"{out} {err}".lower()
        if rc == 0 and "assessments disabled" in combined:
            findings.append(
                Finding(
                    tool="jn-sentinel",
                    title="macOS Gatekeeper assessments disabled",
                    severity=Severity.HIGH,
                    description="Gatekeeper is disabled, allowing unsigned binaries to execute without warning.",
                    source=hostname,
                    recommendation="Re-enable Gatekeeper with 'sudo spctl --master-enable'.",
                )
            )

    # 3. System Integrity Protection (SIP)
    if shutil.which("csrutil"):
        rc, out, _ = _run_readonly(["csrutil", "status"])
        if rc == 0 and "disabled" in out.lower():
            findings.append(
                Finding(
                    tool="jn-sentinel",
                    title="macOS System Integrity Protection (SIP) disabled",
                    severity=Severity.CRITICAL,
                    description="SIP is disabled, reducing kernel and system directory tamper protection.",
                    source=hostname,
                    recommendation="Reboot into macOS Recovery and run 'csrutil enable'.",
                )
            )

    # 4. FileVault disk encryption
    if shutil.which("fdesetup"):
        rc, out, _ = _run_readonly(["fdesetup", "status"])
        if rc == 0 and "filevault is off" in out.lower():
            findings.append(
                Finding(
                    tool="jn-sentinel",
                    title="macOS FileVault disk encryption is OFF",
                    severity=Severity.HIGH,
                    description="Full-disk encryption is disabled, exposing local data if the laptop is lost or stolen.",
                    source=hostname,
                    recommendation="Enable FileVault in System Settings -> Privacy & Security -> FileVault.",
                )
            )

    # 5. Outdated Homebrew packages
    if shutil.which("brew"):
        rc, out, _ = _run_readonly(["brew", "outdated", "--json=v2"], timeout=20)
        if rc == 0 and out:
            try:
                data = json.loads(out)
                formulae = data.get("formulae", [])
                casks = data.get("casks", [])
                checked_os_pkgs = len(formulae) + len(casks)
                for item in formulae[:15]:
                    name = str(item.get("name", ""))
                    if not name or not SAFE_PKG_RE.fullmatch(name):
                        continue
                    installed = ", ".join(item.get("installed_versions", []))
                    current = str(item.get("current_version", "latest"))
                    findings.append(
                        Finding(
                            tool="jn-sentinel",
                            title=f"Outdated Homebrew formula: {name} ({installed} -> {current})",
                            severity=Severity.LOW,
                            description=f"Package '{name}' is behind upstream release {current}.",
                            source=hostname,
                            evidence={"package": name, "installed": installed, "latest": current},
                            recommendation=f"Upgrade with 'brew upgrade {name}'.",
                        )
                    )
                    remediations.append(
                        RemediationAction(
                            id=f"brew-upgrade-{name}",
                            title=f"Upgrade Homebrew formula '{name}' ({installed} -> {current})",
                            ecosystem="homebrew",
                            package=name,
                            command=["brew", "upgrade", name],
                            display_command=f"brew upgrade {name}",
                            requires_admin=False,
                            auto_applicable=True,
                            risk_note="Upgrades formula in Homebrew; verify dependent tools after upgrade.",
                        )
                    )
            except ValueError:
                pass

    return findings, remediations, checked_os_pkgs


def _scan_windows_posture(
    hostname: str,
) -> tuple[list[Finding], list[RemediationAction], int]:
    """Inspect Windows Defender, Firewall, SMBv1, and winget updates safely."""
    findings: list[Finding] = []
    remediations: list[RemediationAction] = []
    checked_os_pkgs = 0

    ps = shutil.which("powershell") or shutil.which("pwsh")
    if ps:
        # Windows Firewall profiles
        rc, out, _ = _run_readonly(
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
                            Finding(
                                tool="jn-sentinel",
                                title=f"Windows Firewall profile '{pname}' is disabled",
                                severity=Severity.HIGH,
                                description=f"Firewall profile '{pname}' is disabled on {hostname}.",
                                source=hostname,
                                recommendation=f"Enable Windows Firewall profile '{pname}' via Set-NetFirewallProfile.",
                            )
                        )
            except ValueError:
                pass

        # Windows Defender Real-Time Protection
        rc, out, _ = _run_readonly(
            [
                ps,
                "-NoProfile",
                "-Command",
                "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled | ConvertTo-Json",
            ]
        )
        if rc == 0 and out:
            try:
                status = json.loads(out)
                if status.get("RealTimeProtectionEnabled") is False:
                    findings.append(
                        Finding(
                            tool="jn-sentinel",
                            title="Windows Defender Real-Time Protection disabled",
                            severity=Severity.CRITICAL,
                            description=f"Defender real-time protection is OFF on {hostname}.",
                            source=hostname,
                            recommendation="Re-enable Microsoft Defender Real-Time Protection immediately.",
                        )
                    )
            except ValueError:
                pass

        # SMBv1 legacy protocol check
        rc, out, _ = _run_readonly(
            [ps, "-NoProfile", "-Command", "(Get-SmbServerConfiguration).EnableSMB1Protocol"]
        )
        if rc == 0 and out.strip().lower() == "true":
            findings.append(
                Finding(
                    tool="jn-sentinel",
                    title="Legacy SMBv1 protocol enabled on Windows",
                    severity=Severity.CRITICAL,
                    description="SMBv1 is deprecated and exposed to severe legacy vulnerabilities (e.g. EternalBlue).",
                    source=hostname,
                    recommendation="Disable SMBv1 via 'Set-SmbServerConfiguration -EnableSMB1Protocol $false'.",
                )
            )

    if shutil.which("winget"):
        rc, out, _ = _run_readonly(["winget", "upgrade", "--accept-source-agreements"], timeout=20)
        if rc == 0 and out:
            for line in out.splitlines():
                parts = re.split(r"\s{2,}", line.strip())
                if (
                    len(parts) >= 4
                    and SAFE_WINGET_ID_RE.fullmatch(parts[1])
                    and not re.fullmatch(r"\d+(\.\d+)+", parts[1])
                ):
                    pkg_id = parts[1]
                    checked_os_pkgs += 1
                    findings.append(
                        Finding(
                            tool="jn-sentinel",
                            title=f"Outdated Windows package: {pkg_id}",
                            severity=Severity.LOW,
                            description=f"winget reports an available update for '{pkg_id}' ({parts[2]} -> {parts[3]}).",
                            source=hostname,
                            recommendation=f"Upgrade with 'winget upgrade --id {pkg_id} --exact'.",
                        )
                    )
                    remediations.append(
                        RemediationAction(
                            id=f"winget-upgrade-{pkg_id}",
                            title=f"Upgrade Windows package '{pkg_id}'",
                            ecosystem="winget",
                            package=pkg_id,
                            command=["winget", "upgrade", "--id", pkg_id, "--exact", "--accept-package-agreements"],
                            display_command=f"winget upgrade --id {pkg_id} --exact",
                            requires_admin=False,
                            auto_applicable=True,
                        )
                    )

    return findings, remediations, checked_os_pkgs


def _scan_local_listening_ports(hostname: str, os_name: str) -> list[Finding]:
    """Check locally bound listening TCP sockets for risky exposed services."""
    findings: list[Finding] = []
    seen: set[tuple[str, int]] = set()

    if os_name in ("Darwin", "Linux") and shutil.which("lsof"):
        rc, out, _ = _run_readonly(["lsof", "-nP", "-iTCP", "-sTCP:LISTEN"])
        if rc == 0:
            for line in out.splitlines()[1:]:
                match = re.search(r"([*\[\]0-9a-fA-F.:]+):(\d+)\s+\(LISTEN\)", line)
                if not match:
                    continue
                addr, port_str = match.group(1), match.group(2)
                port = int(port_str)
                is_wildcard = addr in ("*", "0.0.0.0", "[::]", "::")
                if port in RISKY_LISTENING_PORTS and is_wildcard and (addr, port) not in seen:
                    seen.add((addr, port))
                    svc, sev, rec = RISKY_LISTENING_PORTS[port]
                    findings.append(
                        Finding(
                            tool="jn-sentinel",
                            title=f"Sensitive service '{svc}' listening on all interfaces (:{port})",
                            severity=sev,
                            description=f"Host {hostname} has port {port} ({svc}) bound to '{addr}'.",
                            source=hostname,
                            destination=f"{addr}:{port}",
                            protocol="TCP",
                            recommendation=rec,
                        )
                    )
    elif os_name == "Windows" and shutil.which("netstat"):
        rc, out, _ = _run_readonly(["netstat", "-ano", "-p", "TCP"])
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
                if port in RISKY_LISTENING_PORTS and addr in ("0.0.0.0", "[::]") and (addr, port) not in seen:
                    seen.add((addr, port))
                    svc, sev, rec = RISKY_LISTENING_PORTS[port]
                    findings.append(
                        Finding(
                            tool="jn-sentinel",
                            title=f"Sensitive service '{svc}' listening on all interfaces (:{port})",
                            severity=sev,
                            description=f"Windows host {hostname} has port {port} ({svc}) bound to '{addr}'.",
                            source=hostname,
                            destination=f"{addr}:{port}",
                            protocol="TCP",
                            recommendation=rec,
                        )
                    )

    return findings


def _query_osv_python_cves(
    hostname: str,
    max_packages: int = 80,
) -> tuple[int, list[Finding], list[RemediationAction]]:
    """Query Google's public OSV.dev API for known CVEs in installed Python packages."""
    packages: list[tuple[str, str]] = []
    seen_names: set[str] = set()
    for dist in importlib.metadata.distributions():
        name = dist.metadata.get("Name")
        version = dist.version
        if not name or not version:
            continue
        key = name.lower()
        if key in seen_names or key == "jn-cyber-labs":
            continue
        seen_names.add(key)
        packages.append((name, version))
        if len(packages) >= max_packages:
            break

    if not packages:
        return 0, [], []

    queries = [
        {"version": ver, "package": {"name": name, "ecosystem": "PyPI"}}
        for name, ver in packages
    ]

    try:
        response = httpx.post(OSV_BATCH_URL, json={"queries": queries}, timeout=10.0)
        response.raise_for_status()
        results = response.json().get("results", [])
    except (httpx.HTTPError, ValueError):
        return len(packages), [], []

    findings: list[Finding] = []
    remediations: list[RemediationAction] = []

    for (pkg_name, pkg_ver), entry in zip(packages, results, strict=False):
        vulns = entry.get("vulns") or []
        if not vulns:
            continue
        vuln_ids = [str(v.get("id", "UNKNOWN")) for v in vulns[:5]]
        findings.append(
            Finding(
                tool="jn-sentinel",
                title=f"Known vulnerability in Python package {pkg_name}=={pkg_ver}",
                severity=Severity.HIGH,
                description=(
                    f"OSV.dev reported {len(vulns)} known advisory/CVE(s) for "
                    f"{pkg_name} {pkg_ver}: {', '.join(vuln_ids)}."
                ),
                source=hostname,
                evidence={"package": pkg_name, "version": pkg_ver, "advisories": vuln_ids},
                recommendation=f"Upgrade '{pkg_name}' to a patched release via pip.",
            )
        )
        if SAFE_PKG_RE.fullmatch(pkg_name):
            remediations.append(
                RemediationAction(
                    id=f"pip-upgrade-{pkg_name.lower()}",
                    title=f"Patch Python package '{pkg_name}' (currently {pkg_ver})",
                    ecosystem="pip",
                    package=pkg_name,
                    command=[sys.executable, "-m", "pip", "install", "--upgrade", pkg_name],
                    display_command=f"pip install --upgrade {pkg_name}",
                    requires_admin=False,
                    auto_applicable=True,
                    risk_note="Upgrades package inside the active Python environment; re-run tests afterward.",
                )
            )

    return len(packages), findings, remediations


def scan_local_host(check_cves: bool = True) -> HostScanReport:
    """Run a complete local defensive posture & vulnerability scan."""
    host = collect_host_profile()
    findings: list[Finding] = []
    remediations: list[RemediationAction] = []
    checked_os_pkgs = 0

    if host.os_name == "Darwin":
        os_findings, os_rems, checked_os_pkgs = _scan_macos_posture(host.hostname)
        findings.extend(os_findings)
        remediations.extend(os_rems)
    elif host.os_name == "Windows":
        os_findings, os_rems, checked_os_pkgs = _scan_windows_posture(host.hostname)
        findings.extend(os_findings)
        remediations.extend(os_rems)

    findings.extend(_scan_local_listening_ports(host.hostname, host.os_name))

    checked_py_pkgs = 0
    if check_cves:
        checked_py_pkgs, cve_findings, cve_rems = _query_osv_python_cves(host.hostname)
        findings.extend(cve_findings)
        remediations.extend(cve_rems)

    return HostScanReport(
        host=host,
        checked_python_packages=checked_py_pkgs,
        checked_os_packages=checked_os_pkgs,
        cve_lookup_enabled=check_cves,
        findings=findings,
        remediations=remediations,
    )
