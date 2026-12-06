"""Tests for JN Sentinel host scanner, allowlisted patcher, and Nexus ingestion API."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from jn_core.models import Finding, Severity
from jn_nexus.app import app
from jn_sentinel.models import HostProfile, HostScanReport, RemediationAction
from jn_sentinel.patcher import (
    UnsafePatchActionError,
    execute_remediation,
    validate_remediation_action,
)

client = TestClient(app)


def test_patch_allowlist_blocks_injection_and_admin_commands() -> None:
    unsafe_cmd = RemediationAction(
        id="bad-1",
        title="Malicious test",
        ecosystem="homebrew",
        package="foo;whoami",
        command=["brew", "upgrade", "foo;whoami"],
        display_command="brew upgrade foo;whoami",
        auto_applicable=True,
    )
    with pytest.raises(UnsafePatchActionError):
        validate_remediation_action(unsafe_cmd)

    admin_action = RemediationAction(
        id="admin-1",
        title="Manual firewall toggle",
        ecosystem="os",
        command=["sudo", "socketfilterfw", "--setglobalstate", "on"],
        display_command="sudo socketfilterfw --setglobalstate on",
        requires_admin=True,
        auto_applicable=False,
    )
    with pytest.raises(UnsafePatchActionError):
        validate_remediation_action(admin_action)


def test_patch_dry_run_logs_without_executing(tmp_path: Path) -> None:
    action = RemediationAction(
        id="brew-upgrade-git",
        title="Upgrade git",
        ecosystem="homebrew",
        package="git",
        command=["brew", "upgrade", "git"],
        display_command="brew upgrade git",
        auto_applicable=True,
    )
    audit_file = tmp_path / "patch-audit.jsonl"
    result = execute_remediation(action, dry_run=True, audit_log=audit_file)
    assert result.dry_run is True
    assert result.executed is False
    assert result.success is True
    assert audit_file.exists()
    assert "brew-upgrade-git" in audit_file.read_text(encoding="utf-8")


def test_sentinel_ingest_remote_windows_server() -> None:
    win_report = HostScanReport(
        host=HostProfile(
            hostname="WIN-LAB-SRV01",
            os_name="Windows",
            os_release="11",
            os_version="10.0.22631",
            architecture="AMD64",
            python_version="3.12.4",
            local_ip="192.168.64.15",
        ),
        checked_python_packages=12,
        checked_os_packages=1,
        findings=[
            Finding(
                tool="jn-sentinel",
                title="Legacy SMBv1 protocol enabled on Windows",
                severity=Severity.CRITICAL,
                description="SMBv1 is enabled on WIN-LAB-SRV01.",
                source="WIN-LAB-SRV01",
                recommendation="Disable SMBv1 via Set-SmbServerConfiguration.",
            )
        ],
    )
    resp = client.post("/api/sentinel/ingest", json=win_report.model_dump(mode="json"))
    assert resp.status_code == 200
    assert resp.json()["hostname"] == "WIN-LAB-SRV01"

    hosts = client.get("/api/sentinel/hosts")
    assert hosts.status_code == 200
    assert any(h["host"]["hostname"] == "WIN-LAB-SRV01" for h in hosts.json())


def test_sentinel_download_endpoints() -> None:
    listing = client.get("/api/sentinel/downloads")
    assert listing.status_code == 200
    artifacts = {a["id"]: a for a in listing.json()["artifacts"]}
    assert "macos-app-zip" in artifacts
    assert "windows-arm64-zip" in artifacts
    assert "windows-ps1" in artifacts
    assert "universal-py" in artifacts

    ps1 = client.get("/api/sentinel/download/windows-ps1")
    assert ps1.status_code == 200
    assert b"JN Sentinel" in ps1.content

    py_agent = client.get("/api/sentinel/download/universal-py")
    assert py_agent.status_code == 200
    assert b"OSV_BATCH_URL" in py_agent.content

    missing = client.get("/api/sentinel/download/not-real")
    assert missing.status_code == 404
