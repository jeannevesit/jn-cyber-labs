"""Pydantic models for JN Sentinel host posture scans and patch plans."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, Field

from jn_core.models import Finding


class HostProfile(BaseModel):
    """Metadata describing the scanned endpoint."""

    hostname: str
    os_name: str
    os_release: str
    os_version: str
    architecture: str
    python_version: str
    local_ip: str = "127.0.0.1"


class RemediationAction(BaseModel):
    """A single allowlisted, human-approved remediation or patch step."""

    id: str
    title: str
    ecosystem: Literal["homebrew", "pip", "winget", "os", "config"]
    package: str | None = None
    command: list[str] = Field(default_factory=list)
    display_command: str
    requires_admin: bool = False
    auto_applicable: bool = False
    risk_note: str = "Review impact before applying on production hosts."


class PatchExecutionResult(BaseModel):
    """Audit record returned after previewing or applying a remediation action."""

    action_id: str
    display_command: str
    dry_run: bool
    executed: bool
    success: bool
    return_code: int | None = None
    output: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class HostScanReport(BaseModel):
    """Complete defensive posture, CVE, and remediation report for a host."""

    host: HostProfile
    scanned_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    checked_python_packages: int = 0
    checked_os_packages: int = 0
    cve_lookup_enabled: bool = True
    findings: list[Finding] = Field(default_factory=list)
    remediations: list[RemediationAction] = Field(default_factory=list)
