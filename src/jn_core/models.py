"""Shared domain models used across all JN Cyber Labs security tools."""

from __future__ import annotations

from datetime import UTC, datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Normalized finding severity levels."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Finding(BaseModel):
    """Unified security finding emitted by any JN Cyber Labs module."""

    tool: str = Field(..., description="Originating tool name, e.g. 'jn-shark'.")
    title: str = Field(..., description="Short, actionable finding title.")
    severity: Severity = Field(default=Severity.INFO)
    description: str = Field(..., description="Technical explanation of the observation.")
    source: str | None = Field(default=None, description="Source IP, host, or asset.")
    destination: str | None = Field(default=None, description="Destination IP, host, or endpoint.")
    protocol: str | None = Field(default=None, description="Observed protocol, e.g. HTTP, DNS.")
    evidence: dict[str, Any] = Field(default_factory=dict)
    recommendation: str | None = Field(default=None)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(UTC))


class TargetScope(BaseModel):
    """Authorized target scope definition enforced before active checks."""

    name: str = Field(default="local-lab")
    allowed_cidrs: list[str] = Field(
        default_factory=lambda: [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
        ]
    )
    allowed_hosts: list[str] = Field(default_factory=lambda: ["localhost"])
