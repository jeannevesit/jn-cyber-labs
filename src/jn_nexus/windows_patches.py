"""Validate Windows Update reports and convert their observations into findings."""

from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, Field, StringConstraints

from jn_core.models import Finding, Severity

TOOL_NAME = "jn-windows-update"
MAX_REPORT_BYTES = 2 * 1024 * 1024
Label = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=512)]
HostName = Annotated[str, StringConstraints(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9.-]{0,252}$")]
KBNumber = Annotated[str, StringConstraints(pattern=r"^[0-9]{1,12}$")]

MSRC_SEVERITIES = {
    "critical": Severity.CRITICAL,
    "important": Severity.HIGH,
    "moderate": Severity.MEDIUM,
    "low": Severity.LOW,
}


class ApplicableUpdate(BaseModel):
    title: Label
    update_id: UUID
    kb_ids: list[KBNumber] = Field(max_length=50)
    msrc_severity: str = Field(max_length=32)


class WindowsPatchReport(BaseModel):
    schema_version: Literal[1]
    hostname: HostName
    os_name: Label
    os_version: Label
    collected_at: AwareDatetime
    updates: list[ApplicableUpdate] = Field(max_length=2000)

    def findings(self) -> list[Finding]:
        system = f"{self.os_name} {self.os_version}"
        updates = {update.update_id: update for update in self.updates}
        findings = [
            Finding(
                tool=TOOL_NAME,
                title="Windows Update assessment",
                severity=Severity.INFO,
                source=self.hostname,
                description=f"Windows Update reported {len(updates)} applicable software updates.",
                evidence={"system": system, "applicable_updates": len(updates)},
                timestamp=self.collected_at,
            )
        ]
        for update in updates.values():
            findings.append(
                Finding(
                    tool=TOOL_NAME,
                    title=update.title,
                    severity=MSRC_SEVERITIES.get(update.msrc_severity.strip().lower(), Severity.INFO),
                    source=self.hostname,
                    description=f"Reported as applicable by Windows Update on {system}.",
                    evidence={
                        "update_id": str(update.update_id),
                        "kb_ids": update.kb_ids,
                        "msrc_severity": update.msrc_severity,
                    },
                    recommendation="Review the update in Windows Update or your WSUS console.",
                    timestamp=self.collected_at,
                )
            )
        return findings
