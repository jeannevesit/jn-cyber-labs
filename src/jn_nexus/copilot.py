"""JN Nexus Copilot — Evidence correlation, remediation guidance & Markdown reporting."""

from __future__ import annotations

from collections import Counter
from datetime import UTC, datetime

from jn_core.models import Finding, Severity

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


class EvidenceStore:
    """In-memory session store aggregating findings across all JN Nexus modules."""

    def __init__(self) -> None:
        self._findings: list[Finding] = []

    def add_many(self, tool: str, findings: list[Finding], replace_tool: bool = True) -> None:
        """Store findings for a module, optionally replacing prior results for that tool."""
        if replace_tool:
            self._findings = [f for f in self._findings if f.tool != tool]
        self._findings.extend(findings)

    def clear(self) -> None:
        """Reset all stored session findings."""
        self._findings.clear()

    def list_findings(self) -> list[Finding]:
        """Return findings sorted by severity (Critical -> Info)."""
        return sorted(self._findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 99))

    def summary(self) -> dict[str, int]:
        """Compute severity counters for dashboard KPIs."""
        counts = Counter(f.severity.value for f in self._findings)
        return {
            "total": len(self._findings),
            "critical": counts.get("critical", 0),
            "high": counts.get("high", 0),
            "medium": counts.get("medium", 0),
            "low": counts.get("low", 0),
            "info": counts.get("info", 0),
        }


def answer_copilot_question(question: str, findings: list[Finding]) -> str:
    """Correlate active session findings and answer analyst questions deterministically."""
    if not findings:
        return (
            "No findings are loaded in the Evidence Store yet. Run an audit in any JN Nexus "
            "module (or load the JN Shark lab sample) so I can correlate risks and suggest priorities."
        )

    q = question.strip().lower()
    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    by_sev = Counter(f.severity.value for f in ordered)
    by_tool = Counter(f.tool for f in ordered)

    if any(word in q for word in ("priority", "first", "remediate", "fix", "prioridade", "corrigir")):
        top = ordered[:3]
        lines = ["Top remediation priorities based on severity correlation:"]
        for idx, item in enumerate(top, start=1):
            lines.append(
                f"{idx}. [{item.severity.value.upper()}] {item.title} ({item.tool}) — "
                f"{item.recommendation or item.description}"
            )
        return "\n".join(lines)

    if any(word in q for word in ("high", "critical", "critico", "alto", "severe")):
        urgent = [f for f in ordered if f.severity in (Severity.CRITICAL, Severity.HIGH)]
        if not urgent:
            return "Good news: no CRITICAL or HIGH findings are currently recorded in this session."
        lines = [f"Found {len(urgent)} CRITICAL/HIGH findings requiring immediate remediation:"]
        for item in urgent:
            lines.append(f"- [{item.severity.value.upper()}] {item.title} ({item.tool})")
        return "\n".join(lines)

    tools_summary = ", ".join(f"{tool} ({count})" for tool, count in sorted(by_tool.items()))
    top_finding = ordered[0]
    return (
        f"Correlated {len(ordered)} findings across {len(by_tool)} module(s): {tools_summary}.\n"
        f"Severity breakdown: {by_sev.get('critical', 0)} Critical, {by_sev.get('high', 0)} High, "
        f"{by_sev.get('medium', 0)} Medium, {by_sev.get('low', 0)} Low.\n"
        f"Highest-priority item: [{top_finding.severity.value.upper()}] {top_finding.title} — "
        f"{top_finding.recommendation or top_finding.description}"
    )


def generate_markdown_report(findings: list[Finding]) -> str:
    """Render a clean executive & technical Markdown security assessment report."""
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    ordered = sorted(findings, key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    counts = Counter(f.severity.value for f in ordered)

    lines = [
        "# JN Nexus AI — Security Assessment Report",
        "",
        f"**Generated:** {now}  ",
        "**Platform:** JN Cyber Labs · JN Nexus AI (Defensive Audit Mode)  ",
        (
            f"**Total Findings:** {len(ordered)} "
            f"(Critical: {counts.get('critical', 0)}, High: {counts.get('high', 0)}, "
            f"Medium: {counts.get('medium', 0)}, Low: {counts.get('low', 0)}, "
            f"Info: {counts.get('info', 0)})"
        ),
        "",
        "---",
        "",
        "## Findings & Remediation Summary",
        "",
    ]

    if not ordered:
        lines.append("_No security findings recorded in this session._")
        return "\n".join(lines) + "\n"

    for idx, item in enumerate(ordered, start=1):
        lines.extend(
            [
                f"### {idx}. [{item.severity.value.upper()}] {item.title}",
                f"- **Module:** `{item.tool}`",
                f"- **Description:** {item.description}",
            ]
        )
        if item.source or item.destination:
            lines.append(f"- **Scope / Flow:** `{item.source or '-'}` -> `{item.destination or '-'}`")
        if item.recommendation:
            lines.append(f"- **Recommendation:** {item.recommendation}")
        lines.append("")

    return "\n".join(lines)
