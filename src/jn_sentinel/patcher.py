"""Allowlisted, human-in-the-loop patch execution engine with audit logging."""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

from jn_sentinel.models import PatchExecutionResult, RemediationAction

SAFE_PKG_RE = re.compile(r"^[A-Za-z0-9._@+-]+$")
DEFAULT_AUDIT_LOG = Path("reports/patch-audit.jsonl")


class UnsafePatchActionError(ValueError):
    """Raised when a remediation action violates the strict execution allowlist."""


def validate_remediation_action(action: RemediationAction) -> None:
    """Ensure only strictly allowlisted package-upgrade commands can execute."""
    if not action.auto_applicable or action.requires_admin:
        raise UnsafePatchActionError(
            f"Action '{action.id}' requires manual administrator execution and cannot be auto-applied."
        )

    cmd = action.command
    if not cmd:
        raise UnsafePatchActionError(f"Action '{action.id}' has an empty command.")

    if action.ecosystem == "homebrew":
        if len(cmd) != 3 or cmd[0] != "brew" or cmd[1] != "upgrade" or not SAFE_PKG_RE.fullmatch(cmd[2]):
            raise UnsafePatchActionError(f"Blocked non-allowlisted Homebrew command: {cmd}")
        return

    if action.ecosystem == "pip":
        valid_pip = (
            len(cmd) == 6
            and cmd[0] == sys.executable
            and cmd[1:5] == ["-m", "pip", "install", "--upgrade"]
            and bool(SAFE_PKG_RE.fullmatch(cmd[5]))
        )
        if not valid_pip:
            raise UnsafePatchActionError(f"Blocked non-allowlisted pip command: {cmd}")
        return

    if action.ecosystem == "winget":
        valid_winget = (
            len(cmd) >= 4
            and cmd[0] == "winget"
            and cmd[1] == "upgrade"
            and cmd[2] == "--id"
            and bool(SAFE_PKG_RE.fullmatch(cmd[3]))
        )
        if not valid_winget:
            raise UnsafePatchActionError(f"Blocked non-allowlisted winget command: {cmd}")
        return

    raise UnsafePatchActionError(f"Ecosystem '{action.ecosystem}' is not allowlisted for auto-apply.")


def _append_audit_log(result: PatchExecutionResult, audit_log: Path) -> None:
    try:
        audit_log.parent.mkdir(parents=True, exist_ok=True)
        with audit_log.open("a", encoding="utf-8") as handle:
            handle.write(result.model_dump_json() + "\n")
    except OSError:
        pass


def execute_remediation(
    action: RemediationAction,
    dry_run: bool = True,
    audit_log: Path = DEFAULT_AUDIT_LOG,
) -> PatchExecutionResult:
    """Preview (dry-run) or execute an allowlisted remediation action with shell=False."""
    if dry_run:
        result = PatchExecutionResult(
            action_id=action.id,
            display_command=action.display_command,
            dry_run=True,
            executed=False,
            success=True,
            output=f"[DRY-RUN] Would execute: {action.display_command}",
        )
        _append_audit_log(result, audit_log)
        return result

    validate_remediation_action(action)

    try:
        proc = subprocess.run(
            action.command,
            capture_output=True,
            text=True,
            timeout=180,
            check=False,
        )
        combined = "\n".join(part for part in (proc.stdout.strip(), proc.stderr.strip()) if part)
        result = PatchExecutionResult(
            action_id=action.id,
            display_command=action.display_command,
            dry_run=False,
            executed=True,
            success=proc.returncode == 0,
            return_code=proc.returncode,
            output=combined[:2000],
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        result = PatchExecutionResult(
            action_id=action.id,
            display_command=action.display_command,
            dry_run=False,
            executed=True,
            success=False,
            return_code=-1,
            output=str(exc),
        )

    _append_audit_log(result, audit_log)
    return result
