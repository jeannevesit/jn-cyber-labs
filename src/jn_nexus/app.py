"""FastAPI backend for the JN Nexus AI local Academy & Security Platform Dashboard."""

from __future__ import annotations

import json
import os
import tempfile
import uuid
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse
from pydantic import BaseModel, StringConstraints, ValidationError

from jn_core.models import Finding
from jn_nexus import __version__
from jn_nexus.auditors import (
    SAMPLE_INPUTS,
    audit_cloud_posture,
    audit_config_and_deps,
    audit_dns_posture,
    audit_http_headers,
    audit_identity_policy,
    audit_llm_guardrails,
    audit_network_inventory,
    audit_password_policy,
)
from jn_nexus.copilot import (
    answer_copilot_question,
    generate_markdown_report,
    summarize_findings,
)
from jn_nexus.storage import ProjectStore
from jn_nexus.windows_patches import MAX_REPORT_BYTES, TOOL_NAME, WindowsPatchReport
from jn_sentinel.models import HostScanReport, RemediationAction
from jn_sentinel.patcher import UnsafePatchActionError, execute_remediation
from jn_sentinel.scanner import collect_host_profile, scan_local_host
from jn_shark.parser import analyze_pcap

REPO_ROOT = Path(__file__).resolve().parents[2]
DATA_DIR = Path(os.environ.get("JN_NEXUS_DATA_DIR", REPO_ROOT / "data"))
PROGRESS_TEMPLATE = REPO_ROOT / "docs" / "progress.json"
PROGRESS_FILE = DATA_DIR / "progress.json"
WALKTHROUGHS_DIR = REPO_ROOT / "docs" / "lessons" / "walkthroughs"
MEDIA_DIR = REPO_ROOT / "labs" / "media"
SAMPLE_PCAP = REPO_ROOT / "labs" / "traffic-lab" / "samples" / "lesson01-sample.pcap"
STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"
MAX_CAPTURE_BYTES = 16 * 1024 * 1024
MAX_CAPTURE_PACKETS = 5000

app = FastAPI(
    title="JN Nexus AI — Academy & Security Engineering Platform",
    version=__version__,
)
project_store = ProjectStore(DATA_DIR / "nexus.sqlite3")
host_reports: dict[str, HostScanReport] = {}
local_remediations: dict[str, RemediationAction] = {}
patch_jobs: dict[str, dict[str, Any]] = {}


def require_project(project_id: Annotated[int, Query(ge=1)] = 1) -> int:
    if not project_store.exists(project_id):
        raise HTTPException(status_code=404, detail="Project not found.")
    return project_id


SelectedProject = Annotated[int, Depends(require_project)]


class ProjectRequest(BaseModel):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


@app.get("/api/projects")
def list_projects() -> list[dict]:
    return project_store.list_projects()


@app.post("/api/projects", status_code=201)
def create_project(payload: ProjectRequest) -> dict:
    return project_store.create_project(payload.name)


class LessonToggleRequest(BaseModel):
    """Toggle completion state of an academy lesson item."""

    module_id: str
    lesson_id: str
    done: bool


class AuditRequest(BaseModel):
    """Static text/JSON input submitted to a defensive auditor module."""

    content: str


class CopilotQuestionRequest(BaseModel):
    """Analyst question sent to the JN Nexus Copilot."""

    question: str


class PatchActionRequest(BaseModel):
    """Request to preview or apply a server-generated local remediation action."""

    action_id: str
    dry_run: bool = True


class QueuePatchJobRequest(BaseModel):
    """Approve and queue an allowlisted software patch for a remote host to pull."""

    hostname: str
    action_id: str


class PatchJobResultRequest(BaseModel):
    """Execution result posted back by a remote JN Sentinel agent."""

    success: bool
    output: str = ""


def _load_progress() -> dict[str, Any]:
    path = PROGRESS_FILE if PROGRESS_FILE.exists() else PROGRESS_TEMPLATE
    if not path.exists():
        raise HTTPException(status_code=404, detail="Progress file not found.")
    return json.loads(path.read_text(encoding="utf-8"))


def _save_progress(data: dict[str, Any]) -> None:
    PROGRESS_FILE.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=PROGRESS_FILE.parent, delete=False
    ) as progress:
        path = Path(progress.name)
        try:
            progress.write(json.dumps(data, indent=2) + "\n")
            progress.close()
            path.replace(PROGRESS_FILE)
        finally:
            path.unlink(missing_ok=True)


def _serialize_report(pcap_path: Path, limit: int, project: int | None) -> dict[str, Any]:
    report = analyze_pcap(pcap_path, limit=limit)
    if project is not None:
        project_store.replace(project, "jn-shark", report.findings)
    flows = Counter(
        (pkt.source, pkt.destination, pkt.protocol) for pkt in report.packets
        if pkt.source != "N/A" and pkt.destination != "N/A"
    )
    return {
        "filename": report.filename,
        "packet_count": len(report.packets),
        "host_count": len(report.hosts),
        "packet_limit": limit,
        "protocol_counts": dict(Counter(pkt.protocol for pkt in report.packets)),
        "finding_count": len(report.findings),
        "top_flows": [
            {"source": source, "destination": destination, "protocol": protocol, "packets": count}
            for (source, destination, protocol), count in flows.most_common(5)
        ],
        "hosts": report.hosts,
        "packets": [pkt.to_dict() for pkt in report.packets],
        "findings": [f.model_dump(mode="json") for f in report.findings],
    }


def _run_module_audit(module_id: str, content: str) -> tuple[str, list[Finding]]:
    if module_id == "radar":
        return "jn-radar", audit_network_inventory(content)
    if module_id == "spectre":
        return "jn-spectre", audit_dns_posture(content)
    if module_id == "sentinel":
        return "jn-sentinel", audit_config_and_deps(content)
    if module_id == "proxy":
        return "jn-proxy", audit_http_headers(content)
    if module_id == "hydra":
        return "jn-hydra", audit_identity_policy(content)
    if module_id == "cipher":
        try:
            payload = json.loads(content)
        except ValueError as exc:
            raise ValueError(f"Expected JSON object with sample_password/hash_sample: {exc}") from exc
        return "jn-cipher", audit_password_policy(payload)
    if module_id == "nimbus":
        return "jn-nimbus", audit_cloud_posture(content)
    if module_id == "cortex":
        return "jn-cortex", audit_llm_guardrails(content)
    raise HTTPException(status_code=404, detail=f"Unknown module '{module_id}'.")


@app.get("/", response_class=HTMLResponse)
def dashboard_home() -> HTMLResponse:
    """Serve the JN Nexus AI single-page dark dashboard."""
    return HTMLResponse(STATIC_INDEX.read_text(encoding="utf-8"))


@app.get("/api/health")
def health() -> dict[str, str]:
    """Health check endpoint."""
    return {"status": "ok", "service": "jn-nexus", "version": __version__}


@app.get("/api/progress")
def get_progress() -> dict[str, Any]:
    """Return structured 24-week curriculum & module progress."""
    return _load_progress()


@app.post("/api/progress/toggle")
def toggle_lesson(payload: LessonToggleRequest) -> dict[str, Any]:
    """Toggle a lesson checkbox and recompute module progress percentage."""
    data = _load_progress()
    updated = False

    for module in data.get("modules", []):
        if module.get("id") != payload.module_id:
            continue
        lessons = module.get("lessons", [])
        for lesson in lessons:
            if lesson.get("id") == payload.lesson_id:
                lesson["done"] = payload.done
                updated = True
        if updated and lessons:
            done_count = sum(1 for item in lessons if item.get("done"))
            module["progress"] = round((done_count / len(lessons)) * 100)
            if done_count == len(lessons):
                module["status"] = "completed"
            elif done_count > 0:
                module["status"] = "in_progress"
            else:
                module["status"] = "planned"
        break

    if not updated:
        raise HTTPException(status_code=404, detail="Module or lesson not found.")

    _save_progress(data)
    return data


@app.get("/api/shark/sample")
def analyze_sample_pcap(
    project: SelectedProject,
    limit: Annotated[int, Query(ge=1, le=MAX_CAPTURE_PACKETS)] = 100,
    preview: bool = False,
) -> dict[str, Any]:
    """Analyze the bundled Lesson 01 sample PCAP using JN Shark."""
    if not SAMPLE_PCAP.exists():
        raise HTTPException(status_code=404, detail="Sample PCAP not found.")
    return _serialize_report(SAMPLE_PCAP, limit, None if preview else project)


@app.post("/api/shark/upload")
async def upload_and_analyze_pcap(
    file: Annotated[UploadFile, File(...)],
    project: SelectedProject,
    limit: Annotated[int, Query(ge=1, le=MAX_CAPTURE_PACKETS)] = 200,
) -> dict[str, Any]:
    """Upload a lab PCAP/PCAPNG file and analyze it with JN Shark."""
    filename = Path((file.filename or "capture.pcap").replace("\\", "/")).name
    if not filename.lower().endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(status_code=400, detail="Only .pcap, .pcapng, or .cap files are supported.")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(suffix=Path(filename).suffix, delete=False) as tmp:
            tmp_path = Path(tmp.name)
            total = 0
            while chunk := await file.read(1024 * 1024):
                total += len(chunk)
                if total > MAX_CAPTURE_BYTES:
                    raise HTTPException(status_code=413, detail="Capture exceeds the upload size limit.")
                tmp.write(chunk)
        if not total:
            raise HTTPException(status_code=400, detail="Capture is empty.")
        try:
            result = _serialize_report(tmp_path, limit, project)
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Unable to parse capture.") from exc
        result["filename"] = filename
        return result
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        await file.close()


@app.get("/api/windows-patches/collector")
def download_windows_collector() -> FileResponse:
    script = REPO_ROOT / "scripts" / "Collect-WindowsPatchReport.ps1"
    return FileResponse(script, filename=script.name, media_type="application/octet-stream")


@app.post("/api/windows-patches/import")
def import_windows_patch_report(
    file: Annotated[UploadFile, File(...)],
    project: SelectedProject,
) -> dict[str, Any]:
    """Import the latest assessment for a Windows host in this project."""
    try:
        payload = file.file.read(MAX_REPORT_BYTES + 1)
    finally:
        file.file.close()
    if len(payload) > MAX_REPORT_BYTES:
        raise HTTPException(status_code=413, detail="Windows Update report exceeds 2 MiB.")
    try:
        report = WindowsPatchReport.model_validate_json(payload.decode("utf-8-sig"))
    except (UnicodeError, ValidationError) as exc:
        raise HTTPException(status_code=422, detail="Invalid Windows Update report.") from exc

    findings = report.findings()
    project_store.replace(project, f"{TOOL_NAME}:{report.hostname.lower()}", findings)
    return {
        "hostname": report.hostname,
        "applicable_updates": len(findings) - 1,
        "collected_at": report.collected_at,
    }


@app.get("/api/suite/samples")
def list_suite_samples() -> dict[str, Any]:
    """Return safe lab sample inputs for all defensive platform modules."""
    return SAMPLE_INPUTS


@app.post("/api/suite/audit/{module_id}")
def run_suite_audit(module_id: str, req: AuditRequest, project: SelectedProject) -> dict[str, Any]:
    """Run one defensive auditor module on submitted local/static content."""
    try:
        tool_name, findings = _run_module_audit(module_id, req.content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    project_store.replace(project, tool_name, findings)
    return {
        "module": module_id,
        "tool": tool_name,
        "finding_count": len(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
        "store_summary": summarize_findings(project_store.findings(project)),
    }


@app.post("/api/suite/run-demo")
def run_full_platform_demo(project: SelectedProject) -> dict[str, Any]:
    """Run all 9 defensive modules against built-in lab samples for end-to-end testing."""
    if SAMPLE_PCAP.exists():
        _serialize_report(SAMPLE_PCAP, 100, project)

    for module_id, meta in SAMPLE_INPUTS.items():
        tool_name, findings = _run_module_audit(module_id, meta["sample"])
        project_store.replace(project, tool_name, findings)

    all_findings = project_store.findings(project)
    return {
        "summary": summarize_findings(all_findings),
        "findings": [f.model_dump(mode="json") for f in all_findings],
        "copilot_brief": answer_copilot_question("summarize findings", all_findings),
    }


@app.get("/api/copilot/findings")
def get_copilot_findings(project: SelectedProject) -> dict[str, Any]:
    """Return all correlated findings currently stored in the selected project."""
    findings = project_store.findings(project)
    return {
        "summary": summarize_findings(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
    }


@app.post("/api/copilot/ask")
def ask_copilot(req: CopilotQuestionRequest, project: SelectedProject) -> dict[str, Any]:
    """Ask the JN Nexus Copilot to correlate evidence or prioritize remediation."""
    findings = project_store.findings(project)
    answer = answer_copilot_question(req.question, findings)
    return {
        "question": req.question,
        "answer": answer,
        "summary": summarize_findings(findings),
    }


@app.post("/api/copilot/clear")
def clear_copilot_store(project: SelectedProject) -> dict[str, Any]:
    """Clear all findings from the selected project."""
    project_store.clear(project)
    return {"summary": summarize_findings(project_store.findings(project)), "findings": []}


@app.get("/api/copilot/report", response_class=PlainTextResponse)
def download_security_report(project: SelectedProject) -> PlainTextResponse:
    """Export correlated findings as a Markdown Security Assessment Report."""
    markdown = generate_markdown_report(project_store.findings(project))
    return PlainTextResponse(
        content=markdown,
        media_type="text/markdown",
        headers={"Content-Disposition": 'attachment; filename="jn-nexus-security-report.md"'},
    )


@app.get("/api/lessons")
def list_lessons() -> list[dict[str, Any]]:
    """Return available interactive lesson walkthroughs."""
    if not WALKTHROUGHS_DIR.exists():
        return []
    lessons: list[dict[str, Any]] = []
    for path in sorted(WALKTHROUGHS_DIR.glob("*.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        lesson_id = data.get("id", path.stem)
        video_file = MEDIA_DIR / f"{lesson_id}-walkthrough.mp4"
        data["has_video"] = video_file.exists()
        lessons.append(data)
    return lessons


@app.get("/api/lessons/{lesson_id}/video")
def get_lesson_video(lesson_id: str) -> FileResponse:
    """Stream a rendered MP4 walkthrough video for a lesson."""
    safe_id = Path(lesson_id).name
    video_file = MEDIA_DIR / f"{safe_id}-walkthrough.mp4"
    if not video_file.exists():
        raise HTTPException(status_code=404, detail="Lesson video not rendered yet.")
    return FileResponse(video_file, media_type="video/mp4", filename=video_file.name)


@app.post("/api/sentinel/scan-local")
def sentinel_scan_local(
    project: SelectedProject,
    check_cves: bool = True,
) -> dict[str, Any]:
    """Run JN Sentinel defensively on the local host and persist findings to the project."""
    report = scan_local_host(check_cves=check_cves)
    host_key = report.host.hostname.lower()
    host_reports[host_key] = report
    local_remediations.clear()
    for action in report.remediations:
        local_remediations[action.id] = action
    project_store.replace(project, f"jn-sentinel:{host_key}", report.findings)
    return report.model_dump(mode="json")


@app.post("/api/sentinel/ingest")
def sentinel_ingest_remote(
    report: HostScanReport,
    project: SelectedProject,
) -> dict[str, Any]:
    """Receive a HostScanReport pushed from a Windows, macOS, or Linux JN Sentinel agent."""
    host_key = report.host.hostname.lower()
    host_reports[host_key] = report
    project_store.replace(project, f"jn-sentinel:{host_key}", report.findings)
    return {
        "status": "ingested",
        "hostname": report.host.hostname,
        "os": report.host.os_name,
        "findings": len(report.findings),
    }


@app.get("/api/sentinel/hosts")
def sentinel_list_hosts() -> list[dict[str, Any]]:
    """List all scanned local and remote lab hosts."""
    return [rep.model_dump(mode="json") for rep in host_reports.values()]


@app.post("/api/sentinel/patch")
def sentinel_patch_local(req: PatchActionRequest) -> dict[str, Any]:
    """Dry-run or apply an allowlisted, server-generated local remediation action."""
    action = local_remediations.get(req.action_id)
    if action is None:
        raise HTTPException(
            status_code=404,
            detail="Action ID not found in latest local host scan. Run a local scan first.",
        )
    try:
        result = execute_remediation(action, dry_run=req.dry_run)
    except UnsafePatchActionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return result.model_dump(mode="json")


SENTINEL_ARTIFACTS: dict[str, tuple[str, Path, str]] = {
    "macos-app-zip": (
        "macOS Double-Click App (JN Sentinel.app — No Terminal!)",
        REPO_ROOT / "dist" / "agents" / "JN-Sentinel-macOS.zip",
        "JN-Sentinel-macOS.zip",
    ),
    "windows-arm64-zip": (
        "Windows ARM64 Double-Click Bundle (UTM Apple Silicon)",
        REPO_ROOT / "dist" / "agents" / "JN-Sentinel-Windows-ARM64.zip",
        "JN-Sentinel-Windows-ARM64.zip",
    ),
    "windows-x64-zip": (
        "Windows x64 Double-Click Bundle (Standard PC / Server)",
        REPO_ROOT / "dist" / "agents" / "JN-Sentinel-Windows-x64.zip",
        "JN-Sentinel-Windows-x64.zip",
    ),
    "windows-ps1": (
        "Windows PowerShell Script (Zero Deps)",
        REPO_ROOT / "scripts" / "agents" / "jn-sentinel-windows.ps1",
        "jn-sentinel-windows.ps1",
    ),
    "universal-py": (
        "Universal Python Agent (macOS / Windows / Linux + OSV.dev)",
        REPO_ROOT / "scripts" / "agents" / "jn-sentinel-agent.py",
        "jn-sentinel-agent.py",
    ),
    "macos-arm64": (
        "macOS Apple Silicon CLI Binary (Go)",
        REPO_ROOT / "dist" / "agents" / "jn-sentinel-macos-arm64",
        "jn-sentinel-macos-arm64",
    ),
}


@app.get("/api/sentinel/downloads")
def sentinel_list_downloads() -> dict[str, Any]:
    """List downloadable standalone scripts and compiled Go executables."""
    host = collect_host_profile()
    items = []
    for key, (label, path, filename) in SENTINEL_ARTIFACTS.items():
        exists = path.exists()
        items.append(
            {
                "id": key,
                "label": label,
                "filename": filename,
                "available": exists,
                "size_bytes": path.stat().st_size if exists else 0,
                "url": f"/api/sentinel/download/{key}",
            }
        )
    return {"server_ip": host.local_ip, "artifacts": items}


@app.get("/api/sentinel/download/{artifact_id}")
def sentinel_download_artifact(artifact_id: str) -> FileResponse:
    """Download an allowlisted standalone agent script or compiled Go executable."""
    entry = SENTINEL_ARTIFACTS.get(artifact_id)
    if entry is None:
        raise HTTPException(status_code=404, detail="Unknown agent artifact.")
    _, path, filename = entry
    if not path.exists():
        raise HTTPException(
            status_code=404,
            detail=f"Artifact '{filename}' not built yet. Run 'bash agents/go-sentinel/build.sh'.",
        )
    return FileResponse(path, media_type="application/octet-stream", filename=filename)


@app.post("/api/sentinel/jobs/queue")
def sentinel_queue_patch_job(req: QueuePatchJobRequest) -> dict[str, Any]:
    """Queue an approved, allowlisted software patch for a remote agent to pull."""
    host_key = req.hostname.strip().lower()
    report = host_reports.get(host_key)
    if report is None:
        raise HTTPException(status_code=404, detail=f"Host '{req.hostname}' not found.")

    action = next((r for r in report.remediations if r.id == req.action_id), None)
    if action is None:
        raise HTTPException(status_code=404, detail=f"Action '{req.action_id}' not found for host.")
    if not action.auto_applicable or action.requires_admin or not action.package:
        raise HTTPException(status_code=403, detail="Only safe non-admin package upgrades can be queued.")
    if action.ecosystem not in ("winget", "homebrew"):
        raise HTTPException(status_code=403, detail=f"Ecosystem '{action.ecosystem}' is not allowed for remote pull.")

    # Avoid duplicating an already pending job for the same host + action
    for existing in patch_jobs.values():
        if existing["hostname_key"] == host_key and existing["action_id"] == action.id and existing["status"] == "pending":
            return existing

    job_id = f"job-{uuid.uuid4().hex[:10]}"
    job = {
        "job_id": job_id,
        "hostname": report.host.hostname,
        "hostname_key": host_key,
        "action_id": action.id,
        "ecosystem": action.ecosystem,
        "package": action.package,
        "display_command": action.display_command,
        "status": "pending",
        "created_at": datetime.now(UTC).isoformat(),
        "completed_at": None,
        "output": "",
    }
    patch_jobs[job_id] = job
    return job


@app.get("/api/sentinel/jobs")
def sentinel_list_all_jobs() -> list[dict[str, Any]]:
    """List all queued and completed patch jobs across hosts."""
    return sorted(patch_jobs.values(), key=lambda j: j["created_at"], reverse=True)


@app.get("/api/sentinel/jobs/{hostname}")
def sentinel_poll_host_jobs(hostname: str) -> list[dict[str, Any]]:
    """Return pending approved patch jobs for a specific agent hostname."""
    host_key = hostname.strip().lower()
    return [
        job
        for job in patch_jobs.values()
        if job["hostname_key"] == host_key and job["status"] == "pending"
    ]


@app.post("/api/sentinel/jobs/{job_id}/result")
def sentinel_report_job_result(job_id: str, req: PatchJobResultRequest) -> dict[str, Any]:
    """Record completion status reported back by the remote JN Sentinel agent."""
    job = patch_jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail="Patch job not found.")
    job["status"] = "applied" if req.success else "failed"
    job["completed_at"] = datetime.now(UTC).isoformat()
    job["output"] = req.output[:2000]
    return job
