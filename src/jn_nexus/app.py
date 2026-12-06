"""FastAPI backend for the JN Nexus AI local Academy & Security Platform Dashboard."""

from __future__ import annotations

import json
import tempfile
from collections import Counter
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, File, HTTPException, Query, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse
from pydantic import BaseModel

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
    EvidenceStore,
    answer_copilot_question,
    generate_markdown_report,
)
from jn_shark.parser import analyze_pcap

REPO_ROOT = Path(__file__).resolve().parents[2]
PROGRESS_FILE = REPO_ROOT / "docs" / "progress.json"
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
evidence_store = EvidenceStore()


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


def _load_progress() -> dict[str, Any]:
    if not PROGRESS_FILE.exists():
        raise HTTPException(status_code=404, detail="Progress file not found.")
    return json.loads(PROGRESS_FILE.read_text(encoding="utf-8"))


def _save_progress(data: dict[str, Any]) -> None:
    PROGRESS_FILE.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _serialize_report(pcap_path: Path, limit: int = 200) -> dict[str, Any]:
    report = analyze_pcap(pcap_path, limit=limit)
    evidence_store.add_many("jn-shark", report.findings, replace_tool=True)
    return {
        "filename": report.filename,
        "packet_count": len(report.packets),
        "host_count": len(report.hosts),
        "packet_limit": limit,
        "protocol_counts": dict(Counter(pkt.protocol for pkt in report.packets)),
        "finding_count": len(report.findings),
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
def analyze_sample_pcap(limit: Annotated[int, Query(ge=1, le=MAX_CAPTURE_PACKETS)] = 100) -> dict[str, Any]:
    """Analyze the bundled Lesson 01 sample PCAP using JN Shark."""
    if not SAMPLE_PCAP.exists():
        raise HTTPException(status_code=404, detail="Sample PCAP not found.")
    return _serialize_report(SAMPLE_PCAP, limit=limit)


@app.post("/api/shark/upload")
async def upload_and_analyze_pcap(
    file: Annotated[UploadFile, File(...)],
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
            result = _serialize_report(tmp_path, limit=limit)
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Unable to parse capture.") from exc
        result["filename"] = filename
        return result
    finally:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        await file.close()


@app.get("/api/suite/samples")
def list_suite_samples() -> dict[str, Any]:
    """Return safe lab sample inputs for all defensive platform modules."""
    return SAMPLE_INPUTS


@app.post("/api/suite/audit/{module_id}")
def run_suite_audit(module_id: str, req: AuditRequest) -> dict[str, Any]:
    """Run one defensive auditor module on submitted local/static content."""
    try:
        tool_name, findings = _run_module_audit(module_id, req.content)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    evidence_store.add_many(tool_name, findings, replace_tool=True)
    return {
        "module": module_id,
        "tool": tool_name,
        "finding_count": len(findings),
        "findings": [f.model_dump(mode="json") for f in findings],
        "store_summary": evidence_store.summary(),
    }


@app.post("/api/suite/run-demo")
def run_full_platform_demo() -> dict[str, Any]:
    """Run all 9 defensive modules against built-in lab samples for end-to-end testing."""
    if SAMPLE_PCAP.exists():
        _serialize_report(SAMPLE_PCAP, limit=100)

    for module_id, meta in SAMPLE_INPUTS.items():
        tool_name, findings = _run_module_audit(module_id, meta["sample"])
        evidence_store.add_many(tool_name, findings, replace_tool=True)

    all_findings = evidence_store.list_findings()
    return {
        "summary": evidence_store.summary(),
        "findings": [f.model_dump(mode="json") for f in all_findings],
        "copilot_brief": answer_copilot_question("summarize findings", all_findings),
    }


@app.get("/api/copilot/findings")
def get_copilot_findings() -> dict[str, Any]:
    """Return all correlated findings currently stored in the session Evidence Store."""
    findings = evidence_store.list_findings()
    return {
        "summary": evidence_store.summary(),
        "findings": [f.model_dump(mode="json") for f in findings],
    }


@app.post("/api/copilot/ask")
def ask_copilot(req: CopilotQuestionRequest) -> dict[str, Any]:
    """Ask the JN Nexus Copilot to correlate evidence or prioritize remediation."""
    findings = evidence_store.list_findings()
    answer = answer_copilot_question(req.question, findings)
    return {
        "question": req.question,
        "answer": answer,
        "summary": evidence_store.summary(),
    }


@app.post("/api/copilot/clear")
def clear_copilot_store() -> dict[str, Any]:
    """Clear all findings from the session Evidence Store."""
    evidence_store.clear()
    return {"summary": evidence_store.summary(), "findings": []}


@app.get("/api/copilot/report", response_class=PlainTextResponse)
def download_security_report() -> PlainTextResponse:
    """Export correlated findings as a Markdown Security Assessment Report."""
    markdown = generate_markdown_report(evidence_store.list_findings())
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
