"""FastAPI backend for the JN Nexus AI local Academy & Lab Dashboard."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel

from jn_nexus import __version__
from jn_shark.parser import analyze_pcap

REPO_ROOT = Path(__file__).resolve().parents[2]
PROGRESS_FILE = REPO_ROOT / "docs" / "progress.json"
WALKTHROUGHS_DIR = REPO_ROOT / "docs" / "lessons" / "walkthroughs"
MEDIA_DIR = REPO_ROOT / "labs" / "media"
SAMPLE_PCAP = REPO_ROOT / "labs" / "traffic-lab" / "samples" / "lesson01-sample.pcap"
STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"

app = FastAPI(
    title="JN Nexus AI — Academy & Offensive Security Dashboard",
    version=__version__,
)


class LessonToggleRequest(BaseModel):
    """Toggle completion state of an academy lesson item."""

    module_id: str
    lesson_id: str
    done: bool


def _load_progress() -> dict[str, Any]:
    if not PROGRESS_FILE.exists():
        raise HTTPException(status_code=404, detail="Progress file not found.")
    return json.loads(PROGRESS_FILE.read_text(encoding="utf-8"))


def _save_progress(data: dict[str, Any]) -> None:
    PROGRESS_FILE.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _serialize_report(pcap_path: Path, limit: int = 200) -> dict[str, Any]:
    report = analyze_pcap(pcap_path, limit=limit)
    return {
        "filename": report.filename,
        "packet_count": len(report.packets),
        "host_count": len(report.hosts),
        "finding_count": len(report.findings),
        "hosts": report.hosts,
        "packets": [pkt.to_dict() for pkt in report.packets],
        "findings": [f.model_dump(mode="json") for f in report.findings],
    }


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
def analyze_sample_pcap(limit: int = 100) -> dict[str, Any]:
    """Analyze the bundled Lesson 01 sample PCAP using JN Shark."""
    if not SAMPLE_PCAP.exists():
        raise HTTPException(status_code=404, detail="Sample PCAP not found.")
    return _serialize_report(SAMPLE_PCAP, limit=limit)


@app.post("/api/shark/upload")
async def upload_and_analyze_pcap(
    file: Annotated[UploadFile, File(...)],
    limit: int = 200,
) -> dict[str, Any]:
    """Upload a lab PCAP/PCAPNG file and analyze it with JN Shark."""
    filename = file.filename or "capture.pcap"
    if not filename.lower().endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(status_code=400, detail="Only .pcap, .pcapng, or .cap files are supported.")

    content = await file.read()
    with tempfile.NamedTemporaryFile(suffix=Path(filename).suffix, delete=False) as tmp:
        tmp.write(content)
        tmp_path = Path(tmp.name)

    try:
        result = _serialize_report(tmp_path, limit=limit)
        result["filename"] = filename
        return result
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Failed to parse PCAP: {exc}") from exc
    finally:
        tmp_path.unlink(missing_ok=True)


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
