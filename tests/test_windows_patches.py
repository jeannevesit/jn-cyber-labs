"""Windows patch report import and per-host replacement tests."""

import json

from fastapi.testclient import TestClient

from jn_nexus.app import app
from jn_nexus.storage import ProjectStore


def test_windows_report_import_isolates_project_and_host(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("jn_nexus.app.project_store", ProjectStore(tmp_path / "windows.sqlite3"))
    client = TestClient(app)
    project = client.post("/api/projects", json={"name": "Windows lab"}).json()["id"]
    params = {"project_id": project}
    report = {
        "schema_version": 1,
        "hostname": "LAB-SERVER",
        "os_name": "Windows Server",
        "os_version": "10.0.20348",
        "collected_at": "2026-12-05T20:00:00Z",
        "updates": [
            {
                "title": "Cumulative security update",
                "update_id": "ebccda23-92cd-48a0-9c70-0ef68fbb5800",
                "kb_ids": ["1234567"],
                "msrc_severity": "Important",
            },
        ],
    }

    def upload(payload):
        return client.post(
            "/api/windows-patches/import",
            params=params,
            files={"file": ("report.json", json.dumps(payload).encode("utf-8-sig"))},
        )

    assert upload(report).json()["applicable_updates"] == 1
    assert upload({**report, "hostname": "LAB-CLIENT"}).status_code == 200
    assert upload({**report, "schema_version": 2}).status_code == 422

    findings = client.get("/api/copilot/findings", params=params).json()["findings"]
    assert len(findings) == 4
    assert findings[0]["severity"] == "high"
    assert findings[0]["evidence"]["kb_ids"] == ["1234567"]
    assert client.get("/api/copilot/findings").json()["findings"] == []

    assert upload({**report, "hostname": "lab-server", "updates": []}).status_code == 200
    findings = client.get("/api/copilot/findings", params=params).json()["findings"]
    assert len(findings) == 3
    assert all(f["source"] == "LAB-CLIENT" for f in findings if f["severity"] == "high")


def test_windows_collector_download() -> None:
    response = TestClient(app).get("/api/windows-patches/collector")
    assert response.status_code == 200
    assert "Collect-WindowsPatchReport.ps1" in response.headers["content-disposition"]
    assert "CreateUpdateSearcher" in response.text
