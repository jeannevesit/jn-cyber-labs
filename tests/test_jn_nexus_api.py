"""API tests for the JN Nexus AI local dashboard."""

from fastapi.testclient import TestClient

from jn_nexus.app import app

client = TestClient(app)


def test_dashboard_root_and_health() -> None:
    health = client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["service"] == "jn-nexus"

    home = client.get("/")
    assert home.status_code == 200
    assert "JN NEXUS AI" in home.text


def test_progress_endpoint_returns_12_modules() -> None:
    resp = client.get("/api/progress")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data["modules"]) == 12
    assert data["founder"] == "Jean Neves"


def test_shark_sample_endpoint_detects_http_finding() -> None:
    resp = client.get("/api/shark/sample")
    assert resp.status_code == 200
    data = resp.json()
    assert data["packet_count"] == 4
    assert data["finding_count"] == 1
    assert any(pkt["protocol"] == "HTTP" for pkt in data["packets"])
    assert any(pkt["protocol"] == "DNS" for pkt in data["packets"])


def test_lessons_endpoint_returns_walkthrough() -> None:
    resp = client.get("/api/lessons")
    assert resp.status_code == 200
    lessons = resp.json()
    assert len(lessons) >= 1
    assert lessons[0]["id"] == "lesson-01"
    assert len(lessons[0]["steps"]) == 4
    if lessons[0]["has_video"]:
        vid = client.get(lessons[0]["video_url"])
        assert vid.status_code == 200
        assert vid.headers["content-type"] == "video/mp4"


def test_full_platform_demo_correlates_all_nine_modules() -> None:
    clear_resp = client.post("/api/copilot/clear")
    assert clear_resp.status_code == 200

    demo = client.post("/api/suite/run-demo")
    assert demo.status_code == 200
    data = demo.json()
    assert data["summary"]["total"] >= 15
    assert data["summary"]["critical"] >= 2
    tools_found = {item["tool"] for item in data["findings"]}
    expected_tools = {
        "jn-shark",
        "jn-radar",
        "jn-spectre",
        "jn-sentinel",
        "jn-proxy",
        "jn-hydra",
        "jn-cipher",
        "jn-nimbus",
        "jn-cortex",
    }
    assert expected_tools.issubset(tools_found)

    ask = client.post("/api/copilot/ask", json={"question": "What should I remediate first?"})
    assert ask.status_code == 200
    assert "Top remediation priorities" in ask.json()["answer"]

    report = client.get("/api/copilot/report")
    assert report.status_code == 200
    assert "# JN Nexus AI — Security Assessment Report" in report.text
