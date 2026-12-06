"""Regression tests for bounded offline PCAP analysis."""
from fastapi.testclient import TestClient

from jn_nexus import app as nexus_app
from jn_nexus.app import app

client = TestClient(app)


def test_packet_limit_validation():
    for limit in (0, -1, 5001):
        assert client.get("/api/shark/sample", params={"limit": limit}).status_code == 422


def test_protocol_counts_match_analyzed_packets():
    response = client.get("/api/shark/sample", params={"limit": 4})
    assert response.status_code == 200
    data = response.json()
    assert data["packet_limit"] == 4
    assert sum(data["protocol_counts"].values()) == data["packet_count"]
    assert data["protocol_counts"]["HTTP"] >= 1


def test_empty_capture_rejected():
    response = client.post("/api/shark/upload", files={"file": ("empty.pcap", b"")})
    assert response.status_code == 400


def test_invalid_capture_rejected():
    response = client.post(
        "/api/shark/upload", files={"file": ("invalid.pcap", b"not a capture")}
    )
    assert response.status_code == 400


def test_oversize_capture_rejected(monkeypatch):
    monkeypatch.setattr(nexus_app, "MAX_CAPTURE_BYTES", 8)
    response = client.post(
        "/api/shark/upload", files={"file": ("large.pcap", b"0123456789")}
    )
    assert response.status_code == 413
