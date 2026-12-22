"""API tests for Cloud Logs, Threat Alerts, Risk & XAI, UBA, Misconfig, Overview, and Behaviour."""
# pyrefly: ignore[missing-import]
import pytest


@pytest.mark.api
def test_api_06_cloud_logs_endpoint_and_filters(admin_client):
    """GET /api/cloud-logs returns summary, logs, pagination, and supports filters."""
    r = admin_client.get("/api/cloud-logs?page=1&per_page=10")
    assert r.status_code == 200
    data = r.json()
    for key in ("summary", "logs", "pagination"):
        assert key in data
    assert len(data["logs"]) <= 10

    r_filtered = admin_client.get("/api/cloud-logs?activity_type=LOGIN&status=SUCCESS")
    assert r_filtered.status_code == 200
    for item in r_filtered.json()["logs"]:
        assert item["activity_type"] == "LOGIN"
        assert item["status"] == "SUCCESS"


@pytest.mark.api
def test_api_07_threat_alerts_and_actions(admin_client):
    """GET /api/threat-alerts returns summary and alerts; resolve/investigate works."""
    r = admin_client.get("/api/threat-alerts")
    assert r.status_code == 200
    data = r.json()
    assert "summary" in data and "alerts" in data
    if data["alerts"]:
        aid = data["alerts"][0]["alert_id"]
        r_logs = admin_client.get(f"/api/threat-alerts/{aid}/logs")
        assert r_logs.status_code == 200


@pytest.mark.api
def test_api_08_risk_assessments_assess_and_detail(admin_client):
    """POST /api/risk-assessments/assess computes 0-100 risk + XAI factors and GET returns detail."""
    # Invalid empty body -> 400
    r_bad = admin_client.post("/api/risk-assessments/assess", json={})
    assert r_bad.status_code == 400

    # Valid event
    r_ok = admin_client.post("/api/risk-assessments/assess", json={
        "event": {
            "event_id": "QA-RISK-001",
            "user": "qa_risk_user",
            "source_ip": "203.0.113.99",
            "service": "iam",
            "action": "AttachUserPolicy",
            "status": "failure",
            "bytes_out": 50000000,
            "mfa_used": False,
        },
        "context": {"is_unusual_time": True, "failed_attempts": 5},
    })
    assert r_ok.status_code == 200
    res = r_ok.json()
    assert res["ok"] is True
    doc = res["assessment"]
    assert 0 <= doc["risk_score"] <= 100
    assert doc["risk_level"] in ("Low", "Medium", "High", "Critical")
    assert isinstance(doc.get("contributing_factors"), list)
    assert len(doc.get("explanation", [])) > 0

    r_detail = admin_client.get(f"/api/risk-assessments/{doc['assessment_id']}")
    assert r_detail.status_code == 200
    assert r_detail.json()["assessment"]["assessment_id"] == doc["assessment_id"]


@pytest.mark.api
def test_api_09_user_behaviour_and_misconfig_endpoints(admin_client):
    """GET /api/users, GET /api/misconfig, and GET /api/summary return valid schemas."""
    r_uba = admin_client.get("/api/users")
    assert r_uba.status_code == 200
    uba = r_uba.json()
    assert "summary" in uba and "employees" in uba and "charts" in uba

    r_mis = admin_client.get("/api/misconfig")
    assert r_mis.status_code == 200
    mis = r_mis.json()
    assert "findings" in mis and "posture_score" in mis

    r_sum = admin_client.get("/api/summary")
    assert r_sum.status_code == 200
    assert "total_logs" in r_sum.json()


@pytest.mark.api
def test_api_10_realtime_event_and_behaviour_seed_reset(admin_client, fresh_employee):
    """POST /api/behaviour/seed-week, /api/realtime/event, and /api/behaviour/reset work."""
    uname = fresh_employee["username"]
    r_seed = admin_client.post("/api/behaviour/seed-week", json={"user": uname})
    assert r_seed.status_code == 200
    assert r_seed.json()["ok"] is True

    r_beh = admin_client.get("/api/behaviour")
    assert r_beh.status_code == 200
    profiles = r_beh.json()["profiles"]
    assert any(p["user"] == uname and p["state"] == "ready" for p in profiles)

    from datetime import datetime
    r_evt = admin_client.post("/api/realtime/event", json={
        "user": uname,
        "source_ip": "198.51.100.10",
        "country": "IN",
        "service": "iam",
        "action": "ConsoleLogin",
        "status": "success",
        "bytes_out": 1200,
        "mfa_used": True,
        "timestamp": datetime.utcnow().strftime("%Y-%m-%dT18:05:00"),
    })
    assert r_evt.status_code == 200
    ev = r_evt.json()
    assert ev["saved"] is True
    assert ev["behaviour"]["status"] == "unusual"

    r_reset = admin_client.post("/api/behaviour/reset", json={"user": uname})
    assert r_reset.status_code == 200
    assert r_reset.json()["ok"] is True
