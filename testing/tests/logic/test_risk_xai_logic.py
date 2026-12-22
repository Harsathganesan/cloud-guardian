"""Business logic tests for Centralized Risk Scoring & Explainable AI (XAI) Engine."""
# pyrefly: ignore[missing-import]
import pytest
import risk_engine


@pytest.mark.logic
def test_logic_08_risk_scoring_ranges_and_classification():
    """Verify normal activity -> Low, privilege escalation + failure + odd hours -> High/Critical, 0-100."""
    normal = risk_engine.calculate_risk(
        event={"event_id": "QA-L08-1", "user": "qa_l08", "service": "s3", "action": "ListBucket", "status": "success", "bytes_out": 1024, "mfa_used": True},
        context={"category": "login"},
    )
    assert 0 <= normal["risk_score"] <= 100
    assert normal["risk_level"] == "Low"

    critical = risk_engine.calculate_risk(
        event={"event_id": "QA-L08-2", "user": "qa_l08", "service": "iam", "action": "AttachUserPolicy", "status": "failure", "bytes_out": 80_000_000, "mfa_used": False},
        context={"category": "privilege_escalation", "severity": "critical", "is_unusual_time": True, "failed_attempts": 5},
    )
    assert 0 <= critical["risk_score"] <= 100
    assert critical["risk_level"] in ("High", "Critical")
    assert len(critical["contributing_factors"]) > 0
    assert len(critical["explanation"]) > 0
    assert len(critical["recommended_actions"]) > 0


@pytest.mark.logic
def test_logic_09_risk_assessment_deduplication(admin_client):
    """Assessing the exact same event_id repeatedly must not create duplicate risk_assessments."""
    payload = {
        "event": {
            "event_id": "QA-DEDUP-888",
            "user": "qa_dedup",
            "source_ip": "198.51.100.88",
            "service": "s3",
            "action": "GetObject",
            "status": "success",
            "bytes_out": 150000,
            "mfa_used": True,
        },
        "context": {"category": "file_access"},
    }
    r1 = admin_client.post("/api/risk-assessments/assess", json=payload)
    r2 = admin_client.post("/api/risk-assessments/assess", json=payload)
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["assessment"]["assessment_id"] == r2.json()["assessment"]["assessment_id"]
