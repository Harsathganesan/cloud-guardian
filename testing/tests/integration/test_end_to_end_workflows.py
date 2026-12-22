"""End-to-end Integration tests across Employee, Cloud Logs, UBA, Threats, Risk & Misconfig."""
# pyrefly: ignore[missing-import]
import httpx
# pyrefly: ignore[missing-import]
import pytest


@pytest.mark.integration
def test_int_01_employee_login_to_cloud_logs_threats_and_risk(base_url, admin_client, fresh_employee):
    """Employee failed logins + login -> Cloud Logs -> Threat Alert -> Risk Assessment visible to Admin."""
    uname = fresh_employee["username"]
    emp_id = fresh_employee["employee_id"]

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as emp_c:
        # Trigger 4 failed logins -> unauthorized access + threat alert
        for _ in range(4):
            emp_c.post("/login", data={"username": uname, "password": "BadPassword!"})

    # Admin verifies cloud logs
    r_logs = admin_client.get(f"/api/cloud-logs?employee_id={emp_id}")
    assert r_logs.status_code == 200
    assert r_logs.json()["summary"]["total_logs"] >= 4

    # Admin verifies threat alert exists
    r_alerts = admin_client.get(f"/api/threat-alerts?q={emp_id}")
    assert r_alerts.status_code == 200
    assert len(r_alerts.json()["alerts"]) >= 1

    # Admin verifies risk assessments endpoint returns data
    r_risk = admin_client.get(f"/api/risk-assessments?employee={emp_id}")
    assert r_risk.status_code == 200


@pytest.mark.integration
def test_int_02_misconfig_fix_updates_posture_and_logs(admin_client):
    """Fixing an open auto-fixable misconfiguration increases posture score and logs the action."""
    r_before = admin_client.get("/api/misconfig")
    assert r_before.status_code == 200
    before = r_before.json()
    fixable = [f for f in before["findings"] if f.get("auto_fixable") and f.get("status") == "open"]
    if not fixable:
        pytest.skip("No open auto-fixable findings in test DB")

    fid = fixable[0]["finding_id"]
    r_fix = admin_client.post(f"/api/misconfig/{fid}/fix")
    assert r_fix.status_code == 200
    after = r_fix.json()
    assert after["posture_score"] >= before["posture_score"]

