"""Business logic tests for Cloud Log Monitoring and Threat Detection rules."""
# pyrefly: ignore[missing-import]
import httpx
# pyrefly: ignore[missing-import]
import pytest


@pytest.mark.logic
def test_logic_01_three_failed_logins_triggers_unauthorized_and_threat_alert(base_url, fresh_employee, app_module):
    """More than 3 failed logins for an employee records UNAUTHORIZED_ACCESS and threat alert."""
    uname = fresh_employee["username"]
    emp_id = fresh_employee["employee_id"]

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        for _ in range(4):
            c.post("/login", data={"username": uname, "password": "WrongPassword!"})

    logs = list(app_module.db["cloud_activity_logs"].find({"employee_id": emp_id}))
    act_types = [l.get("activity_type") for l in logs]
    assert "FAILED_LOGIN" in act_types
    assert "UNAUTHORIZED_ACCESS" in act_types

    alerts = list(app_module.db["threat_alerts"].find({"userId": emp_id}))
    assert len(alerts) >= 1


@pytest.mark.logic
def test_logic_02_employee_login_and_logout_record_cloud_logs(base_url, fresh_employee, app_module):
    """Successful employee login and logout create LOGIN and LOGOUT records in MongoDB."""
    uname = fresh_employee["username"]
    emp_id = fresh_employee["employee_id"]

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        r_in = c.post("/login", data={"username": uname, "password": fresh_employee["password"]})
        assert r_in.status_code == 302
        r_out = c.get("/logout")
        assert r_out.status_code == 302

    logs = list(app_module.db["cloud_activity_logs"].find({"employee_id": emp_id}))
    types = {l.get("activity_type") for l in logs}
    assert "LOGIN" in types
    assert "LOGOUT" in types


@pytest.mark.logic
def test_logic_03_normal_realtime_event_no_false_critical_alert(admin_client, fresh_employee):
    """Normal ConsoleLogin inside 9 AM - 5 PM after baseline does not create a critical alert."""
    uname = fresh_employee["username"]
    admin_client.post("/api/behaviour/seed-week", json={"user": uname})
    from datetime import datetime
    today_morning = datetime.utcnow().strftime("%Y-%m-%dT09:15:00")
    r = admin_client.post("/api/realtime/event", json={
        "user": uname,
        "source_ip": "10.5.21.14",
        "country": "IN",
        "service": "iam",
        "action": "ConsoleLogin",
        "status": "success",
        "bytes_out": 4096,
        "mfa_used": True,
        "timestamp": today_morning,
    })
    assert r.status_code == 200
    body = r.json()
    assert body["behaviour"]["status"] == "normal"
    assert body["risk_level"] != "critical"
