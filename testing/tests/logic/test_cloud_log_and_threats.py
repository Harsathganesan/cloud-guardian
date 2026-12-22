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


@pytest.mark.logic
def test_logic_10_file_access_three_failures_lockout_and_alert(base_url, fresh_employee, app_module):
    """More than 3 failed file access password attempts trigger 5-min lockout (429) and Multiple Failed File Access alert."""
    uname = fresh_employee["username"]
    emp_id = fresh_employee["employee_id"]

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        r_in = c.post("/login", data={"username": uname, "password": fresh_employee["password"]})
        assert r_in.status_code == 302
        for _ in range(3):
            r_fail = c.post("/api/employee/verify-file-access", json={"password": "WrongFilePassword"})
            assert r_fail.status_code == 403
        r_lock = c.post("/api/employee/verify-file-access", json={"password": "WrongFilePassword"})
        assert r_lock.status_code == 429
        assert "5 minutes" in r_lock.json()["error"]

    alerts = list(app_module.db["threat_alerts"].find({"userId": emp_id}))
    threat_types = {a.get("threatType") for a in alerts}
    assert "Multiple Failed File Access" in threat_types
    assert "Unauthorized Access" in threat_types


@pytest.mark.logic
def test_logic_11_off_hours_activity_creates_threat_alert_and_ist_time(app_module, fresh_employee):
    """Outside 9 AM - 5 PM login creates both behaviour anomaly and threat alert, and now_dt() uses IST."""
    from datetime import datetime, timezone, timedelta
    ist_expected = (datetime.now(timezone.utc) + timedelta(hours=5, minutes=30)).replace(tzinfo=None)
    diff_sec = abs((app_module.now_dt() - ist_expected).total_seconds())
    assert diff_sec < 10

    emp_id = fresh_employee["employee_id"]
    app_module.detect_behaviour_anomaly({
        "log_id": "LOG-OFFHOURS-TEST",
        "employee_id": emp_id,
        "employee_name": fresh_employee["name"],
        "activity_type": "LOGIN",
        "date": ist_expected.strftime("%Y-%m-%d"),
        "time": "22:30:00",
        "status": "SUCCESS",
        "ip_address": "10.0.0.99",
    })
    alerts = list(app_module.db["threat_alerts"].find({"userId": emp_id}))
    assert any(a.get("threatType") == "Login Outside 9:00 AM \u2013 5:00 PM" for a in alerts)


@pytest.mark.logic
def test_logic_12_admin_employee_cookie_isolation_and_employee_me(base_url, fresh_employee):
    """Admin and Employee sessions can coexist in one browser via X-Portal: admin and /api/employee/me works."""
    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        r_adm = c.post("/admin/login", data={"username": "admin", "password": "Admin@123"})
        assert r_adm.status_code == 302
        r_emp = c.post("/login", data={"username": fresh_employee["username"], "password": fresh_employee["password"]})
        assert r_emp.status_code == 302

        # Employee /api/employee/me works with auth_token
        r_me = c.get("/api/employee/me")
        assert r_me.status_code == 200
        assert r_me.json()["employee_id"] == fresh_employee["employee_id"]

        # Admin APIs still work with X-Portal: admin using admin_auth_token
        r_sum = c.get("/api/summary", headers={"X-Portal": "admin"})
        assert r_sum.status_code == 200
        r_alerts = c.get("/api/threat-alerts?status=ACTIVE", headers={"X-Portal": "admin"})
        assert r_alerts.status_code == 200
        assert "alerts" in r_alerts.json()
