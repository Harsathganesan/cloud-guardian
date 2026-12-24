"""Automated tests for 3-Fail Account Freeze, Admin Resolve -> OTP Login, and Step-Up Auth."""
import re

# pyrefly: ignore[missing-import]
import httpx
# pyrefly: ignore[missing-import]
import pytest


def _extract_csrf(html):
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    return m.group(1) if m else ""


@pytest.mark.logic
def test_stepup_01_three_fails_freezes_then_admin_resolve_requires_otp_login(
    base_url, admin_client, app_module, fresh_employee, monkeypatch
):
    """3 failed logins immediately freeze account; after Admin resolves, next login requires 6-digit OTP."""
    uname = fresh_employee["username"]
    emp_id = fresh_employee["employee_id"]
    pwd = fresh_employee["password"]

    otp_calls = []
    monkeypatch.setattr(app_module, "send_otp_email",
                        lambda to, otp, name="": otp_calls.append({"to": to, "otp": otp}))
    monkeypatch.setattr(app_module, "send_security_lock_email", lambda *a, **kw: None)

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        for _ in range(3):
            c.post("/login", data={"username": uname, "password": "WrongPassword!"})

        # Account must be frozen/blocked immediately on 3rd failed login (even with right password)
        r_blk = c.post("/login", data={"username": uname, "password": pwd})
        assert r_blk.status_code == 200
        assert "frozen" in r_blk.text.lower() or "locked" in r_blk.text.lower()
        assert "auth_token" not in r_blk.cookies

        # Admin resolves the alert -> unfreezes account and sets require_otp_next_login=True
        alerts = app_module.db["threat_alerts"].find({"userId": emp_id})
        assert len(alerts) >= 1
        assert admin_client.post(f"/api/threat-alerts/{alerts[0]['alert_id']}/resolve").status_code == 200

        # User logs in with valid password -> must be sent to OTP verification (not straight to dashboard)
        r_otp_redir = c.post("/login", data={"username": uname, "password": pwd})
        assert r_otp_redir.status_code == 302
        assert "/auth/stepup/otp" in r_otp_redir.headers["location"]
        assert "auth_token" not in r_otp_redir.cookies
        assert len(otp_calls) == 1

        r_otp_pg = c.get(r_otp_redir.headers["location"])
        csrf = _extract_csrf(r_otp_pg.text)
        cid = r_otp_redir.headers["location"].split("cid=")[-1]

        # Enter correct OTP -> grants JWT & resets counters
        r_ok = c.post("/auth/stepup/verify-otp", data={"cid": cid, "otp": otp_calls[0]["otp"], "csrf_token": csrf})
        assert r_ok.status_code == 302
        assert r_ok.headers["location"].endswith("/")
        assert "auth_token" in r_ok.cookies

    st = app_module.db["login_security_states"].find_one({"employee_id": emp_id})
    assert st["failed_count"] == 0 and st["require_otp_next_login"] is False


@pytest.mark.logic
def test_stepup_02_no_button_locks_account_and_records_critical_incident(base_url, admin_client, app_module, fresh_employee, monkeypatch):
    """Clicking NO, NOT ME blocks login, locks account, records CRITICAL alert & incident, and admin unlock enables OTP login."""
    uname = fresh_employee["username"]
    emp_id = fresh_employee["employee_id"]
    pwd = fresh_employee["password"]

    confirm_calls = []
    lock_emails = []
    monkeypatch.setattr(app_module, "send_security_confirmation_email",
                        lambda to, yes_u, no_u, name="", ip="": confirm_calls.append({"yes": yes_u, "no": no_u}))
    monkeypatch.setattr(app_module, "send_security_lock_email",
                        lambda to, name="", mins=15, ip="", reason="": lock_emails.append(to))
    monkeypatch.setattr(app_module, "send_otp_email", lambda *a, **kw: None)

    with app_module.app.test_request_context("/login"):
        emp = app_module.db["employees"].find_one({"employee_id": emp_id})
        app_module._initiate_stepup_challenge(emp, "10.1.2.3")

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        no_url = confirm_calls[0]["no"]
        no_path = no_url.split(base_url)[-1] if base_url in no_url else "/" + no_url.split("/", 3)[-1]
        r_no = c.get(no_path)
        assert r_no.status_code == 200
        assert "access blocked" in r_no.text.lower()
        assert len(lock_emails) == 1

        r_locked = c.post("/login", data={"username": uname, "password": pwd})
        assert r_locked.status_code == 200
        assert "locked" in r_locked.text.lower() or "frozen" in r_locked.text.lower()
        assert "auth_token" not in r_locked.cookies

    incidents = list(app_module.db["security_incidents"].find({"employee_id": emp_id}))
    assert any(i["severity"] == "CRITICAL" for i in incidents)

    # Admin unlock restores login (with OTP required)
    assert admin_client.post(f"/api/security/unlock/{emp_id}").status_code == 200
    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c2:
        r_ok = c2.post("/login", data={"username": uname, "password": pwd})
        assert r_ok.status_code == 302
        assert "/auth/stepup/otp" in r_ok.headers["location"]


@pytest.mark.logic
def test_stepup_03_wrong_otp_blocks_and_locks_account(base_url, app_module, fresh_employee, monkeypatch):
    """Entering wrong step-up OTP max times displays 'Access Blocked – Identity Verification Failed.' and locks account."""
    emp_id = fresh_employee["employee_id"]

    confirm_calls = []
    monkeypatch.setattr(app_module, "send_security_confirmation_email",
                        lambda to, yes_u, no_u, name="", ip="": confirm_calls.append({"yes": yes_u}))
    monkeypatch.setattr(app_module, "send_otp_email", lambda to, otp, name="": None)
    monkeypatch.setattr(app_module, "send_security_lock_email", lambda *a, **kw: None)

    with app_module.app.test_request_context("/login"):
        emp = app_module.db["employees"].find_one({"employee_id": emp_id})
        app_module._initiate_stepup_challenge(emp, "10.1.2.3")

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        yes_url = confirm_calls[0]["yes"]
        yes_path = yes_url.split(base_url)[-1] if base_url in yes_url else "/" + yes_url.split("/", 3)[-1]
        r_yes = c.get(yes_path)
        r_pg = c.get(r_yes.headers["location"])
        csrf = _extract_csrf(r_pg.text)
        cid = r_yes.headers["location"].split("cid=")[-1]

        for _ in range(2):
            r_w = c.post("/auth/stepup/verify-otp", data={"cid": cid, "otp": "000000", "csrf_token": csrf})
            assert r_w.status_code == 400
        r_blk = c.post("/auth/stepup/verify-otp", data={"cid": cid, "otp": "000000", "csrf_token": csrf})
        assert r_blk.status_code == 403
        assert "Access Blocked" in r_blk.text
        assert "Identity Verification Failed" in r_blk.text
        assert "auth_token" not in r_blk.cookies
