"""Automated tests for Suspicious Login Detection & Email-Based Step-Up Authentication."""
import re

# pyrefly: ignore[missing-import]
import httpx
# pyrefly: ignore[missing-import]
import pytest


def _extract_csrf(html):
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    return m.group(1) if m else ""


@pytest.mark.logic
def test_stepup_01_three_fails_then_yes_and_otp_success(base_url, admin_client, app_module, fresh_employee, monkeypatch):
    """After 3 failed logins, 4th correct password triggers email YES/NO; YES alone does not grant access until OTP verified."""
    uname = fresh_employee["username"]
    emp_id = fresh_employee["employee_id"]
    pwd = fresh_employee["password"]

    confirm_calls = []
    otp_calls = []
    monkeypatch.setattr(app_module, "send_security_confirmation_email",
                        lambda to, yes_u, no_u, name="", ip="": confirm_calls.append({"to": to, "yes": yes_u, "no": no_u}))
    monkeypatch.setattr(app_module, "send_otp_email",
                        lambda to, otp, name="": otp_calls.append({"to": to, "otp": otp}))

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        for _ in range(3):
            r_bad = c.post("/login", data={"username": uname, "password": "WrongPassword!"})
            assert r_bad.status_code == 200

        # 4th attempt with CORRECT password must NOT grant dashboard access
        r_4th = c.post("/login", data={"username": uname, "password": pwd})
        assert r_4th.status_code == 302
        assert "/auth/stepup/pending" in r_4th.headers["location"]
        assert "auth_token" not in r_4th.cookies
        assert len(confirm_calls) == 1

        yes_url = confirm_calls[0]["yes"]
        no_url = confirm_calls[0]["no"]
        assert emp_id not in yes_url and pwd not in yes_url

        # Clicking YES must NOT grant dashboard access; it redirects to OTP page and sends 6-digit OTP
        yes_path = yes_url.split(base_url)[-1] if base_url in yes_url else "/" + yes_url.split("/", 3)[-1]
        r_yes = c.get(yes_path)
        assert r_yes.status_code == 302
        assert "/auth/stepup/otp" in r_yes.headers["location"]
        assert "auth_token" not in r_yes.cookies
        assert len(otp_calls) == 1

        # Replay of YES or NO token must be blocked
        assert "already been used" in c.get(yes_path).text.lower()
        no_path = no_url.split(base_url)[-1] if base_url in no_url else "/" + no_url.split("/", 3)[-1]
        assert "already been used" in c.get(no_path).text.lower()

        # Load OTP screen to get CSRF token
        r_otp_pg = c.get(r_yes.headers["location"])
        assert r_otp_pg.status_code == 200
        csrf = _extract_csrf(r_otp_pg.text)
        cid = r_yes.headers["location"].split("cid=")[-1]

        # Submit correct OTP -> grants JWT & redirects to dashboard, resets failed_count
        r_ok = c.post("/auth/stepup/verify-otp", data={"cid": cid, "otp": otp_calls[0]["otp"], "csrf_token": csrf})
        assert r_ok.status_code == 302
        assert r_ok.headers["location"].endswith("/")
        assert "auth_token" in r_ok.cookies

    st = app_module.db["login_security_states"].find_one({"employee_id": emp_id})
    assert st["failed_count"] == 0 and st["stepup_required"] is False
    assert admin_client.get("/api/security/stepup-overview").status_code == 200


@pytest.mark.logic
def test_stepup_02_no_button_locks_account_and_records_critical_incident(base_url, admin_client, app_module, fresh_employee, monkeypatch):
    """Clicking NO, NOT ME blocks login, temporarily locks account, records CRITICAL alert & incident, and admin can unlock."""
    uname = fresh_employee["username"]
    emp_id = fresh_employee["employee_id"]
    pwd = fresh_employee["password"]

    confirm_calls = []
    lock_emails = []
    monkeypatch.setattr(app_module, "send_security_confirmation_email",
                        lambda to, yes_u, no_u, name="", ip="": confirm_calls.append({"yes": yes_u, "no": no_u}))
    monkeypatch.setattr(app_module, "send_security_lock_email",
                        lambda to, name="", mins=15, ip="", reason="": lock_emails.append(to))

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        for _ in range(3):
            c.post("/login", data={"username": uname, "password": "WrongPassword!"})
        r_4th = c.post("/login", data={"username": uname, "password": pwd})
        assert "/auth/stepup/pending" in r_4th.headers["location"]

        no_url = confirm_calls[0]["no"]
        no_path = no_url.split(base_url)[-1] if base_url in no_url else "/" + no_url.split("/", 3)[-1]
        r_no = c.get(no_path)
        assert r_no.status_code == 200
        assert "access blocked" in r_no.text.lower()
        assert len(lock_emails) == 1

        # Subsequent login attempt during lock must be denied
        r_locked = c.post("/login", data={"username": uname, "password": pwd})
        assert r_locked.status_code == 200
        assert "temporarily locked" in r_locked.text.lower()
        assert "auth_token" not in r_locked.cookies

    incidents = list(app_module.db["security_incidents"].find({"employee_id": emp_id}))
    assert any(i["severity"] == "CRITICAL" for i in incidents)

    # Admin unlock restores access
    r_unl = admin_client.post(f"/api/security/unlock/{emp_id}")
    assert r_unl.status_code == 200
    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c2:
        r_ok = c2.post("/login", data={"username": uname, "password": pwd})
        assert r_ok.status_code == 302


@pytest.mark.logic
def test_stepup_03_wrong_otp_blocks_and_locks_account(base_url, app_module, fresh_employee, monkeypatch):
    """Entering wrong step-up OTP max times displays 'Access Blocked – Identity Verification Failed.' and locks account."""
    uname = fresh_employee["username"]
    emp_id = fresh_employee["employee_id"]
    pwd = fresh_employee["password"]

    confirm_calls = []
    monkeypatch.setattr(app_module, "send_security_confirmation_email",
                        lambda to, yes_u, no_u, name="", ip="": confirm_calls.append({"yes": yes_u}))
    monkeypatch.setattr(app_module, "send_otp_email", lambda to, otp, name="": None)
    monkeypatch.setattr(app_module, "send_security_lock_email", lambda *a, **kw: None)

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        for _ in range(3):
            c.post("/login", data={"username": uname, "password": "WrongPassword!"})
        c.post("/login", data={"username": uname, "password": pwd})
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

