"""Automated tests for Autonomous AI Security Agent & Admin Approval Self-Healing."""
from datetime import datetime, timedelta, timezone
import re

# pyrefly: ignore[missing-import]
import httpx
# pyrefly: ignore[missing-import]
import pytest


@pytest.mark.logic
def test_agent_01_full_workflow_email_approval_heal_verify_and_user_notify(
    base_url, admin_client, app_module, fresh_employee, monkeypatch
):
    """Security Event -> AI Plan -> Admin Email -> Confirm -> OTP Verify (no login needed) -> Self-Heal -> User Email."""
    import security_agent
    emp_id = fresh_employee["employee_id"]

    admin_emails = []
    admin_otps = []
    user_emails = []
    monkeypatch.setattr(security_agent, "send_admin_approval_email",
                        lambda to, inc, plan, c_url, r_url: admin_emails.append({"to": to, "c": c_url, "r": r_url, "inc": inc["incident_id"]}))
    monkeypatch.setattr(security_agent, "send_otp_email",
                        lambda to, otp, name="": admin_otps.append({"to": to, "otp": otp}))
    monkeypatch.setattr(security_agent, "send_user_resolved_email",
                        lambda to, name="": user_emails.append({"to": to, "name": name}))

    # Employee cannot approve or access agent dashboard (log in before agent auto-locks target)
    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as emp_c:
        assert emp_c.post("/login", data={"username": fresh_employee["username"], "password": fresh_employee["password"]}).status_code == 302
        admin_emails.clear()

        r_an = admin_client.post("/api/agent/analyze", json={
            "target_id": emp_id,
            "target_name": fresh_employee["name"],
            "event_type": "Multiple Failed Logins",
            "details": "5 failed login attempts detected",
            "severity": "HIGH",
            "risk_score": 72,
            "ip_address": "10.9.8.7",
        })
        assert r_an.status_code == 200
        inc = r_an.json()["incident"]
        assert inc["status"] == "PENDING_APPROVAL"
        assert len(admin_emails) == 1
        assert emp_c.get("/api/agent/dashboard").status_code == 403
        assert emp_c.post(f"/api/agent/approve/{inc['approval_request_id']}").status_code == 403

    # Admin clicks Confirm from email (fresh unauthenticated client — no Admin login required!)
    c_url = admin_emails[0]["c"]
    c_path = "/" + c_url.split("/", 3)[-1]
    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as mail_c:
        r_conf = mail_c.get(c_path)
        assert r_conf.status_code == 200
        assert len(admin_otps) == 1
        m_csrf = re.search(r'name="csrf_token"\s+value="([^"]+)"', r_conf.text)
        assert m_csrf is not None

        # Duplicate confirmation / replay must be blocked (409)
        r_dup = mail_c.get(c_path)
        assert r_dup.status_code == 409

        # Submit Admin OTP -> executes remediation, verifies recovery, notifies user
        r_otp = mail_c.post("/agent/approval/verify-otp", data={
            "rid": inc["approval_request_id"],
            "otp": admin_otps[0]["otp"],
            "csrf_token": m_csrf.group(1),
        })
        assert r_otp.status_code == 200
        assert "Resolved" in r_otp.text

    # Incident must now be RESOLVED, account locked, verification recorded, and user notified
    r_det = admin_client.get(f"/api/agent/incidents/{inc['incident_id']}")
    assert r_det.status_code == 200
    det = r_det.json()
    assert det["incident"]["status"] == "RESOLVED"
    assert len(det["executions"]) >= 1 and any(e["success"] is True for e in det["executions"])
    assert len(det["verifications"]) == 1 and det["verifications"][0]["verified"] is True
    assert len(user_emails) == 1 and user_emails[0]["to"] == "qa@cloudguardian.test"

    st = app_module.db["login_security_states"].find_one({"employee_id": emp_id})
    assert st and st.get("locked_until") is None and st.get("require_otp_next_login") is True


@pytest.mark.logic
def test_agent_02_rejection_and_expired_token(admin_client, app_module, fresh_employee, monkeypatch):
    """Admin rejection marks REJECTED without execution; expired token is blocked."""
    import security_agent
    monkeypatch.setattr(security_agent, "send_admin_approval_email", lambda *a, **kw: None)

    # 1) Rejection via UI endpoint
    r1 = admin_client.post("/api/agent/analyze", json={
        "target_id": "S3-PUBLIC-READ",
        "target_name": "Public S3 Bucket",
        "event_type": "Public S3 Storage Exposure",
        "severity": "CRITICAL",
        "risk_score": 88,
        "finding_id": "S3-PUBLIC-READ",
    })
    inc1 = r1.json()["incident"]
    req_id1 = inc1["approval_request_id"]
    r_rej = admin_client.post(f"/api/agent/reject/{req_id1}")
    assert r_rej.status_code == 200
    assert r_rej.json()["incident"]["status"] == "REJECTED"
    assert not any(e["actor"] == "admin" for e in app_module.db["remediation_execution_logs"].find({"incident_id": inc1["incident_id"]}))

    # 2) Expired approval token
    r2 = admin_client.post("/api/agent/analyze", json={
        "target_id": fresh_employee["employee_id"],
        "target_name": fresh_employee["name"],
        "event_type": "Unauthorized Access",
        "severity": "HIGH",
        "risk_score": 68,
    })
    inc2 = r2.json()["incident"]
    req_id2 = inc2["approval_request_id"]
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    app_module.db["approval_requests"].update_one({"request_id": req_id2}, {"$set": {"expires_at_iso": past}})
    r_exp = admin_client.post(f"/api/agent/approve/{req_id2}")
    assert r_exp.status_code == 400
    assert "expired" in r_exp.json()["message"].lower()


@pytest.mark.logic
def test_agent_03_execution_failure_recovery_failure_and_low_risk_auto_heal(
    admin_client, app_module, fresh_employee, monkeypatch
):
    """Test EXECUTION_FAILED on missing target, RECOVERY_FAILED notification, and low-risk auto-heal."""
    import security_agent
    monkeypatch.setattr(security_agent, "send_admin_approval_email", lambda *a, **kw: None)
    rec_fail_emails = []
    monkeypatch.setattr(security_agent, "send_recovery_failed_email",
                        lambda to, iid, tgt, det: rec_fail_emails.append(iid))

    # 1) Missing target -> EXECUTION_FAILED
    r1 = admin_client.post("/api/agent/analyze", json={
        "target_id": "EMP-NONEXISTENT-999",
        "target_name": "Ghost User",
        "event_type": "Multiple Failed Logins",
        "severity": "HIGH",
        "risk_score": 70,
    })
    inc1 = r1.json()["incident"]
    r_app1 = admin_client.post(f"/api/agent/approve/{inc1['approval_request_id']}")
    assert r_app1.status_code == 200
    assert r_app1.json()["incident"]["status"] == "EXECUTION_FAILED"

    # 2) Verification fails -> RECOVERY_FAILED + Admin notified
    monkeypatch.setattr(security_agent, "_verify_recovery", lambda db, inc, plan: (False, "Simulated verification failure"))
    r2 = admin_client.post("/api/agent/analyze", json={
        "target_id": fresh_employee["employee_id"],
        "target_name": fresh_employee["name"],
        "event_type": "Unauthorized Access",
        "severity": "HIGH",
        "risk_score": 65,
    })
    inc2 = r2.json()["incident"]
    r_app2 = admin_client.post(f"/api/agent/approve/{inc2['approval_request_id']}")
    assert r_app2.status_code == 200
    assert r_app2.json()["incident"]["status"] == "RECOVERY_FAILED"
    assert inc2["incident_id"] in rec_fail_emails

    # 3) Low-risk reversible auto-heal (with normal verification restored)
    monkeypatch.undo()
    monkeypatch.setattr(security_agent, "send_admin_approval_email", lambda *a, **kw: None)
    r3 = admin_client.post("/api/agent/analyze", json={
        "target_id": "LOG-CLOUDTRAIL-OFF",
        "target_name": "CloudTrail Audit",
        "event_type": "Audit Logging Drift",
        "severity": "LOW",
        "risk_score": 15,
        "finding_id": "LOG-CLOUDTRAIL-OFF",
    })
    assert r3.status_code == 200
    assert r3.json()["incident"]["status"] == "RESOLVED"
    assert admin_client.get("/api/agent/dashboard").status_code == 200

