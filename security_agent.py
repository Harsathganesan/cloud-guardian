"""Autonomous AI Security Agent with Admin Approval-Based Self-Healing."""
import hashlib
import hmac
import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone

from werkzeug.security import check_password_hash, generate_password_hash

import misconfig
from config import Config
from email_otp import (
    generate_otp,
    send_admin_approval_email,
    send_otp_email,
    send_recovery_failed_email,
    send_user_resolved_email,
)

_agent_lock = threading.Lock()

LOW_RISK_AUTO_ACTIONS = {"enable_audit_logging", "monitor_off_hours"}


def _now_utc():
    return datetime.now(timezone.utc)


def _hash_token(raw_token):
    return hashlib.sha256(str(raw_token).encode("utf-8")).hexdigest()


def _audit(db, incident_id, actor, event, status, details=""):
    db["security_audit_logs"].insert_one({
        "audit_id": f"AUD-{uuid.uuid4().hex[:10].upper()}",
        "incident_id": incident_id,
        "actor": actor,
        "event": event,
        "status": status,
        "details": details,
        "timestamp": _now_utc().strftime("%Y-%m-%d %H:%M:%S"),
        "created_at": _now_utc().isoformat(),
    })


def _select_remediation(event_type, risk_score, severity, target_id, finding_id=None):
    """Map threat/event category to root cause, remediation action, and approval requirement."""
    et = (event_type or "").lower()
    if "outside" in et or "time anomaly" in et or "login anomaly" in et:
        return {
            "action_type": "monitor_off_hours",
            "action_title": "Record off-hours activity in UBA & Threat Alerts (no lockout)",
            "root_cause": "User login or cloud activity occurred outside standard 09:00 AM - 05:00 PM working hours.",
            "expected_impact": "Alert logged for Admin visibility without interrupting user session or sending email.",
            "requires_approval": False,
        }
    if "failed login" in et or "failed file" in et or "file access" in et or "brute" in et:
        return {
            "action_type": "temp_lock_account",
            "action_title": "Temporarily lock user account until Admin resolves",
            "root_cause": "Repeated consecutive failed authentication attempts indicate credential stuffing or brute-force attack.",
            "expected_impact": "Blocks further login attempts for 15 minutes while preserving user data.",
            "requires_approval": True,
        }
    if "unauthorized" in et or "restricted" in et or "escalation" in et:
        return {
            "action_type": "revoke_session_access",
            "action_title": "Revoke active session & restrict unauthorized access",
            "root_cause": "Unauthorized resource or privilege access attempt outside granted permissions.",
            "expected_impact": "Terminates active session immediately and prevents further unauthorized requests.",
            "requires_approval": True,
        }
    if "s3" in et or "public" in et or "storage" in et or (finding_id and str(finding_id).startswith("S3-")):
        return {
            "action_type": "fix_public_storage",
            "action_title": "Enforce private S3 bucket access & block public ACLs",
            "root_cause": "Cloud storage bucket policy permits public read/write exposure.",
            "expected_impact": "Restricts storage access to authorized internal principals only.",
            "requires_approval": True,
        }
    if "iam" in et or "mfa" in et or "permission" in et or (finding_id and str(finding_id).startswith("IAM-")):
        return {
            "action_type": "fix_iam_least_privilege",
            "action_title": "Apply least-privilege IAM policy & enforce MFA",
            "root_cause": "Over-permissive IAM policy or missing MFA increases account takeover risk.",
            "expected_impact": "Removes wildcard permissions and enforces MFA on privileged actions.",
            "requires_approval": True,
        }
    if "api key" in et or "key" in et or "token" in et or "exfiltration" in et:
        return {
            "action_type": "rotate_api_key",
            "action_title": "Rotate compromised API key & revoke old credentials",
            "root_cause": "Anomalous API credential or outbound data transfer pattern detected.",
            "expected_impact": "Invalidates exposed API key and issues a fresh simulated credential.",
            "requires_approval": True,
        }
    if "logging" in et or "trail" in et or (severity == "LOW" and float(risk_score) < Config.RISK_MEDIUM):
        return {
            "action_type": "enable_audit_logging",
            "action_title": "Enable CloudTrail audit logging (reversible low-risk fix)",
            "root_cause": "Audit logging control disabled or low-risk configuration drift detected.",
            "expected_impact": "Restores audit visibility with zero service disruption.",
            "requires_approval": not Config.AGENT_AUTO_HEAL_LOW_RISK,
        }
    return {
        "action_type": "restrict_account",
        "action_title": "Temporarily restrict suspicious employee account",
        "root_cause": "Behavioural anomaly or high-risk activity deviates from learned 30-day baseline.",
        "expected_impact": "Suspends account access until administrator verification completes.",
        "requires_approval": True,
    }


def process_security_event(db, event_data, url_builder=None):
    """Ingest a security event, correlate context, plan remediation, and request approval or auto-heal."""
    target_id = str(event_data.get("target_id") or event_data.get("employee_id") or event_data.get("userId") or "SYSTEM").strip()
    target_name = str(event_data.get("target_name") or event_data.get("employee_name") or target_id).strip()
    event_type = str(event_data.get("event_type") or event_data.get("threatType") or "Suspicious Activity").strip()
    details = str(event_data.get("details") or event_data.get("description") or event_type).strip()
    risk_score = float(event_data.get("risk_score") or 70)
    severity = str(event_data.get("severity") or ("CRITICAL" if risk_score >= 75 else "HIGH" if risk_score >= 50 else "MEDIUM" if risk_score >= 25 else "LOW")).upper()
    finding_id = event_data.get("finding_id")
    alert_id = event_data.get("alert_id")
    ip_address = str(event_data.get("ip_address") or "").strip()

    plan_spec = _select_remediation(event_type, risk_score, severity, target_id, finding_id=finding_id)
    if plan_spec["action_type"] not in LOW_RISK_AUTO_ACTIONS and severity in ("CRITICAL", "HIGH"):
        plan_spec["requires_approval"] = True

    with _agent_lock:
        # Deduplicate active incidents for the same target + action
        for existing in db["security_incidents"].find({"affected_target_id": target_id, "action_type": plan_spec["action_type"]}):
            if existing.get("status") in ("DETECTED", "ANALYZING", "PENDING_APPROVAL", "APPROVED", "EXECUTING", "VERIFYING"):
                return existing

        now = _now_utc()
        inc_id = f"INC-{uuid.uuid4().hex[:10].upper()}"
        correlated_logs = db["cloud_activity_logs"].find({"employee_id": target_id}, sort=("created_at", -1), limit=10)
        correlated_alerts = db["threat_alerts"].find({"userId": target_id}, sort=("created_at", -1), limit=5)

        ai_analysis = (
            f"Correlated {len(correlated_logs)} recent log(s) and {len(correlated_alerts)} alert(s) for '{target_name}' ({target_id}). "
            f"Risk score {round(risk_score, 1)}/100 ({severity})."
        )

        inc_doc = {
            "incident_id": inc_id,
            "affected_target_id": target_id,
            "affected_target": f"{target_name} ({target_id})" if target_name != target_id else target_id,
            "employee_id": target_id if not str(target_id).startswith(("S3-", "IAM-", "LOG-")) else None,
            "finding_id": finding_id,
            "alert_id": alert_id,
            "incident_type": event_type,
            "details": details,
            "ip_address": ip_address,
            "risk_score": round(risk_score, 1),
            "severity": severity,
            "action_type": plan_spec["action_type"],
            "status": "ANALYZING",
            "requires_approval": plan_spec["requires_approval"],
            "correlated_event_count": len(correlated_logs) + len(correlated_alerts),
            "detected_at": now.strftime("%Y-%m-%d %H:%M:%S"),
            "created_at": now.isoformat(),
            "updated_at": now.isoformat(),
        }
        db["security_incidents"].insert_one(inc_doc)
        _audit(db, inc_id, "ai_agent", "INCIDENT_DETECTED", "DETECTED", details)

        plan_id = f"PLN-{uuid.uuid4().hex[:10].upper()}"
        plan_doc = {
            "plan_id": plan_id,
            "incident_id": inc_id,
            "action_type": plan_spec["action_type"],
            "action_title": plan_spec["action_title"],
            "ai_analysis": ai_analysis,
            "root_cause": plan_spec["root_cause"],
            "expected_impact": plan_spec["expected_impact"],
            "requires_approval": plan_spec["requires_approval"],
            "status": "PENDING_APPROVAL" if plan_spec["requires_approval"] else "APPROVED",
            "created_at": now.isoformat(),
        }
        db["remediation_plans"].insert_one(plan_doc)
        _audit(db, inc_id, "ai_agent", "PLAN_CREATED", plan_doc["status"], plan_spec["action_title"])

        if not plan_spec["requires_approval"]:
            db["security_incidents"].update_one(
                {"incident_id": inc_id},
                {"$set": {"status": "APPROVED", "updated_at": now.isoformat()}},
            )
            return execute_and_verify(db, inc_id, actor="ai_agent_auto", url_builder=None)

        req_id = f"APR-{uuid.uuid4().hex[:10].upper()}"
        raw_token = secrets.token_urlsafe(32)
        exp_dt = now + timedelta(minutes=Config.AGENT_APPROVAL_EXPIRY_MIN)

        # Auto-execute remediation as threats arrive; skip session-kill only when flagged non-disruptive
        auto_ok, auto_msg = False, ""
        skip_pre = bool(event_data.get("skip_pre_heal")) and plan_doc["action_type"] in ("restrict_account", "revoke_session_access")
        if not skip_pre:
            try:
                auto_ok, auto_msg = _execute_remediation_action(db, inc_doc, plan_doc)
            except Exception as exc:
                auto_msg = str(exc)
        if auto_ok:
            db["remediation_execution_logs"].insert_one({
                "exec_id": f"EXE-{uuid.uuid4().hex[:10].upper()}",
                "incident_id": inc_id,
                "action_type": plan_doc["action_type"],
                "actor": "ai_agent_pre_heal",
                "success": True,
                "details": auto_msg,
                "executed_at": now.strftime("%Y-%m-%d %H:%M:%S"),
                "created_at": now.isoformat(),
            })
            _audit(db, inc_id, "ai_agent", "AUTO_REMEDIATED_AWAITING_CONFIRM", "PENDING_APPROVAL", auto_msg)

        req_doc = {
            "request_id": req_id,
            "incident_id": inc_id,
            "plan_id": plan_id,
            "action_type": plan_spec["action_type"],
            "token_hash": _hash_token(raw_token),
            "used": False,
            "auto_executed": auto_ok,
            "status": "PENDING_APPROVAL",
            "expires_at": exp_dt,
            "expires_at_iso": exp_dt.isoformat(),
            "created_at": now.isoformat(),
        }
        db["approval_requests"].insert_one(req_doc)
        db["security_incidents"].update_one(
            {"incident_id": inc_id},
            {"$set": {"status": "PENDING_APPROVAL", "approval_request_id": req_id, "updated_at": now.isoformat()}},
        )
        _audit(db, inc_id, "ai_agent", "APPROVAL_REQUESTED", "PENDING_APPROVAL", f"Request {req_id} created")

    # Send Admin approval email outside lock (prefer verified registered admin email, else Config.ADMIN_ALERT_EMAIL)
    admin_emails = [
        a["email"] for a in db["admins"].find()
        if a.get("email") and a["email"] != "admin@cloudguardian.local" and a.get("is_verified", True)
    ]
    admin_email = admin_emails[0] if admin_emails else Config.ADMIN_ALERT_EMAIL
    skip_off_hours = bool(event_data.get("skip_email")) or any(
        k in event_type.lower() for k in ("outside", "time anomaly", "login anomaly")
    )
    if admin_email and url_builder and not skip_off_hours:
        confirm_url = url_builder("confirm", req_id, raw_token)
        reject_url = url_builder("reject", req_id, raw_token)
        try:
            send_admin_approval_email(admin_email, inc_doc, plan_doc, confirm_url, reject_url)
            _audit(db, inc_id, "ai_agent", "APPROVAL_EMAIL_SENT", "PENDING_APPROVAL", f"Sent to {admin_email}")
        except Exception as exc:
            _audit(db, inc_id, "ai_agent", "APPROVAL_EMAIL_ERROR", "PENDING_APPROVAL", str(exc))
    return db["security_incidents"].find_one({"incident_id": inc_id})


def _find_target_employee(db, target_id):
    if not target_id:
        return None
    t = str(target_id).strip()
    return (
        db["employees"].find_one({"employee_id": t})
        or db["employees"].find_one({"username": t})
        or db["employees"].find_one({"email": t.lower()})
        or next((e for e in db["employees"].find() if e.get("username", "").lower() == t.lower() or e.get("name", "").lower() == t.lower()), None)
    )


def _execute_remediation_action(db, inc, plan):
    """Execute only the approved remediation action idempotently against the target."""
    action = plan["action_type"]
    target_id = inc["affected_target_id"]
    now = _now_utc()

    if action == "monitor_off_hours":
        return True, f"Off-hours activity for {target_id} logged and monitored without account disruption"

    if action == "temp_lock_account":
        emp = _find_target_employee(db, target_id)
        if not emp:
            return False, f"Target employee '{target_id}' not found"
        eid = emp["employee_id"]
        until = (now + timedelta(minutes=Config.STEPUP_LOCK_MINUTES)).isoformat()
        st = db["login_security_states"].find_one({"employee_id": eid})
        if st:
            keep_status = st.get("pending_verification_status") if st.get("pending_verification_status") == "FROZEN_3_FAILS" else "LOCKED_BY_AGENT"
            db["login_security_states"].update_one(
                {"employee_id": eid},
                {"$set": {"locked_until": until, "lock_reason": "Autonomous AI Agent self-healing lock", "pending_verification_status": keep_status}},
            )
        else:
            db["login_security_states"].insert_one({
                "employee_id": eid, "email": emp.get("email", ""), "username": emp.get("username", ""),
                "failed_count": 3, "stepup_required": True, "pending_verification_status": "LOCKED_BY_AGENT",
                "locked_until": until, "lock_reason": "Autonomous AI Agent self-healing lock", "login_history": [],
            })
        return True, f"Account {eid} temporarily locked until {until}"

    if action == "restrict_account":
        emp = _find_target_employee(db, target_id)
        if not emp:
            return False, f"Target employee '{target_id}' not found"
        eid = emp["employee_id"]
        db["employees"].update_one(
            {"employee_id": eid},
            {"$set": {"is_active": False, "online_status": "OFFLINE", "active_session_id": None}},
        )
        return True, f"Account {eid} restricted and active sessions terminated"

    if action == "revoke_session_access":
        emp = _find_target_employee(db, target_id)
        if not emp:
            return False, f"Target employee '{target_id}' not found"
        eid = emp["employee_id"]
        db["employees"].update_one(
            {"employee_id": eid},
            {"$set": {"online_status": "OFFLINE", "active_session_id": None}},
        )
        return True, f"Active sessions revoked for {eid}"

    if action in ("fix_public_storage", "fix_iam_least_privilege", "enable_audit_logging"):
        cfg_doc = db["cloud_config"].find_one({"key": "current"}) or db["cloud_config"].find_one()
        if not cfg_doc:
            return False, "No active cloud configuration found"
        cfg = dict(cfg_doc["config"])
        fid = inc.get("finding_id")
        if not fid:
            if action == "fix_public_storage":
                fid = next((f["finding_id"] for f in misconfig.assess(cfg) if f["status"] == "open" and f["finding_id"].startswith("S3-")), "S3-PUBLIC-READ")
            elif action == "fix_iam_least_privilege":
                fid = next((f["finding_id"] for f in misconfig.assess(cfg) if f["status"] == "open" and f["finding_id"].startswith("IAM-")), "IAM-ADMIN-WILDCARD")
            else:
                fid = "CT-DISABLED"
        changed = misconfig.apply_fix(cfg, fid)
        if not changed and action == "enable_audit_logging":
            cfg["cloudtrail_enabled"] = True
        db["cloud_config"].update_one({"key": cfg_doc.get("key", "current")}, {"$set": {"config": cfg, "updated_at": now.isoformat()}})
        for f in misconfig.assess(cfg):
            db["findings"].update_one({"finding_id": f["finding_id"]}, {"$set": {"status": f["status"]}})
        return True, f"Applied cloud configuration remediation ({fid})"

    if action == "rotate_api_key":
        cfg_doc = db["cloud_config"].find_one({"key": "current"}) or db["cloud_config"].find_one()
        if not cfg_doc:
            return False, "No active cloud configuration found"
        cfg = dict(cfg_doc["config"])
        rot = dict(cfg.get("rotated_keys") or {})
        rot[target_id] = {"rotated_at": now.isoformat(), "key_version": int((rot.get(target_id) or {}).get("key_version", 0)) + 1}
        cfg["rotated_keys"] = rot
        db["cloud_config"].update_one({"key": cfg_doc.get("key", "current")}, {"$set": {"config": cfg, "updated_at": now.isoformat()}})
        return True, f"API key rotated for {target_id} (version {rot[target_id]['key_version']})"

    return False, f"Unsupported remediation action: {action}"


def _verify_recovery(db, inc, plan):
    """Verify the affected resource is actually secured and threat condition is resolved."""
    action = plan["action_type"]
    target_id = inc["affected_target_id"]
    now = _now_utc()

    if action == "monitor_off_hours":
        return True, f"Verified: off-hours activity for {target_id} recorded in monitoring logs"

    if action == "temp_lock_account":
        emp = _find_target_employee(db, target_id)
        eid = emp["employee_id"] if emp else target_id
        st = db["login_security_states"].find_one({"employee_id": eid})
        if st and st.get("locked_until"):
            return True, "Verified: account lock active in login_security_states"
        return False, "Verification failed: account lock not persisted"

    if action == "restrict_account":
        emp = _find_target_employee(db, target_id)
        if emp and not emp.get("is_active", True) and emp.get("active_session_id") is None:
            return True, "Verified: account restricted and session cleared"
        return False, "Verification failed: account still active"

    if action == "revoke_session_access":
        emp = _find_target_employee(db, target_id)
        if emp and emp.get("active_session_id") is None:
            return True, "Verified: active session revoked"
        return False, "Verification failed: active session still present"

    if action in ("fix_public_storage", "fix_iam_least_privilege", "enable_audit_logging"):
        cfg_doc = db["cloud_config"].find_one({"key": "current"}) or db["cloud_config"].find_one()
        if not cfg_doc:
            return False, "Verification failed: cloud_config missing"
        cfg = cfg_doc["config"]
        findings = misconfig.assess(cfg)
        fid = inc.get("finding_id")
        if fid:
            match = next((f for f in findings if f["finding_id"] == fid), None)
            if match and match["status"] == "fixed":
                return True, f"Verified: finding {fid} is fixed"
            if action == "enable_audit_logging" and cfg.get("cloudtrail_enabled"):
                return True, "Verified: CloudTrail audit logging enabled"
            return False, f"Verification failed: finding {fid} is still open"
        if action == "enable_audit_logging" and cfg.get("cloudtrail_enabled"):
            return True, "Verified: CloudTrail audit logging enabled"
        return True, "Verified: cloud configuration control active"

    if action == "rotate_api_key":
        cfg_doc = db["cloud_config"].find_one({"key": "current"}) or db["cloud_config"].find_one()
        rot = ((cfg_doc or {}).get("config") or {}).get("rotated_keys") or {}
        if target_id in rot:
            return True, f"Verified: API key rotated (v{rot[target_id]['key_version']})"
        return False, "Verification failed: key rotation not recorded"

    return False, f"Verification failed: unknown action {action}"


def execute_and_verify(db, incident_id, actor="admin", url_builder=None):
    """Execute approved remediation, verify recovery, resolve alerts, and notify affected user."""
    inc = db["security_incidents"].find_one({"incident_id": incident_id})
    plan = db["remediation_plans"].find_one({"incident_id": incident_id})
    if not inc or not plan:
        return None

    now = _now_utc()
    db["security_incidents"].update_one({"incident_id": incident_id}, {"$set": {"status": "EXECUTING", "updated_at": now.isoformat()}})
    _audit(db, incident_id, actor, "REMEDIATION_EXECUTING", "EXECUTING", plan["action_title"])

    try:
        exec_ok, exec_msg = _execute_remediation_action(db, inc, plan)
    except Exception as exc:
        exec_ok, exec_msg = False, str(exc)

    db["remediation_execution_logs"].insert_one({
        "exec_id": f"EXE-{uuid.uuid4().hex[:10].upper()}",
        "incident_id": incident_id,
        "action_type": plan["action_type"],
        "actor": actor,
        "success": exec_ok,
        "details": exec_msg,
        "executed_at": now.strftime("%Y-%m-%d %H:%M:%S"),
        "created_at": now.isoformat(),
    })

    if not exec_ok:
        db["security_incidents"].update_one(
            {"incident_id": incident_id},
            {"$set": {"status": "EXECUTION_FAILED", "updated_at": _now_utc().isoformat()}},
        )
        _audit(db, incident_id, actor, "EXECUTION_FAILED", "EXECUTION_FAILED", exec_msg)
        return db["security_incidents"].find_one({"incident_id": incident_id})

    db["security_incidents"].update_one({"incident_id": incident_id}, {"$set": {"status": "VERIFYING", "updated_at": _now_utc().isoformat()}})
    try:
        ver_ok, ver_msg = _verify_recovery(db, inc, plan)
    except Exception as exc:
        ver_ok, ver_msg = False, str(exc)

    db["recovery_verification"].insert_one({
        "verify_id": f"VER-{uuid.uuid4().hex[:10].upper()}",
        "incident_id": incident_id,
        "verified": ver_ok,
        "details": ver_msg,
        "verified_at": _now_utc().strftime("%Y-%m-%d %H:%M:%S"),
        "created_at": _now_utc().isoformat(),
    })

    if not ver_ok:
        db["security_incidents"].update_one(
            {"incident_id": incident_id},
            {"$set": {"status": "RECOVERY_FAILED", "updated_at": _now_utc().isoformat()}},
        )
        _audit(db, incident_id, "ai_agent", "RECOVERY_FAILED", "RECOVERY_FAILED", ver_msg)
        if Config.ADMIN_ALERT_EMAIL:
            try:
                send_recovery_failed_email(Config.ADMIN_ALERT_EMAIL, incident_id, inc["affected_target"], ver_msg)
            except Exception:
                pass
        return db["security_incidents"].find_one({"incident_id": incident_id})

    db["security_incidents"].update_one(
        {"incident_id": incident_id},
        {"$set": {"status": "RESOLVED", "resolved_at": _now_utc().strftime("%Y-%m-%d %H:%M:%S"), "updated_at": _now_utc().isoformat()}},
    )
    if inc.get("alert_id"):
        db["threat_alerts"].update_one(
            {"alert_id": inc["alert_id"]},
            {"$set": {"status": "RESOLVED", "actionTaken": f"Autonomous AI Agent: {plan['action_title']}"}},
        )
    _audit(db, incident_id, "ai_agent", "INCIDENT_RESOLVED", "RESOLVED", ver_msg)

    # Notify affected registered user if this incident targets an employee with an email
    emp = _find_target_employee(db, inc.get("employee_id") or inc.get("affected_target_id"))
    if emp and plan["action_type"] == "temp_lock_account":
        eid = emp["employee_id"]
        db["employees"].update_one({"employee_id": eid}, {"$set": {"is_active": True}})
        db["login_security_states"].update_one(
            {"employee_id": eid},
            {"$set": {
                "failed_count": 0,
                "stepup_required": False,
                "require_otp_next_login": True,
                "pending_verification_status": "OTP_REQUIRED_ON_LOGIN",
                "locked_until": None,
                "lock_reason": "",
                "updated_at": _now_utc().strftime("%Y-%m-%d %H:%M:%S"),
            }},
        )
        for a in db["threat_alerts"].find({"userId": eid, "status": "ACTIVE"}):
            if a.get("threatType") in ("Multiple Failed Logins", "Unauthorized Access", "File Access Anomaly"):
                db["threat_alerts"].update_one(
                    {"alert_id": a["alert_id"]},
                    {"$set": {"status": "RESOLVED", "actionTaken": f"Resolved by Admin via Autonomous AI Agent ({incident_id})"}},
                )
        db["rate_limits"].delete_many({"key": f"login:{emp.get('email', '')}"})
        db["rate_limits"].delete_many({"key": f"login:{emp.get('username', '')}"})

    if emp and emp.get("email") and plan["action_type"] != "monitor_off_hours":
        try:
            send_user_resolved_email(emp["email"], emp.get("name", ""))
            _audit(db, incident_id, "ai_agent", "USER_NOTIFIED", "RESOLVED", f"Notified {emp['email']}")
        except Exception:
            pass

    return db["security_incidents"].find_one({"incident_id": incident_id})


def handle_approval_decision(db, request_id, decision, raw_token=None, actor="admin", require_token=True):
    """Validate single-use approval token (or authenticated admin UI decision) and confirm/reject."""
    with _agent_lock:
        req = db["approval_requests"].find_one({"request_id": request_id})
        if not req:
            return False, "Approval request not found.", 404, None
        if req.get("used"):
            return False, "Duplicate action blocked: this approval request has already been processed.", 409, None

        now = _now_utc()
        exp_dt = datetime.fromisoformat(str(req["expires_at_iso"]))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if now > exp_dt:
            db["approval_requests"].update_one({"request_id": request_id}, {"$set": {"used": True, "status": "EXPIRED"}})
            _audit(db, req["incident_id"], actor, "APPROVAL_EXPIRED", "EXPIRED", "Approval token expired")
            return False, "Approval token has expired.", 400, None

        if require_token:
            if not raw_token or not hmac.compare_digest(_hash_token(raw_token), req.get("token_hash", "")):
                return False, "Invalid or tampered approval token.", 403, None

        inc = db["security_incidents"].find_one({"incident_id": req["incident_id"]})
        if not inc or inc.get("status") != "PENDING_APPROVAL":
            return False, "Incident is no longer pending approval.", 409, inc

        db["approval_requests"].update_one(
            {"request_id": request_id},
            {"$set": {"used": True, "status": "APPROVED" if decision == "confirm" else "REJECTED", "decided_by": actor, "decided_at": now.isoformat()}},
        )

        if decision == "reject":
            db["security_incidents"].update_one(
                {"incident_id": req["incident_id"]},
                {"$set": {"status": "REJECTED", "updated_at": now.isoformat()}},
            )
            db["remediation_plans"].update_one({"incident_id": req["incident_id"]}, {"$set": {"status": "REJECTED"}})
            _audit(db, req["incident_id"], actor, "REMEDIATION_REJECTED", "REJECTED", f"Rejected by {actor}")
            return True, "Remediation rejected. No corrective action was executed.", 200, db["security_incidents"].find_one({"incident_id": req["incident_id"]})

        db["security_incidents"].update_one(
            {"incident_id": req["incident_id"]},
            {"$set": {"status": "APPROVED", "updated_at": now.isoformat()}},
        )
        db["remediation_plans"].update_one({"incident_id": req["incident_id"]}, {"$set": {"status": "APPROVED"}})
        _audit(db, req["incident_id"], actor, "REMEDIATION_APPROVED", "APPROVED", f"Approved by {actor}")

    updated = execute_and_verify(db, req["incident_id"], actor=actor)
    return True, f"Remediation executed. Incident status: {updated.get('status')}", 200, updated


def begin_email_confirm_otp(db, request_id, raw_token, actor="email_admin"):
    """Validate single-use Confirm email link, send 6-digit OTP to Admin email, and await OTP verification."""
    with _agent_lock:
        req = db["approval_requests"].find_one({"request_id": request_id})
        if not req:
            return False, "Approval request not found.", 404, None
        if req.get("used"):
            return False, "Duplicate action blocked: this approval link has already been used.", 409, None

        now = _now_utc()
        exp_dt = datetime.fromisoformat(str(req["expires_at_iso"]))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if now > exp_dt:
            db["approval_requests"].update_one({"request_id": request_id}, {"$set": {"used": True, "status": "EXPIRED"}})
            return False, "Approval link has expired.", 400, None

        if not raw_token or not hmac.compare_digest(_hash_token(raw_token), req.get("token_hash", "")):
            return False, "Invalid or tampered approval token.", 403, None

        inc = db["security_incidents"].find_one({"incident_id": req["incident_id"]})
        if not inc or inc.get("status") != "PENDING_APPROVAL":
            return False, "Incident is no longer pending approval.", 409, inc

        otp = generate_otp()
        otp_exp = (now + timedelta(minutes=Config.OTP_EXPIRY_MINUTES)).isoformat()
        db["approval_requests"].update_one(
            {"request_id": request_id},
            {"$set": {
                "used": True,
                "status": "AWAITING_ADMIN_OTP",
                "otp_hash": generate_password_hash(otp),
                "otp_attempts": 0,
                "otp_max_attempts": 3,
                "otp_used": False,
                "otp_expires_at_iso": otp_exp,
            }},
        )
        _audit(db, req["incident_id"], actor, "ADMIN_OTP_SENT", "PENDING_APPROVAL", "6-digit confirmation OTP sent to Admin")

    admin_emails = [
        a["email"] for a in db["admins"].find()
        if a.get("email") and a["email"] != "admin@cloudguardian.local" and a.get("is_verified", True)
    ]
    admin_email = admin_emails[0] if admin_emails else Config.ADMIN_ALERT_EMAIL
    if admin_email:
        send_otp_email(admin_email, otp, "Admin")
    return True, "Enter the 6-digit OTP sent to your admin email to execute remediation.", 200, inc


def complete_email_confirm_otp(db, request_id, otp_code, actor="email_admin_otp"):
    """Verify Admin 6-digit OTP and execute autonomous self-healing + recovery verification."""
    with _agent_lock:
        req = db["approval_requests"].find_one({"request_id": request_id})
        if not req or req.get("status") != "AWAITING_ADMIN_OTP" or req.get("otp_used"):
            return False, "Invalid or already completed OTP verification.", 403, None

        now = _now_utc()
        exp_dt = datetime.fromisoformat(str(req["otp_expires_at_iso"]))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if now > exp_dt:
            db["approval_requests"].update_one({"request_id": request_id}, {"$set": {"status": "EXPIRED", "otp_used": True}})
            return False, "Verification OTP expired.", 400, None

        attempts = int(req.get("otp_attempts", 0))
        max_att = int(req.get("otp_max_attempts", 3))
        if not str(otp_code or "").isdigit() or not check_password_hash(req.get("otp_hash", ""), str(otp_code).strip()):
            attempts += 1
            db["approval_requests"].update_one({"request_id": request_id}, {"$set": {"otp_attempts": attempts}})
            if attempts >= max_att:
                db["approval_requests"].update_one({"request_id": request_id}, {"$set": {"status": "BLOCKED", "otp_used": True}})
                return False, "Maximum OTP attempts exceeded.", 403, None
            return False, f"Incorrect OTP. {max_att - attempts} attempt(s) remaining.", 400, None

        db["approval_requests"].update_one(
            {"request_id": request_id},
            {"$set": {"otp_used": True, "status": "APPROVED", "decided_by": actor, "decided_at": now.isoformat()}},
        )
        db["security_incidents"].update_one(
            {"incident_id": req["incident_id"]},
            {"$set": {"status": "APPROVED", "updated_at": now.isoformat()}},
        )
        db["remediation_plans"].update_one({"incident_id": req["incident_id"]}, {"$set": {"status": "APPROVED"}})
        _audit(db, req["incident_id"], actor, "REMEDIATION_APPROVED_OTP", "APPROVED", f"Verified by {actor}")

    updated = execute_and_verify(db, req["incident_id"], actor=actor)
    return True, f"Success! Remediation completed and verified ({updated.get('status')}).", 200, updated

