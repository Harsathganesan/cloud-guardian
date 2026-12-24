"""AI-Based Autonomous Cloud Security Guardian + Admin & Employee Management System."""
import csv
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone
from functools import wraps
from urllib.parse import unquote

# pyrefly: ignore[missing-import]
import jwt
import pandas as pd
# pyrefly: ignore[missing-import]
from flask import Flask, Response, g, jsonify, redirect, render_template, request, url_for
from flask_socketio import SocketIO, join_room
# pyrefly: ignore[missing-import]
from werkzeug.security import check_password_hash, generate_password_hash

import behaviour
import misconfig
import risk_engine
import security_agent
from config import Config
from db import get_db
from email_otp import generate_otp, send_otp_email, send_security_confirmation_email, send_security_lock_email
from log_generator import generate_logs, sample_cloud_config
from ml.engine import GuardianEngine, behaviour_profiles

app = Flask(__name__)
app.config.from_object(Config)
app.config["TEMPLATES_AUTO_RELOAD"] = True
app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
socketio = SocketIO(app, cors_allowed_origins="*", async_mode="threading")


@app.template_filter("fmt12")
def _jinja_fmt12(val):
    if not val or val == "—":
        return val or "—"
    try:
        return datetime.strptime(str(val).strip()[:8], "%H:%M:%S").strftime("%I:%M:%S %p")
    except Exception:
        return val

db, DB_BACKEND = get_db()
engine = GuardianEngine(Config)
engine.load()

ROLES = {"admin": 3, "analyst": 2, "employee": 1, "viewer": 0}

# Track active WebSocket SIDs per employee_id for real-time disconnect detection
_emp_sockets = {}
_emp_timers = {}
_sock_lock = threading.Lock()

# In-memory rate limiter for failed password attempts (key -> list[float timestamps])
_fail_attempts = {}
_rate_lock = threading.Lock()
MAX_FAIL_ATTEMPTS = 3
RATE_WINDOW_SEC = 300


def _get_recent_fail_timestamps(key):
    now_ts = datetime.now(timezone.utc).timestamp()
    cutoff = now_ts - RATE_WINDOW_SEC
    with _rate_lock:
        mem_recent = [t for t in _fail_attempts.get(key, []) if t > cutoff]
        try:
            doc = db["rate_limits"].find_one({"key": key})
            db_recent = [t for t in (doc.get("attempts", []) if doc else []) if t > cutoff]
        except Exception:
            db_recent = []
        merged = sorted(set(mem_recent) | set(db_recent))[-20:]
        _fail_attempts[key] = merged
        return merged, now_ts


def _is_rate_limited(key):
    recent, _ = _get_recent_fail_timestamps(key)
    return len(recent) >= MAX_FAIL_ATTEMPTS


def _rate_limit_remaining_text(key):
    recent, now_ts = _get_recent_fail_timestamps(key)
    if not recent:
        return "5 minutes"
    wait_sec = max(1, int((recent[0] + RATE_WINDOW_SEC) - now_ts))
    mins, secs = divmod(wait_sec, 60)
    return f"{mins}m {secs}s" if mins else f"{secs}s"


def _record_fail_attempt(key):
    recent, now_ts = _get_recent_fail_timestamps(key)
    if recent and now_ts <= recent[-1]:
        now_ts = recent[-1] + 0.001
    recent.append(now_ts)
    with _rate_lock:
        _fail_attempts[key] = recent
    try:
        if db["rate_limits"].find_one({"key": key}):
            db["rate_limits"].update_one({"key": key}, {"$set": {"attempts": recent}})
        else:
            db["rate_limits"].insert_one({"key": key, "attempts": recent})
    except Exception:
        pass


def _clear_fail_attempts(key):
    with _rate_lock:
        _fail_attempts.pop(key, None)
    try:
        db["rate_limits"].delete_many({"key": key})
    except Exception:
        pass


# ------------------------------------------------------------------ time & JWT helpers
IST = timezone(timedelta(hours=5, minutes=30))


def now_dt():
    return datetime.now(IST).replace(tzinfo=None)


def now_date_time():
    dt = now_dt()
    return dt.strftime("%Y-%m-%d"), dt.strftime("%H:%M:%S")


def create_jwt(subject, role, name, employee_id=None, session_id=None):
    now_utc = datetime.now(timezone.utc)
    payload = {
        "sub": subject,
        "role": role,
        "name": name,
        "employee_id": employee_id,
        "session_id": session_id,
        "iat": now_utc,
        "exp": now_utc + timedelta(hours=Config.JWT_EXPIRY_HOURS),
    }
    return jwt.encode(payload, Config.SECRET_KEY, algorithm="HS256")


def decode_jwt(token):
    if not token:
        return None
    try:
        return jwt.decode(token, Config.SECRET_KEY, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None


def _extract_token(prefer_admin=False):
    auth = request.headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        return auth[7:].strip()
    if prefer_admin or request.headers.get("X-Portal") == "admin":
        return request.cookies.get("admin_auth_token") or request.cookies.get("auth_token")
    return request.cookies.get("auth_token") or request.cookies.get("admin_auth_token")


CLOUD_ACTIVITY_TYPES = {
    "LOGIN", "LOGOUT", "FILE_ACCESS", "FILE_UPLOAD", "FILE_DOWNLOAD",
    "FAILED_LOGIN", "UNAUTHORIZED_ACCESS", "CLOUD_ACTIVITY",
}


def record_cloud_log(activity_type, status, employee_id="", employee_name="", session_id="",
                     resource="", failure_reason="", details="", ip_address=None):
    """Persist a cloud activity log record to MongoDB and broadcast in real time to admins."""
    if activity_type not in CLOUD_ACTIVITY_TYPES:
        raise ValueError(f"Unsupported activity_type: {activity_type}")
    d, t = now_date_time()
    ip = ip_address or (request.remote_addr if request else None) or "127.0.0.1"
    doc = {
        "log_id": f"LOG-{uuid.uuid4().hex[:12].upper()}",
        "employee_id": employee_id or "UNKNOWN",
        "employee_name": employee_name or "Unknown",
        "activity_type": activity_type,
        "date": d,
        "time": t,
        "ip_address": ip,
        "session_id": session_id or "",
        "resource": resource or "",
        "status": status,
        "failure_reason": failure_reason or "",
        "details": details or f"{activity_type} - {status}",
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    db["cloud_activity_logs"].insert_one(doc)
    # pyrefly: ignore[unexpected-keyword]
    socketio.emit("cloud_log", {k: v for k, v in doc.items() if k != "_id"}, room="admins")
    alert = evaluate_threat_rules(doc)
    detect_behaviour_anomaly(doc)
    assess_and_save_risk(doc, {"alert_id": alert["alert_id"] if alert else ""})
    return doc


def assess_and_save_risk(event_doc, context=None, force_new_version=False):
    """Centralized backend risk assessment: computes score + XAI explanation and upserts into risk_assessments."""
    ctx = dict(context or {})
    emp_id = str(event_doc.get("employee_id") or event_doc.get("user") or "").strip()
    event_id = str(event_doc.get("event_id") or event_doc.get("log_id") or "").strip()
    if not emp_id or not event_id:
        raise ValueError("event_id and employee_id/user are required")

    if "category" not in ctx:
        atype = str(event_doc.get("activity_type") or event_doc.get("predicted_type") or "normal").lower()
        ctx["category"] = atype
    if "severity" not in ctx:
        st = str(event_doc.get("status") or "success").lower()
        ctx["severity"] = "high" if st in ("denied", "failure", "failed") else str(event_doc.get("risk_level") or "low").lower()

    # Gather real DB context if not explicitly passed
    d_str = str(event_doc.get("date") or str(event_doc.get("timestamp", ""))[:10])
    if "failed_login_count" not in ctx:
        ctx["failed_login_count"] = db["cloud_activity_logs"].count({"employee_id": emp_id, "activity_type": "FAILED_LOGIN"})
    if "file_access_count_today" not in ctx and d_str:
        ctx["file_access_count_today"] = sum(
            1 for x in db["cloud_activity_logs"].find({"employee_id": emp_id, "date": d_str})
            if x.get("activity_type") in ("FILE_ACCESS", "FILE_UPLOAD", "FILE_DOWNLOAD")
        )
    if "behaviour_deviation" not in ctx:
        ctx["behaviour_deviation"] = db["behaviour_anomalies"].count({"employee_id": emp_id, "review_status": "OPEN"}) > 0
    if "misconfig_title" not in ctx:
        hits = _correlate_misconfig_context(event_doc)
        ctx["misconfig_title"] = hits[0] if hits else None

    weights = {
        "work_start": Config.WORK_HOUR_START,
        "work_end": Config.WORK_HOUR_END,
        "max_daily_files": Config.MAX_DAILY_FILE_ACCESS,
    }
    res = risk_engine.calculate_risk(event_doc, ctx, weights=weights)
    existing = db["risk_assessments"].find_one({"event_id": event_id})
    if existing and not force_new_version:
        res["assessment_id"] = existing["assessment_id"]
        if existing.get("status") in ("INVESTIGATING", "RESOLVED", "MITIGATED"):
            res["status"] = existing["status"]
        db["risk_assessments"].update_one({"event_id": event_id}, {"$set": res})
    else:
        res["assessment_id"] = f"RSK-{uuid.uuid4().hex[:10].upper()}"
        db["risk_assessments"].insert_one(res)
    saved = db["risk_assessments"].find_one({"event_id": event_id})
    # pyrefly: ignore[unexpected-keyword]
    socketio.emit("risk_assessment", {k: v for k, v in saved.items() if k != "_id"}, room="admins")
    return saved


def _create_or_update_threat_alert(user_id, employee_name, threat_type, description, severity, ip_address, detected_at=None, source="rule_engine"):
    """Create a threat alert with deduplication for ongoing incidents (within 15 minutes)."""
    now_utc = datetime.now(timezone.utc)
    cutoff = (now_utc - timedelta(minutes=15)).isoformat()
    det = detected_at or now_dt().strftime("%Y-%m-%d %H:%M:%S")
    existing = db["threat_alerts"].find({"userId": user_id, "threatType": threat_type})
    for a in existing:
        if a.get("status") in ("ACTIVE", "INVESTIGATING") and a.get("created_at", "") >= cutoff:
            db["threat_alerts"].update_one(
                {"alert_id": a["alert_id"]},
                {"$set": {"description": description, "detectedAt": det, "ipAddress": ip_address, "created_at": now_utc.isoformat()}},
            )
            updated = db["threat_alerts"].find_one({"alert_id": a["alert_id"]})
            # pyrefly: ignore[unexpected-keyword]
            socketio.emit("threat_alert", {k: v for k, v in updated.items() if k != "_id"}, room="admins")
            return updated

    doc = {
        "alert_id": f"ALT-{uuid.uuid4().hex[:10].upper()}",
        "userId": user_id,
        "employeeName": employee_name,
        "threatType": threat_type,
        "description": description,
        "severity": severity,
        "ipAddress": ip_address,
        "detectedAt": det,
        "status": "ACTIVE",
        "actionTaken": "",
        "source": source,
        "created_at": now_utc.isoformat(),
    }
    db["threat_alerts"].insert_one(doc)
    # pyrefly: ignore[unexpected-keyword]
    socketio.emit("threat_alert", {k: v for k, v in doc.items() if k != "_id"}, room="admins")
    if (
        source != "ml_dataset"
        and severity in ("HIGH", "CRITICAL")
        and threat_type != "Suspicious Login Step-Up Triggered"
        and "/auth/stepup" not in description
    ):
        try:
            skip_mail = any(k in threat_type.lower() for k in ("outside", "time anomaly", "login anomaly"))
            skip_pre = ("/api/employee/" in description or "/api/agent/" in description)
            security_agent.process_security_event(db, {
                "target_id": user_id,
                "target_name": employee_name,
                "event_type": threat_type,
                "details": description,
                "severity": severity,
                "risk_score": 85 if severity == "CRITICAL" else 65,
                "alert_id": doc["alert_id"],
                "ip_address": ip_address,
                "skip_email": skip_mail,
                "skip_pre_heal": skip_pre,
            }, url_builder=_agent_url_builder)
        except Exception:
            pass
    return doc


def _agent_url_builder(decision, req_id, raw_token):
    try:
        return url_for("agent_email_decision", decision=decision, rid=req_id, token=raw_token, _external=True)
    except RuntimeError:
        return f"/agent/approval/{decision}?rid={req_id}&token={raw_token}"


def evaluate_threat_rules(log_doc):
    """Evaluate the 5 rule-based threat detection mechanisms on real activity logs."""
    uid = log_doc["employee_id"]
    name = log_doc["employee_name"]
    atype = log_doc["activity_type"]
    ip = log_doc["ip_address"]
    det = f"{log_doc['date']} {log_doc['time']}"
    now_utc = datetime.now(timezone.utc)

    # 1. Multiple Failed Login Detection (3+ failed login attempts within 5 minutes -> HIGH)
    if atype == "FAILED_LOGIN" or (atype == "UNAUTHORIZED_ACCESS" and log_doc.get("resource") in ("/login", "/admin/login", "/api/auth/login")):
        cutoff_5m = (now_utc - timedelta(minutes=5)).isoformat()
        recent_fails = [
            x for x in db["cloud_activity_logs"].find({"employee_id": uid})
            if x.get("created_at", "") >= cutoff_5m and (
                x["activity_type"] == "FAILED_LOGIN" or
                (x["activity_type"] == "UNAUTHORIZED_ACCESS" and x.get("resource") in ("/login", "/admin/login", "/api/auth/login"))
            )
        ]
        if len(recent_fails) >= 3:
            _create_or_update_threat_alert(
                uid, name, "Multiple Failed Logins",
                f"{name} ({uid}) had {len(recent_fails)} failed login attempts within 5 minutes from IP {ip}.",
                "HIGH", ip, det,
            )

    # 1b. Multiple Failed File Access Detection (3+ failed file access attempts within 5 minutes -> HIGH)
    if (atype == "FILE_ACCESS" and log_doc["status"] == "FAILED") or (atype == "UNAUTHORIZED_ACCESS" and log_doc.get("resource") == "File Manager"):
        cutoff_5m = (now_utc - timedelta(minutes=5)).isoformat()
        recent_ffails = [
            x for x in db["cloud_activity_logs"].find({"employee_id": uid})
            if x.get("created_at", "") >= cutoff_5m and (
                (x["activity_type"] == "FILE_ACCESS" and x["status"] == "FAILED") or
                (x["activity_type"] == "UNAUTHORIZED_ACCESS" and x.get("resource") == "File Manager")
            )
        ]
        if len(recent_ffails) >= 3:
            _create_or_update_threat_alert(
                uid, name, "Multiple Failed File Access",
                f"{name} ({uid}) had {len(recent_ffails)} failed file access attempts within 5 minutes from IP {ip}.",
                "HIGH", ip, det,
            )

    # 2. Unauthorized Access Detection (restricted files, protected routes, admin pages -> HIGH)
    if atype == "UNAUTHORIZED_ACCESS":
        return _create_or_update_threat_alert(
            uid, name, "Unauthorized Access",
            f"{name} ({uid}) attempted unauthorized access to {log_doc.get('resource') or 'restricted resource'}: {log_doc.get('failure_reason') or 'Access denied'}.",
            "HIGH", ip, det,
        )
    return None

    # 3. Unusual Login Detection (unfamiliar IP compared with recorded user activity -> MEDIUM)
    if atype == "LOGIN" and log_doc["status"] == "SUCCESS":
        prior_logins = [
            x for x in db["cloud_activity_logs"].find({"employee_id": uid, "activity_type": "LOGIN", "status": "SUCCESS"})
            if x.get("log_id") != log_doc.get("log_id")
        ]
        known_ips = {x.get("ip_address") for x in prior_logins}
        if prior_logins and ip not in known_ips:
            _create_or_update_threat_alert(
                uid, name, "Unusual Login",
                f"{name} ({uid}) logged in from an unfamiliar IP address {ip} (previous IPs: {', '.join(sorted(known_ips))}).",
                "MEDIUM", ip, det,
            )

        # 5. Abnormal Login Time Detection (outside configured working hours -> MEDIUM)
        try:
            hr = int(log_doc["time"].split(":")[0])
        except Exception:
            hr = now_dt().hour
        if hr < Config.WORK_HOUR_START or hr >= Config.WORK_HOUR_END:
            _create_or_update_threat_alert(
                uid, name, "Abnormal Login Time",
                f"{name} ({uid}) logged in at {log_doc['time']}, outside working hours ({Config.WORK_HOUR_START:02d}:00–{Config.WORK_HOUR_END:02d}:00).",
                "MEDIUM", ip, det,
            )

    # 4. Suspicious File Activity (frequent file access or repeated failed attempts -> HIGH)
    if atype == "FILE_ACCESS":
        cutoff_2m = (now_utc - timedelta(minutes=2)).isoformat()
        cutoff_5m = (now_utc - timedelta(minutes=5)).isoformat()
        emp_files = db["cloud_activity_logs"].find({"employee_id": uid, "activity_type": "FILE_ACCESS"})
        freq_2m = [x for x in emp_files if x.get("created_at", "") >= cutoff_2m]
        fail_5m = [x for x in emp_files if x.get("status") == "FAILED" and x.get("created_at", "") >= cutoff_5m]
        if len(freq_2m) >= 5 or len(fail_5m) >= 3:
            reason = f"{len(fail_5m)} failed file password attempts" if len(fail_5m) >= 3 else f"{len(freq_2m)} rapid file access attempts in 2 minutes"
            _create_or_update_threat_alert(
                uid, name, "Suspicious File Activity",
                f"{name} ({uid}) triggered suspicious file activity ({reason}) from IP {ip}.",
                "HIGH", ip, det,
            )

    # 4b. Unusual Activity: File access/upload/download outside configured working hours -> MEDIUM
    if atype in ("FILE_ACCESS", "FILE_UPLOAD", "FILE_DOWNLOAD") and log_doc["status"] == "SUCCESS":
        try:
            hr = int(log_doc["time"].split(":")[0])
        except Exception:
            hr = now_dt().hour
        if hr < Config.WORK_HOUR_START or hr >= Config.WORK_HOUR_END:
            _create_or_update_threat_alert(
                uid, name, "Unusual Activity",
                f"{name} ({uid}) performed {atype} ({log_doc.get('resource') or 'file'}) at {log_doc['time']}, outside working hours ({Config.WORK_HOUR_START:02d}:00–{Config.WORK_HOUR_END:02d}:00).",
                "MEDIUM", ip, det,
            )


def _risk_severity(score):
    if score >= 80:
        return "Critical"
    if score >= 60:
        return "High"
    if score >= 40:
        return "Medium"
    if score >= 20:
        return "Low"
    return "Normal"


def _record_behaviour_anomaly(emp_id, emp_name, anomaly_type, expected_behaviour, actual_behaviour, deviation_details, risk_score, log_id="", detected_at=None):
    """Persist a behaviour anomaly signal (deduplicated & never double-counting same log_id)."""
    risk_score = int(max(0, min(100, round(risk_score))))
    severity = _risk_severity(risk_score)
    if log_id and db["behaviour_anomalies"].find_one({"log_id": log_id, "anomaly_type": anomaly_type}):
        return None
    now_utc = datetime.now(timezone.utc)
    cutoff = (now_utc - timedelta(minutes=15)).isoformat()
    det = detected_at or now_dt().strftime("%Y-%m-%d %H:%M:%S")
    for a in db["behaviour_anomalies"].find({"employee_id": emp_id, "anomaly_type": anomaly_type}):
        if a.get("review_status", a.get("status")) == "OPEN" and a.get("created_at", "") >= cutoff:
            db["behaviour_anomalies"].update_one(
                {"anomaly_id": a["anomaly_id"]},
                {"$set": {
                    "expected_behaviour": expected_behaviour,
                    "actual_behaviour": actual_behaviour,
                    "deviation_details": deviation_details,
                    "risk_score": max(a.get("risk_score", 0), risk_score),
                    "severity": _risk_severity(max(a.get("risk_score", 0), risk_score)),
                    "detected_at": det,
                    "created_at": now_utc.isoformat(),
                }},
            )
            upd = db["behaviour_anomalies"].find_one({"anomaly_id": a["anomaly_id"]})
            # pyrefly: ignore[unexpected-keyword]
            socketio.emit("behaviour_anomaly", {k: v for k, v in upd.items() if k != "_id"}, room="admins")
            return upd

    doc = {
        "anomaly_id": f"UBA-{uuid.uuid4().hex[:10].upper()}",
        "employee_id": emp_id,
        "employee_name": emp_name,
        "anomaly_type": anomaly_type,
        "expected_behaviour": expected_behaviour,
        "actual_behaviour": actual_behaviour,
        "deviation_details": deviation_details,
        "risk_score": risk_score,
        "severity": severity,
        "detected_at": det,
        "review_status": "OPEN",
        "log_id": log_id,
        "created_at": now_utc.isoformat(),
    }
    db["behaviour_anomalies"].insert_one(doc)
    # pyrefly: ignore[unexpected-keyword]
    socketio.emit("behaviour_anomaly", {k: v for k, v in doc.items() if k != "_id"}, room="admins")
    if anomaly_type in (
        "Login Outside 9:00 AM – 5:00 PM", "Activity Time Anomaly",
        "Daily File Limit Exceeded", "File Access Anomaly",
        "Download Anomaly", "Login Anomaly",
    ):
        _create_or_update_threat_alert(
            emp_id, emp_name, anomaly_type,
            f"{actual_behaviour} {deviation_details}".strip(),
            severity if severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW") else "HIGH",
            "", det,
        )
    return doc


_UBA_LOGIN_CSV_CACHE = None


def _load_uba_login_csv():
    """Load user_behaviour_logins_50.csv for User Behaviour module only (cached in memory)."""
    global _UBA_LOGIN_CSV_CACHE
    if _UBA_LOGIN_CSV_CACHE is not None:
        return _UBA_LOGIN_CSV_CACHE
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "user_behaviour_logins_50.csv")
    if not os.path.exists(path):
        _UBA_LOGIN_CSV_CACHE = []
        return _UBA_LOGIN_CSV_CACHE
    df = pd.read_csv(path)
    out = []
    for _, r in df.iterrows():
        ts = str(r["timestamp"])
        st = str(r["status"]).strip().lower()
        out.append({
            "log_id": str(r["event_id"]),
            "employee_id": str(r["user"]).strip(),
            "employee_name": str(r["user"]).strip(),
            "activity_type": "LOGIN" if st == "success" else "FAILED_LOGIN",
            "date": ts[:10],
            "time": ts[11:19],
            "ip_address": "—",
            "status": "SUCCESS" if st == "success" else "FAILED",
            "resource": "Employee Portal",
            "created_at": ts,
        })
    _UBA_LOGIN_CSV_CACHE = out
    return _UBA_LOGIN_CSV_CACHE


def compute_behaviour_baselines(logs=None, emps_list=None, persist=False):
    """Build 30-day per-employee behaviour baselines from cloud_activity_logs + user_behaviour_logins_50.csv."""
    cutoff_30d = (now_dt() - timedelta(days=Config.UBA_LOOKBACK_DAYS)).strftime("%Y-%m-%d")
    raw_logs = logs if logs is not None else db["cloud_activity_logs"].find()
    filtered_logs = [x for x in raw_logs if x.get("date", "") >= cutoff_30d]
    filtered_logs.extend(x for x in _load_uba_login_csv() if x.get("date", "") >= cutoff_30d)
    raw_emps = emps_list if emps_list is not None else db["employees"].find()
    emps = {e["employee_id"]: e["name"] for e in raw_emps}
    open_anomalies = db["behaviour_anomalies"].find({"review_status": "OPEN"})
    anom_by_emp = {}
    for a in open_anomalies:
        anom_by_emp.setdefault(a["employee_id"], []).append(a)

    by_emp = {}
    for x in filtered_logs:
        eid = x["employee_id"]
        if eid == "UNKNOWN":
            continue
        by_emp.setdefault(eid, []).append(x)
        emps.setdefault(eid, x["employee_name"])
    for eid in emps:
        by_emp.setdefault(eid, [])

    baselines = []
    for eid, elogs in sorted(by_emp.items()):
        ename = emps.get(eid, eid)
        n = len(elogs)
        days = sorted({x["date"] for x in elogs})
        history_days = len(days)
        n_days = max(1, history_days)
        n_weeks = max(1.0, history_days / 7.0)
        baseline_reliable = history_days >= Config.UBA_MIN_BASELINE_DAYS

        login_logs = [x for x in elogs if x["activity_type"] == "LOGIN" and x.get("status") == "SUCCESS"]
        login_hrs = [int(x["time"].split(":")[0]) for x in login_logs if ":" in x.get("time", "")]
        logout_hrs = [int(x["time"].split(":")[0]) for x in elogs if x["activity_type"] == "LOGOUT" and ":" in x.get("time", "")]
        all_hrs = [int(x["time"].split(":")[0]) for x in elogs if ":" in x.get("time", "")]
        file_logs = [x for x in elogs if x["activity_type"] in ("FILE_ACCESS", "FILE_UPLOAD", "FILE_DOWNLOAD")]
        dl_logs = [x for x in elogs if x["activity_type"] == "FILE_DOWNLOAD"]

        avg_login_hr = round(sum(login_hrs) / len(login_hrs), 1) if login_hrs else (round(sum(all_hrs) / len(all_hrs), 1) if all_hrs else float(Config.WORK_HOUR_START + 1))
        if login_hrs:
            l_min, l_max = max(0, min(login_hrs) - 1), min(23, max(login_hrs) + 1)
        else:
            l_min, l_max = Config.WORK_HOUR_START, Config.WORK_HOUR_END
        normal_login_range = [l_min, l_max]

        typ_logout = round(sum(logout_hrs) / len(logout_hrs), 1) if logout_hrs else None
        avg_daily_logins = round(len(login_logs) / n_days, 2)
        avg_daily_ev = round(n / n_days, 2)
        avg_daily_files = round(len(file_logs) / n_days, 2)
        avg_daily_dl = round(len(dl_logs) / n_days, 2)
        avg_weekly_dl = round(len(dl_logs) / n_weeks, 2)

        hourly = [0] * 24
        weekly = [0] * 7
        act_counts = {}
        file_counts = {}
        for x in elogs:
            act_counts[x["activity_type"]] = act_counts.get(x["activity_type"], 0) + 1
            try:
                hourly[int(x["time"].split(":")[0])] += 1
                weekly[datetime.strptime(x["date"], "%Y-%m-%d").weekday()] += 1
            except Exception:
                pass
        for f in file_logs:
            res = f.get("resource") or "File Manager"
            file_counts[res] = file_counts.get(res, 0) + 1

        normal_active_hours = [h for h, cnt in enumerate(hourly) if cnt > 0] or list(range(Config.WORK_HOUR_START, Config.WORK_HOUR_END))
        common_patterns = [k for k, _ in sorted(act_counts.items(), key=lambda kv: -kv[1])[:3]]
        top_files = [k for k, _ in sorted(file_counts.items(), key=lambda kv: -kv[1])[:5]]
        known_ips = sorted({x["ip_address"] for x in elogs if x.get("ip_address") and x["ip_address"] != "server"})

        sorted_elogs = sorted(elogs, key=lambda r: (r.get("date", ""), r.get("time", "")), reverse=True)
        sorted_logins = sorted(login_logs, key=lambda r: (r.get("date", ""), r.get("time", "")), reverse=True)
        latest_login = sorted_logins[0]["time"] if sorted_logins else (sorted_elogs[0]["time"] if sorted_elogs else None)
        try:
            login_time_12 = datetime.strptime(latest_login[:8], "%H:%M:%S").strftime("%I:%M %p") if latest_login else "—"
        except Exception:
            login_time_12 = latest_login or "—"
        latest_hr = int(latest_login.split(":")[0]) if latest_login and ":" in latest_login else None

        today_str = now_date_time()[0]
        files_by_day = {}
        dl_by_day = {}
        for f in file_logs:
            files_by_day[f["date"]] = files_by_day.get(f["date"], 0) + 1
            if f["activity_type"] == "FILE_DOWNLOAD":
                dl_by_day[f["date"]] = dl_by_day.get(f["date"], 0) + 1
        files_today = files_by_day.get(today_str, 0)
        downloads_today = dl_by_day.get(today_str, 0)
        exceeded_file_limit = files_today > Config.MAX_DAILY_FILE_ACCESS or any(
            a.get("anomaly_type") == "File Access Anomaly" for a in anom_by_emp.get(eid, [])
        )
        file_status = "UNUSUAL" if exceeded_file_limit else ("LEARNING" if n == 0 else "NORMAL")

        emp_anoms = anom_by_emp.get(eid, [])
        outside_9_to_5 = latest_hr is not None and (latest_hr < Config.WORK_HOUR_START or latest_hr >= Config.WORK_HOUR_END)
        if outside_9_to_5 or exceeded_file_limit or len(emp_anoms) > 0:
            status = "UNUSUAL"
        elif latest_hr is not None:
            status = "NORMAL"
        else:
            status = "LEARNING"

        norm_start_12 = f"{Config.WORK_HOUR_START % 12 or 12:02d}:00 {'PM' if Config.WORK_HOUR_START >= 12 else 'AM'}"
        norm_end_12 = f"{Config.WORK_HOUR_END % 12 or 12:02d}:00 {'PM' if Config.WORK_HOUR_END >= 12 else 'AM'}"

        max_score = max((a.get("risk_score", 0) for a in emp_anoms), default=0)
        doc = {
            "employee_id": eid,
            "employee_name": ename,
            "loginTime": login_time_12,
            "normalStartTime": norm_start_12,
            "normalEndTime": norm_end_12,
            "behaviourStatus": status,
            "fileStatus": file_status,
            "filesToday": files_today,
            "downloadsToday": downloads_today,
            "maxDailyFiles": Config.MAX_DAILY_FILE_ACCESS,
            "total_logs": n,
            "history_days": history_days,
            "baseline_reliable": baseline_reliable,
            "avg_login_hour": avg_login_hr,
            "normal_login_range": normal_login_range,
            "typical_login_hour": int(round(avg_login_hr)),
            "typical_logout_hour": typ_logout,
            "avg_daily_logins": avg_daily_logins,
            "avg_daily_events": avg_daily_ev,
            "avg_daily_file_access": avg_daily_files,
            "avg_daily_downloads": avg_daily_dl,
            "avg_weekly_downloads": avg_weekly_dl,
            "normal_active_hours": normal_active_hours,
            "common_activity_patterns": common_patterns,
            "top_files": top_files,
            "known_ips": known_ips,
            "hourly_distribution": hourly,
            "weekly_distribution": weekly,
            "anomaly_count": len(emp_anoms),
            "max_risk_score": max_score,
            "max_risk": _risk_severity(max_score) if emp_anoms else "Normal",
            "status": status,
            "updated_at": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
        }
        if persist:
            if db["behaviour_baselines"].find_one({"employee_id": eid}):
                db["behaviour_baselines"].update_one({"employee_id": eid}, {"$set": doc})
            else:
                db["behaviour_baselines"].insert_one(doc)
        baselines.append(doc)

    daily_map = {}
    weekly_totals = [0] * 7
    for x in filtered_logs:
        d = x["date"]
        daily_map.setdefault(d, {"date": d, "logins": 0, "file_access": 0, "downloads": 0, "failures": 0, "total": 0})
        daily_map[d]["total"] += 1
        if x["activity_type"] == "LOGIN":
            daily_map[d]["logins"] += 1
        elif x["activity_type"] == "FILE_DOWNLOAD":
            daily_map[d]["downloads"] += 1
            daily_map[d]["file_access"] += 1
        elif x["activity_type"] in ("FILE_ACCESS", "FILE_UPLOAD"):
            daily_map[d]["file_access"] += 1
        if x["status"] in ("FAILED", "DENIED"):
            daily_map[d]["failures"] += 1
        try:
            weekly_totals[datetime.strptime(d, "%Y-%m-%d").weekday()] += 1
        except Exception:
            pass

    charts = {
        "daily": [daily_map[k] for k in sorted(daily_map.keys())[-14:]],
        "weekly": weekly_totals,
    }
    return sorted(baselines, key=lambda b: (-b["max_risk_score"], -b["anomaly_count"], -b["total_logs"])), charts


def detect_behaviour_anomaly(log_doc):
    """Evaluate real-time activity against 30-day employee baseline using 5 UBA rules and 0-100 risk scoring."""
    uid = log_doc["employee_id"]
    if uid == "UNKNOWN":
        return
    ename = log_doc["employee_name"]
    atype = log_doc["activity_type"]
    det = f"{log_doc['date']} {log_doc['time']}"
    lid = log_doc.get("log_id", "")

    base = db["behaviour_baselines"].find_one({"employee_id": uid})
    reliable = bool(base and base.get("baseline_reliable"))
    try:
        hr = int(log_doc["time"].split(":")[0])
    except Exception:
        hr = now_dt().hour
    outside_schedule = hr < Config.WORK_HOUR_START or hr >= Config.WORK_HOUR_END
    now_utc = datetime.now(timezone.utc)

    # A. Login Anomaly: outside 9:00 AM - 5:00 PM (or employee's normal login range)
    if atype == "LOGIN" and log_doc["status"] == "SUCCESS":
        l_range = base.get("normal_login_range", [Config.WORK_HOUR_START, Config.WORK_HOUR_END]) if base else [Config.WORK_HOUR_START, Config.WORK_HOUR_END]
        if outside_schedule:
            score = 60 if (hr >= 21 or hr < 6) else 50
            _record_behaviour_anomaly(
                uid, ename, "Login Outside 9:00 AM – 5:00 PM",
                "09:00 AM – 05:00 PM",
                f"Logged in at {datetime.strptime(log_doc['time'][:8], '%H:%M:%S').strftime('%I:%M %p')} from {log_doc.get('ip_address', '')}.",
                "Login occurred outside allowed 09:00 AM – 05:00 PM working hours.",
                score, lid, det,
            )
        elif reliable and (hr < l_range[0] or hr > l_range[1]):
            avg_h = base.get("avg_login_hour", 10)
            diff = min(abs(hr - avg_h), 24 - abs(hr - avg_h))
            score = Config.UBA_WEIGHT_LOGIN + min(30, diff * 4)
            _record_behaviour_anomaly(
                uid, ename, "Login Anomaly",
                f"Login within {l_range[0]:02d}:00–{l_range[1]:02d}:00 (avg {avg_h:.1f}h).",
                f"Logged in at {log_doc['time']} from {log_doc.get('ip_address', '')}.",
                f"Login hour ({hr:02d}:00) deviates by {diff:.1f}h from historical pattern.",
                score, lid, det,
            )

    # B. File Access Anomaly: more than 5 files per day OR sudden spike / restricted access
    if atype in ("FILE_ACCESS", "FILE_UPLOAD", "FILE_DOWNLOAD"):
        today_files = [
            x for x in db["cloud_activity_logs"].find({"employee_id": uid, "date": log_doc["date"]})
            if x["activity_type"] in ("FILE_ACCESS", "FILE_UPLOAD", "FILE_DOWNLOAD")
        ]
        if len(today_files) > Config.MAX_DAILY_FILE_ACCESS:
            extra = len(today_files) - Config.MAX_DAILY_FILE_ACCESS
            score = min(95, 55 + extra * 10)
            _record_behaviour_anomaly(
                uid, ename, "Daily File Limit Exceeded",
                f"Maximum {Config.MAX_DAILY_FILE_ACCESS} file accesses per day.",
                f"Accessed {len(today_files)} files on {log_doc['date']} ({log_doc.get('resource') or 'File Manager'}).",
                f"Exceeded daily limit of {Config.MAX_DAILY_FILE_ACCESS} files ({len(today_files)}/{Config.MAX_DAILY_FILE_ACCESS}).",
                score, lid, det,
            )
        elif reliable:
            avg_f = max(1.0, base.get("avg_daily_file_access", 1.0))
            if len(today_files) >= max(5, int(avg_f * 2.5)):
                ratio = len(today_files) / avg_f
                score = Config.UBA_WEIGHT_FILE + min(40, int((ratio - 1.5) * 12))
                _record_behaviour_anomaly(
                    uid, ename, "File Access Anomaly",
                    f"Average {avg_f:.1f} file accesses/day.",
                    f"{len(today_files)} file accesses today ({log_doc.get('resource') or 'File Manager'}).",
                    f"Daily file access count is {ratio:.1f}x higher than learned baseline.",
                    score, lid, det,
                )
        if log_doc["status"] == "FAILED":
            cutoff_5m = (now_utc - timedelta(minutes=5)).isoformat()
            ffails = [x for x in db["cloud_activity_logs"].find({"employee_id": uid, "activity_type": "FILE_ACCESS", "status": "FAILED"}) if x.get("created_at", "") >= cutoff_5m]
            if len(ffails) >= 2:
                score = Config.UBA_WEIGHT_RESTRICTED + min(40, len(ffails) * 10)
                _record_behaviour_anomaly(
                    uid, ename, "File Access Anomaly",
                    "Authorized file access with valid credentials.",
                    f"{len(ffails)} failed file access attempts in 5 minutes.",
                    "Repeated restricted/failed file access attempts.",
                    score, lid, det,
                )

    if atype == "UNAUTHORIZED_ACCESS":
        score = Config.UBA_WEIGHT_RESTRICTED + 25
        _record_behaviour_anomaly(
            uid, ename, "File Access Anomaly",
            "Access limited to authorized employee resources.",
            f"Denied access to {log_doc.get('resource') or 'restricted resource'}.",
            log_doc.get("failure_reason") or "Unauthorized access attempt detected.",
            score, lid, det,
        )

    # C. Download Anomaly: daily & weekly download counts vs baseline
    if atype == "FILE_DOWNLOAD":
        cutoff_7d = (now_dt() - timedelta(days=7)).strftime("%Y-%m-%d")
        week_dls = [x for x in db["cloud_activity_logs"].find({"employee_id": uid, "activity_type": "FILE_DOWNLOAD"}) if x.get("date", "") >= cutoff_7d]
        today_dls = [x for x in week_dls if x.get("date") == log_doc["date"]]
        avg_wk_dl = max(1.0, base.get("avg_weekly_downloads", 1.0)) if base else 1.0
        if len(today_dls) >= 3 or (reliable and len(week_dls) >= max(4, int(avg_wk_dl * 2.5))):
            score = Config.UBA_WEIGHT_DOWNLOAD + min(45, len(today_dls) * 10 + len(week_dls) * 3)
            _record_behaviour_anomaly(
                uid, ename, "Download Anomaly",
                f"Average {avg_wk_dl:.1f} downloads/week.",
                f"{len(today_dls)} downloads today ({len(week_dls)} this week, resource: {log_doc.get('resource') or 'file'}).",
                "Download volume significantly exceeds normal daily/weekly pattern.",
                score, lid, det,
            )

    # D. Activity Time Anomaly: non-login activity outside working hours & normal active hours
    if atype not in ("LOGIN", "FAILED_LOGIN", "UNAUTHORIZED_ACCESS") and log_doc["status"] == "SUCCESS":
        norm_hrs = set(base.get("normal_active_hours", [])) if base else set()
        if outside_schedule and (not reliable or hr not in norm_hrs):
            score = Config.UBA_WEIGHT_TIME + 15
            _record_behaviour_anomaly(
                uid, ename, "Activity Time Anomaly",
                f"Activity during working hours ({Config.WORK_HOUR_START:02d}:00–{Config.WORK_HOUR_END:02d}:00).",
                f"{atype} at {log_doc['time']} ({log_doc.get('resource') or 'activity'}).",
                f"Activity occurred at {hr:02d}:00 outside normal working schedule.",
                score, lid, det,
            )

    # E. Activity Frequency Anomaly: daily activity count vs historical daily average
    if reliable:
        today_ev = db["cloud_activity_logs"].find({"employee_id": uid, "date": log_doc["date"]})
        avg_ev = max(1.0, base.get("avg_daily_events", 1.0))
        if len(today_ev) >= max(8, int(avg_ev * 2.5)):
            ratio = len(today_ev) / avg_ev
            score = Config.UBA_WEIGHT_FREQ + min(40, int((ratio - 1.5) * 10))
            _record_behaviour_anomaly(
                uid, ename, "Activity Frequency Anomaly",
                f"Average {avg_ev:.1f} total activities/day.",
                f"{len(today_ev)} activities recorded today.",
                f"Daily activity frequency is {ratio:.1f}x above historical average.",
                score, lid, det,
            )

    compute_behaviour_baselines()


def login_required(min_role="employee"):
    def deco(fn):
        @wraps(fn)
        def wrapper(*a, **kw):
            token = _extract_token(prefer_admin=(min_role == "admin"))
            claims = decode_jwt(token)
            if not claims or claims.get("role") not in ROLES:
                if request.path.startswith("/api/"):
                    record_cloud_log(
                        "UNAUTHORIZED_ACCESS", "DENIED",
                        resource=request.path, failure_reason="Missing or invalid JWT token",
                        details=f"Unauthenticated access attempt to {request.path} - DENIED",
                    )
                    return jsonify(error="authentication required"), 401
                return redirect(url_for("admin_login" if min_role == "admin" else "login"))
            if ROLES[claims["role"]] < ROLES[min_role]:
                record_cloud_log(
                    "UNAUTHORIZED_ACCESS", "DENIED",
                    employee_id=claims.get("employee_id") or claims.get("sub", ""),
                    employee_name=claims.get("name") or claims.get("sub", ""),
                    session_id=claims.get("session_id", ""),
                    resource=request.path,
                    failure_reason=f"Role '{claims['role']}' attempted to access '{min_role}' resource",
                    details=f"Employee attempted unauthorized access to {request.path} - DENIED",
                )
                if request.path.startswith("/api/"):
                    return jsonify(error=f"requires {min_role} role"), 403
                return redirect(url_for("dashboard"))
            if claims["role"] == "employee":
                emp = db["employees"].find_one({"employee_id": claims.get("employee_id")})
                if not emp or not emp.get("is_active", True):
                    record_cloud_log(
                        "UNAUTHORIZED_ACCESS", "DENIED",
                        employee_id=claims.get("employee_id", ""),
                        employee_name=claims.get("name", ""),
                        session_id=claims.get("session_id", ""),
                        resource=request.path,
                        failure_reason="Deactivated or missing employee account",
                        details=f"Deactivated account attempted access to {request.path} - DENIED",
                    )
                    if request.path.startswith("/api/"):
                        return jsonify(error="account deactivated"), 403
                    resp = redirect(url_for("login", error="Account is deactivated"))
                    resp.delete_cookie("auth_token")
                    return resp
            g.user = claims
            return fn(*a, **kw)
        return wrapper
    return deco


# ------------------------------------------------------------------ Cloud Guardian helpers
def current_config():
    doc = db["cloud_config"].find_one({"key": "current"})
    return doc["config"] if doc else None


def save_config(cfg):
    if db["cloud_config"].find_one({"key": "current"}):
        db["cloud_config"].update_one({"key": "current"}, {"$set": {"config": cfg}})
    else:
        db["cloud_config"].insert_one({"key": "current", "config": cfg})


def refresh_findings(cfg, keep_status=True):
    old = {f["finding_id"]: f["status"] for f in db["findings"].find()} if keep_status else {}
    db["findings"].delete_many({})
    new = misconfig.assess(cfg)
    for f in new:
        f["status"] = old.get(f["finding_id"], "open")
    db["findings"].insert_many(new)
    _sync_misconfig_alerts(new)


def _sync_misconfig_alerts(findings):
    """Sync critical/high open cloud misconfigurations with threat_alerts."""
    now_str = now_dt().strftime("%Y-%m-%d %H:%M:%S")
    now_iso = datetime.now(timezone.utc).isoformat()
    for f in findings:
        aid = f"ALT-{f['finding_id']}"
        existing = db["threat_alerts"].find_one({"alert_id": aid})
        if f["status"] == "open" and f["severity"] in ("critical", "high"):
            if not existing:
                db["threat_alerts"].insert_one({
                    "alert_id": aid,
                    "userId": f["resource"],
                    "employeeName": f["title"],
                    "threatType": "Cloud Misconfiguration",
                    "description": f"{f['detail']} Fix: {f['recommendation']}",
                    "severity": f["severity"].upper(),
                    "ipAddress": "cloud-config",
                    "detectedAt": now_str,
                    "status": "ACTIVE",
                    "actionTaken": "",
                    "source": "misconfig",
                    "created_at": now_iso,
                })
            assess_and_save_risk(
                {
                    "event_id": f["finding_id"],
                    "employee_id": f["resource"],
                    "employee_name": f["title"],
                    "resource": f["resource"],
                    "status": "denied",
                    "timestamp": now_str,
                },
                {"category": "cloud_misconfiguration", "severity": f["severity"], "alert_id": aid, "behaviour_deviation": False},
            )
        elif f["status"] != "open":
            if existing and existing.get("status") != "RESOLVED":
                db["threat_alerts"].update_one(
                    {"alert_id": aid},
                    {"$set": {"status": "RESOLVED", "actionTaken": "Cloud misconfiguration fixed"}},
                )
            ra = db["risk_assessments"].find_one({"event_id": f["finding_id"]})
            if ra and ra.get("status") != "RESOLVED":
                db["risk_assessments"].update_one(
                    {"event_id": f["finding_id"]},
                    {"$set": {
                        "risk_score": 0.0,
                        "risk_level": "Low",
                        "status": "RESOLVED",
                        "explanation": ["Cloud misconfiguration was fixed and verified."],
                        "recommended_actions": ["No further action required."],
                    }},
                )


def _correlate_misconfig_context(ev):
    """Return matching open misconfiguration titles for an event's cloud service."""
    svc = str(ev.get("service", "")).lower()
    prefix_map = {"s3": ("S3-",), "iam": ("IAM-", "CT-"), "rds": ("RDS-",), "ec2": ("SG-",)}
    prefixes = prefix_map.get(svc, ())
    if not prefixes:
        return []
    open_f = [f for f in db["findings"].find({"status": "open"}) if f["finding_id"].startswith(prefixes)]
    if svc == "iam" and ev.get("mfa_used"):
        open_f = [f for f in open_f if not f["finding_id"].startswith("IAM-MFA-")]
    return [f["title"] for f in open_f[:2]]


def run_analysis(logs):
    scored = engine.analyze(logs)
    db["events"].delete_many({})
    db["events"].insert_many(scored)
    return scored


def load_sample_dataset():
    """Load user_behaviour_50.csv."""
    base = os.path.dirname(os.path.abspath(__file__))
    df = pd.read_csv(os.path.join(base, "data", "user_behaviour_50.csv"))
    df["label"] = "unknown"
    df["attack_type"] = "unknown"
    df["bytes_out"] = df["bytes_out"].astype(int)
    df["mfa_used"] = df["mfa_used"].apply(
        lambda v: str(v).strip().lower() in ("true", "1", "yes") if isinstance(v, str) else bool(v)
    )
    return df.to_dict("records")


def record_realtime_events(items):
    """Analyze incoming event dicts against existing DB context and insert into DB."""
    base_ts = datetime.utcnow()
    new_events = []
    for i, raw in enumerate(items):
        ev = dict(raw)
        ev.setdefault("event_id", f"RT-{int(base_ts.timestamp() * 1000)}-{i}")
        ev.setdefault("timestamp", base_ts.isoformat(timespec="seconds"))
        ev.setdefault("label", "unknown")
        ev.setdefault("attack_type", "unknown")
        ev["bytes_out"] = int(ev["bytes_out"])
        ev["mfa_used"] = str(ev["mfa_used"]).strip().lower() in ("true", "1", "yes") if isinstance(ev["mfa_used"], str) else bool(ev["mfa_used"])
        new_events.append(ev)

    existing = db["events"].find()
    new_ids = {e["event_id"] for e in new_events}
    combined = [e for e in existing if e.get("event_id") not in new_ids] + new_events
    scored_all = engine.analyze(combined)
    scored_new = [e for e in scored_all if e["event_id"] in new_ids]
    db["events"].insert_many(scored_new)
    for ev in scored_new:
        if ev.get("is_alert") and float(ev.get("risk_score", 0)) >= 50 and ev.get("action") != "ConsoleLogin":
            try:
                ptype = str(ev.get("predicted_type") or ev.get("attack_type") or "Suspicious Activity").replace("_", " ").title()
                rscore = float(ev.get("risk_score", 65))
                sev = "CRITICAL" if rscore >= 75 else "HIGH"
                security_agent.process_security_event(db, {
                    "target_id": ev.get("user") or "SYSTEM",
                    "target_name": ev.get("user") or "SYSTEM",
                    "event_type": ptype,
                    "details": f"Real-time {ptype} detected from IP {ev.get('source_ip', '')} on {ev.get('service', 'cloud')}/{ev.get('action', '')}",
                    "severity": sev,
                    "risk_score": rscore,
                    "ip_address": ev.get("source_ip", ""),
                }, url_builder=_agent_url_builder)
            except Exception:
                pass
    return scored_new


def _seed_dataset_into_cloud_logs():
    """Ensure the 50 analyzed user_behaviour_50.csv events (UB-*) are present in cloud_activity_logs."""
    if db["cloud_activity_logs"].find_one({"log_id": "UB-001"}):
        return
    docs = []
    for e in db["events"].find():
        eid = e.get("event_id", "")
        if not eid.startswith("UB-"):
            continue
        act = e.get("action", "")
        svc = e.get("service", "")
        bout = int(e.get("bytes_out", 0))
        if act == "ConsoleLogin":
            atype = "LOGIN" if e.get("status") == "success" else "FAILED_LOGIN"
        elif e.get("is_alert") and e.get("predicted_type") == "privilege_escalation":
            atype = "UNAUTHORIZED_ACCESS"
        elif svc == "s3" and act == "PutObject":
            atype = "FILE_UPLOAD"
        elif svc == "s3" and bout >= 1_000_000:
            atype = "FILE_DOWNLOAD"
        elif svc == "s3":
            atype = "FILE_ACCESS"
        else:
            atype = "CLOUD_ACTIVITY"
        st = "DENIED" if atype == "UNAUTHORIZED_ACCESS" else ("SUCCESS" if e.get("status") == "success" else "FAILED")
        tag = f" [AI: {e['predicted_type']}, risk {e['risk_score']}]" if e.get("is_alert") else " [Normal]"
        docs.append({
            "log_id": eid,
            "employee_id": e["user"],
            "employee_name": e["user"],
            "activity_type": atype,
            "date": e["timestamp"][:10],
            "time": e["timestamp"][11:19],
            "ip_address": e["source_ip"],
            "session_id": eid,
            "resource": f"{svc}:{act}",
            "status": st,
            "failure_reason": e.get("predicted_type", "") if e.get("is_alert") else "",
            "details": f"{svc}:{act} ({e['country']}, {bout:,} bytes){tag}",
            "created_at": e["timestamp"],
        })
    if docs:
        db["cloud_activity_logs"].insert_many(docs)


def _seed_dataset_behaviour_anomalies():
    """Analyze the 50-event dataset (SAMPLE-*) into behaviour_anomalies if not already seeded."""
    if db["behaviour_anomalies"].find_one({"log_id": "SAMPLE-008"}):
        return
    for e in db["events"].find({"is_alert": 1}):
        eid = e.get("event_id", "")
        if not eid.startswith("SAMPLE-"):
            continue
        reasons_txt = "; ".join(r["text"] for r in e.get("reasons", [])[:2])
        _record_behaviour_anomaly(
            e["user"], e["user"],
            e["predicted_type"].replace("_", " ").title(),
            "Activity matching user's historical working hours, IP, and data volume.",
            f"{e['service']}:{e['action']} from {e['source_ip']} ({e['country']}, {int(e['bytes_out']):,} bytes).",
            reasons_txt or e.get("recommendation", "Deviates from historical user baseline."),
            float(e.get("risk_score", 50)), eid, e["timestamp"].replace("T", " "),
        )


def _seed_dummy_logs_into_cloud_logs():
    """Seed sample_dummy_logs.csv into cloud_activity_logs so File Access Behaviour shows both Normal and Unusual."""
    if db["cloud_activity_logs"].find_one({"log_id": "DUMMY-001"}):
        return
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sample_dummy_logs.csv")
    if not os.path.exists(path):
        return
    df = pd.read_csv(path)
    docs = []
    for _, r in df.iterrows():
        eid = str(r["event_id"])
        svc = str(r["service"])
        act = str(r["action"])
        st_raw = str(r["status"])
        ts = str(r["timestamp"])
        bout = int(r["bytes_out"])
        if act == "ConsoleLogin":
            atype = "LOGIN" if st_raw == "success" else "FAILED_LOGIN"
        elif svc == "iam" and act in ("CreateAccessKey", "AttachUserPolicy"):
            atype = "UNAUTHORIZED_ACCESS"
        elif svc == "s3" and act == "PutObject":
            atype = "FILE_UPLOAD"
        elif svc == "s3" and bout >= 1_000_000:
            atype = "FILE_DOWNLOAD"
        elif svc == "s3":
            atype = "FILE_ACCESS"
        else:
            atype = "CLOUD_ACTIVITY"
        st = "DENIED" if atype == "UNAUTHORIZED_ACCESS" else ("SUCCESS" if st_raw == "success" else "FAILED")
        docs.append({
            "log_id": eid,
            "employee_id": str(r["user"]),
            "employee_name": str(r["user"]),
            "activity_type": atype,
            "date": ts[:10],
            "time": ts[11:19],
            "ip_address": str(r["source_ip"]),
            "session_id": eid,
            "resource": f"{svc}:{act}",
            "status": st,
            "failure_reason": "Large download / outside hours" if bout >= 1_000_000 else "",
            "details": f"{svc}:{act} ({r['country']}, {bout:,} bytes)",
            "created_at": ts,
        })
    if docs:
        db["cloud_activity_logs"].insert_many(docs)


def _seed_dataset_behaviour_anomalies():
    """Ensure unusual events from the 50-row CSV dataset are populated cleanly in behaviour_anomalies."""
    if db["behaviour_anomalies"].find_one({"log_id": "SAMPLE-008"}):
        return
    for e in db["events"].find({"is_alert": 1}):
        eid = e.get("event_id", "")
        if not eid.startswith("SAMPLE-"):
            continue
        reasons_txt = "; ".join(r["text"] for r in e.get("reasons", [])[:2])
        _record_behaviour_anomaly(
            e["user"], e["user"],
            e["predicted_type"].replace("_", " ").title(),
            "Activity within 09:00 AM – 05:00 PM, usual IP, and normal data volume.",
            f"{e['service']}:{e['action']} from {e['source_ip']} ({e['country']}, {int(e['bytes_out']):,} bytes).",
            reasons_txt or e.get("recommendation", "Deviates from historical user baseline."),
            float(e.get("risk_score", 55)), eid, e["timestamp"].replace("T", " "),
        )


def bootstrap():
    """First-run setup: default admin, sample dataset analysis, trained model, config findings."""
    if db["admins"].count() == 0:
        db["admins"].insert_one({
            "username": "admin",
            "name": "System Administrator",
            "email": "admin@cloudguardian.local",
            "password_hash": generate_password_hash("Admin@123"),
            "role": "admin",
            "created_at": datetime.utcnow().isoformat(timespec="seconds"),
        })
    if not engine.load():
        synth = generate_logs(Config.N_LOG_EVENTS, Config.RANDOM_STATE)
        engine.train(synth)
    sample_logs = load_sample_dataset()
    if db["events"].count() == 0:
        run_analysis(sample_logs)
    engine.evaluate_dataset(sample_logs)
    if current_config() is None:
        save_config(sample_cloud_config())
    if db["findings"].count() == 0:
        refresh_findings(current_config(), keep_status=False)
    else:
        _sync_misconfig_alerts(db["findings"].find())
    if db["threat_alerts"].count() == 0:
        for e in db["events"].find({"is_alert": 1}):
            reasons_txt = "; ".join(r["text"] for r in e.get("reasons", [])[:2])
            db["threat_alerts"].insert_one({
                "alert_id": f"ALT-{e['event_id']}",
                "userId": e["user"],
                "employeeName": e["user"],
                "threatType": e["predicted_type"].replace("_", " ").title(),
                "description": f"{e['service']}:{e['action']} ({e['country']}) — {reasons_txt or e['recommendation']}",
                "severity": e["risk_level"].upper(),
                "ipAddress": e["source_ip"],
                "detectedAt": e["timestamp"].replace("T", " "),
                "status": "ACTIVE",
                "actionTaken": "",
                "source": "ml_dataset",
                "created_at": e["timestamp"],
            })
    compute_behaviour_baselines()
    if db["risk_assessments"].count() == 0:
        for e in db["events"].find():
            assess_and_save_risk(e, {
                "category": e["predicted_type"] if e.get("is_alert") else "normal",
                "severity": e.get("risk_level", "low"),
                "shap_reasons": e.get("reasons", []),
                "behaviour_deviation": False,
            })


# ------------------------------------------------------------------ Employee session lifecycle
def _emit_monitoring_update(event_type, emp_doc, detail=""):
    payload = {
        "event": event_type,
        "employee_id": emp_doc["employee_id"],
        "name": emp_doc["name"],
        "username": emp_doc["username"],
        "online_status": emp_doc.get("online_status", "OFFLINE"),
        "login_date": emp_doc.get("last_login_date"),
        "login_time": emp_doc.get("last_login_time"),
        "logout_date": emp_doc.get("last_logout_date"),
        "logout_time": emp_doc.get("last_logout_time"),
        "detail": detail,
        "server_time": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
    }
    # pyrefly: ignore[unexpected-keyword]
    socketio.emit("employee_status", payload, room="admins")


def _record_employee_login(emp, ip):
    d, t = now_date_time()
    sid = uuid.uuid4().hex
    exp_at = (datetime.now(timezone.utc) + timedelta(hours=Config.JWT_EXPIRY_HOURS)).isoformat()

    db["employees"].update_one(
        {"employee_id": emp["employee_id"]},
        {"$set": {
            "online_status": "ONLINE",
            "active_session_id": sid,
            "session_expires_at": exp_at,
            "last_login_date": d,
            "last_login_time": t,
            "last_logout_date": None,
            "last_logout_time": None,
        }},
    )
    db["employee_login_records"].insert_one({
        "employee_id": emp["employee_id"], "name": emp["name"], "username": emp["username"],
        "login_date": d, "login_time": t, "ip": ip, "session_id": sid,
        "created_at": f"{d} {t}",
    })
    db["attendance_history"].insert_one({
        "employee_id": emp["employee_id"], "name": emp["name"], "username": emp["username"],
        "date": d, "login_date": d, "login_time": t,
        "logout_date": None, "logout_time": None, "status": "ONLINE", "session_id": sid,
    })
    updated = db["employees"].find_one({"employee_id": emp["employee_id"]})
    _emit_monitoring_update("login", updated, f"Logged in from {ip}")
    record_cloud_log(
        "LOGIN", "SUCCESS",
        employee_id=emp["employee_id"], employee_name=emp["name"], session_id=sid,
        resource="Employee Portal", details=f"Employee logged in - SUCCESS", ip_address=ip,
    )
    record_realtime_events([{
        "user": emp["username"], "source_ip": ip, "country": "IN",
        "service": "iam", "action": "ConsoleLogin", "status": "success",
        "bytes_out": 4096, "mfa_used": True,
    }])
    return sid, d, t


def _record_employee_logout(employee_id, session_id=None, reason="manual"):
    emp = db["employees"].find_one({"employee_id": employee_id})
    if not emp:
        return
    if emp.get("online_status") != "ONLINE":
        return
    if session_id and emp.get("active_session_id") and emp["active_session_id"] != session_id:
        return

    d, t = now_date_time()
    sid = session_id or emp.get("active_session_id")
    db["employees"].update_one(
        {"employee_id": employee_id},
        {"$set": {
            "online_status": "OFFLINE",
            "active_session_id": None,
            "session_expires_at": None,
            "last_logout_date": d,
            "last_logout_time": t,
        }},
    )
    db["employee_logout_records"].insert_one({
        "employee_id": employee_id, "name": emp["name"], "username": emp["username"],
        "logout_date": d, "logout_time": t, "reason": reason, "session_id": sid,
        "created_at": f"{d} {t}",
    })
    if sid:
        db["attendance_history"].update_one(
            {"session_id": sid},
            {"$set": {"logout_date": d, "logout_time": t, "status": "OFFLINE"}},
        )
    updated = db["employees"].find_one({"employee_id": employee_id})
    _emit_monitoring_update("logout", updated, f"Logged out ({reason})")
    record_cloud_log(
        "LOGOUT", "SUCCESS",
        employee_id=employee_id, employee_name=emp["name"], session_id=sid or "",
        resource="Employee Portal", details=f"Employee logged out ({reason}) - SUCCESS",
        ip_address="server",
    )


def cleanup_expired_sessions():
    """Detect and mark expired employee sessions as OFFLINE."""
    now_utc = datetime.now(timezone.utc).isoformat()
    for emp in db["employees"].find({"online_status": "ONLINE"}):
        exp = emp.get("session_expires_at")
        if exp and exp < now_utc:
            _record_employee_logout(emp["employee_id"], emp.get("active_session_id"), reason="expired")


# ------------------------------------------------------------------ Auth pages & APIs
@app.route("/login", methods=["GET", "POST"])
def login():
    error = request.args.get("error")
    msg = request.args.get("msg")
    if request.method == "GET":
        frozen_user = request.cookies.get("cg_frozen_user", "").strip()
        if frozen_user:
            f_emp = db["employees"].find_one({"email": frozen_user.lower()}) or db["employees"].find_one({"username": frozen_user})
            if f_emp:
                f_locked, _, _ = _is_account_locked(f_emp["employee_id"])
                f_st = db["login_security_states"].find_one({"employee_id": f_emp["employee_id"]}) or {}
                if f_locked and f_st.get("pending_verification_status") in ("FROZEN_3_FAILS", "LOCKED_BY_AGENT"):
                    return render_template(
                        "login.html",
                        error="Account frozen and blocked after 3 failed login attempts. Only an administrator can resolve and unlock your account.",
                        msg=msg, mode="employee", login_frozen=True,
                    )
            resp = Response(render_template("login.html", error=error, msg=msg, mode="employee"))
            resp.delete_cookie("cg_frozen_user")
            return resp
    if request.method == "POST":
        uname = request.form.get("username", "").strip()
        pwd = request.form.get("password", "")
        ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
        rl_key = f"login:{uname or ip}"
        emp = db["employees"].find_one({"email": uname.lower()}) or db["employees"].find_one({"username": uname})
        if emp:
            locked, lock_rem, _ = _is_account_locked(emp["employee_id"])
            if locked:
                record_cloud_log(
                    "UNAUTHORIZED_ACCESS", "DENIED",
                    employee_id=emp["employee_id"], employee_name=emp["name"],
                    resource="/login", failure_reason="Account temporarily locked",
                    details=f"Locked account login attempt for '{uname}' - DENIED (unlock in {lock_rem})", ip_address=ip,
                )
                resp = Response(render_template(
                    "login.html",
                    error=f"Account frozen and locked ({lock_rem}). Contact your administrator to resolve.",
                    msg=msg, mode="employee", login_frozen=True,
                ))
                resp.set_cookie("cg_frozen_user", uname, httponly=True, samesite="Lax", max_age=86400)
                return resp
        if emp and check_password_hash(emp["password_hash"], pwd):
            if emp.get("is_verified") is False:
                record_cloud_log(
                    "FAILED_LOGIN", "FAILED",
                    employee_id=emp["employee_id"], employee_name=emp["name"],
                    resource="/login", failure_reason="Email not verified",
                    details=f"Unverified employee '{uname}' login attempt - FAILED", ip_address=ip,
                )
                return render_template(
                    "login.html",
                    error="Your email is not verified yet. Please verify your OTP before signing in.",
                    unverified_email=emp.get("email", ""),
                    msg=msg, mode="employee",
                )
            if not emp.get("is_active", True):
                record_cloud_log(
                    "FAILED_LOGIN", "FAILED",
                    employee_id=emp["employee_id"], employee_name=emp["name"],
                    resource="/login", failure_reason="Account deactivated",
                    details=f"Deactivated employee '{uname}' login attempt - FAILED", ip_address=ip,
                )
                error = "Your employee account is deactivated. Contact the administrator."
            else:
                sec_state = _get_sec_state(emp)
                if sec_state.get("require_otp_next_login"):
                    try:
                        cid = _initiate_otp_login_challenge(emp, ip)
                        return redirect(url_for("stepup_otp_page", cid=cid))
                    except Exception as exc:
                        return render_template("login.html", error=f"OTP verification required, but email delivery failed: {exc}", msg=msg, mode="employee")
                if sec_state.get("stepup_required") or int(sec_state.get("failed_count", 0)) >= Config.STEPUP_FAIL_THRESHOLD or _is_rate_limited(rl_key):
                    try:
                        cid = _initiate_stepup_challenge(emp, ip)
                        return redirect(url_for("stepup_pending", cid=cid))
                    except Exception as exc:
                        return render_template("login.html", error=f"Security verification required, but email delivery failed: {exc}", msg=msg, mode="employee")
                _clear_fail_attempts(rl_key)
                _record_sec_login_attempt(emp, ip, "SUCCESS")
                sid, _, _ = _record_employee_login(emp, ip)
                token = create_jwt(emp["username"], "employee", emp["name"], emp["employee_id"], sid)
                resp = redirect(url_for("dashboard"))
                resp.delete_cookie("cg_frozen_user")
                resp.set_cookie("auth_token", token, httponly=True, samesite="Lax", max_age=Config.JWT_EXPIRY_HOURS * 3600)
                return resp
        if _is_rate_limited(rl_key):
            rem = _rate_limit_remaining_text(rl_key)
            if emp:
                _record_sec_login_attempt(emp, ip, "FAILED")
            record_cloud_log(
                "UNAUTHORIZED_ACCESS", "DENIED",
                employee_id=emp["employee_id"] if emp else (uname or "UNKNOWN"),
                employee_name=emp["name"] if emp else (uname or "Unknown"),
                resource="/login", failure_reason="Exceeded 3 failed login attempts",
                details=f"Exceeded 3 failed login attempts for '{uname}' - DENIED (wait {rem})", ip_address=ip,
            )
            resp = Response(render_template("login.html", error=f"Account frozen and blocked after 3 failed login attempts. Contact your administrator to resolve.", msg=msg, mode="employee", login_frozen=True))
            resp.set_cookie("cg_frozen_user", uname, httponly=True, samesite="Lax", max_age=86400)
            return resp
        else:
            _record_fail_attempt(rl_key)
            if emp:
                _record_sec_login_attempt(emp, ip, "FAILED")
            record_cloud_log(
                "FAILED_LOGIN", "FAILED",
                employee_id=emp["employee_id"] if emp else (uname or "UNKNOWN"),
                employee_name=emp["name"] if emp else (uname or "Unknown"),
                resource="/login", failure_reason="Invalid username or password",
                details=f"Employee entered incorrect login password for '{uname}' - FAILED", ip_address=ip,
            )
            if uname:
                record_realtime_events([{
                    "user": uname, "source_ip": ip, "country": "IN",
                    "service": "iam", "action": "ConsoleLogin", "status": "failure",
                    "bytes_out": 0, "mfa_used": False,
                }])
            if emp and int(_get_sec_state(emp).get("failed_count", 0)) >= Config.STEPUP_FAIL_THRESHOLD:
                _lock_employee_account(
                    emp, ip,
                    f"Account frozen and blocked after {Config.STEPUP_FAIL_THRESHOLD} failed login attempts from IP {ip}",
                    status_label="FROZEN_3_FAILS",
                    alert_title="Multiple Failed Logins",
                )
                db["login_security_states"].update_one(
                    {"employee_id": emp["employee_id"]},
                    {"$set": {"require_otp_next_login": True}},
                )
                resp = Response(render_template("login.html", error="Account frozen and blocked after 3 failed login attempts. Contact administrator to resolve.", msg=msg, mode="employee", login_frozen=True))
                resp.set_cookie("cg_frozen_user", uname, httponly=True, samesite="Lax", max_age=86400)
                return resp
            error = "Invalid employee username or password"
    return render_template("login.html", error=error, msg=msg, mode="employee")


# ------------------------------------------------------------------ Step-Up Authentication & Suspicious Login
_stepup_lock = threading.Lock()


def _hash_token(raw_token):
    return hashlib.sha256(str(raw_token).encode("utf-8")).hexdigest()


def _mask_email(email):
    if not email or "@" not in email:
        return "your registered email"
    local, dom = email.split("@", 1)
    return f"{local[:2]}***@{dom}"


def _get_sec_state(emp):
    emp_id = emp["employee_id"]
    st = db["login_security_states"].find_one({"employee_id": emp_id})
    if not st:
        st = {
            "employee_id": emp_id,
            "email": emp.get("email", ""),
            "username": emp.get("username", ""),
            "failed_count": 0,
            "stepup_required": False,
            "pending_verification_status": "NONE",
            "locked_until": None,
            "lock_reason": "",
            "login_history": [],
            "updated_at": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
        }
        db["login_security_states"].insert_one(st)
    return st


def _is_account_locked(emp_id):
    st = db["login_security_states"].find_one({"employee_id": emp_id})
    if not st or not st.get("locked_until"):
        return False, "", ""
    if st.get("pending_verification_status") in ("FROZEN_3_FAILS", "LOCKED_BY_AGENT"):
        return True, "Admin resolve required", st.get("lock_reason", "Account frozen after 3 failed login attempts.")
    try:
        until_dt = datetime.fromisoformat(str(st["locked_until"]))
        if until_dt.tzinfo is None:
            until_dt = until_dt.replace(tzinfo=timezone.utc)
    except Exception:
        return False, "", ""
    now_utc = datetime.now(timezone.utc)
    if now_utc >= until_dt:
        db["login_security_states"].update_one(
            {"employee_id": emp_id},
            {"$set": {"locked_until": None, "lock_reason": "", "pending_verification_status": "NONE"}},
        )
        return False, "", ""
    rem_sec = max(1, int((until_dt - now_utc).total_seconds()))
    mins, secs = divmod(rem_sec, 60)
    return True, (f"{mins}m {secs}s" if mins else f"{secs}s"), st.get("lock_reason", "")


def _record_sec_login_attempt(emp, ip, outcome):
    emp_id = emp["employee_id"]
    st = _get_sec_state(emp)
    hist = list(st.get("login_history") or [])
    hist.append({"time": now_dt().strftime("%Y-%m-%d %H:%M:%S"), "ip": ip, "outcome": outcome})
    hist = hist[-15:]
    if outcome == "SUCCESS":
        changes = {
            "failed_count": 0,
            "stepup_required": False,
            "require_otp_next_login": False,
            "pending_verification_status": "VERIFIED",
            "locked_until": None,
            "lock_reason": "",
            "login_history": hist,
            "updated_at": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
        }
    else:
        fc = int(st.get("failed_count", 0)) + 1
        changes = {
            "failed_count": fc,
            "stepup_required": fc >= Config.STEPUP_FAIL_THRESHOLD,
            "login_history": hist,
            "updated_at": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
        }
    db["login_security_states"].update_one({"employee_id": emp_id}, {"$set": changes})


def _record_security_incident(emp_id, emp_name, incident_type, severity, details, ip_address):
    doc = {
        "incident_id": f"INC-{uuid.uuid4().hex[:10].upper()}",
        "employee_id": emp_id,
        "employee_name": emp_name,
        "incident_type": incident_type,
        "severity": severity,
        "details": details,
        "ip_address": ip_address,
        "detected_at": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
        "created_at": datetime.now(timezone.utc).isoformat(),
    }
    db["security_incidents"].insert_one(doc)
    return doc


def _lock_employee_account(emp, ip, reason, status_label="DENIED_BY_USER", alert_title="Suspicious Login Blocked"):
    emp_id = emp["employee_id"]
    _get_sec_state(emp)
    until = (datetime.now(timezone.utc) + timedelta(minutes=Config.STEPUP_LOCK_MINUTES)).isoformat()
    db["login_security_states"].update_one(
        {"employee_id": emp_id},
        {"$set": {
            "locked_until": until,
            "lock_reason": reason,
            "pending_verification_status": status_label,
            "updated_at": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
        }},
    )
    det = now_dt().strftime("%Y-%m-%d %H:%M:%S")
    _record_security_incident(emp_id, emp["name"], alert_title, "CRITICAL", reason, ip)
    _create_or_update_threat_alert(emp_id, emp["name"], alert_title, reason, "CRITICAL", ip, det)
    record_cloud_log(
        "UNAUTHORIZED_ACCESS", "DENIED",
        employee_id=emp_id, employee_name=emp["name"],
        resource="/auth/stepup", failure_reason=reason,
        details=f"{alert_title}: {reason} - BLOCKED", ip_address=ip,
    )
    try:
        if emp.get("email"):
            send_security_lock_email(emp["email"], emp.get("name", ""), Config.STEPUP_LOCK_MINUTES, ip, reason)
    except Exception:
        pass


def _initiate_otp_login_challenge(emp, ip):
    """Send a 6-digit OTP to user email when require_otp_next_login is active (after admin resolve)."""
    emp_id = emp["employee_id"]
    cid = secrets.token_urlsafe(24)
    now_utc = datetime.now(timezone.utc)
    exp_dt = now_utc + timedelta(minutes=Config.STEPUP_TOKEN_EXPIRY_MIN)
    otp = generate_otp()
    otp_exp = (now_utc + timedelta(minutes=Config.OTP_EXPIRY_MINUTES)).isoformat()
    db["stepup_challenges"].insert_one({
        "challenge_id": cid,
        "employee_id": emp_id,
        "email": emp.get("email", "").strip().lower(),
        "ip_address": ip,
        "token_used": True,
        "status": "AWAITING_OTP",
        "otp_hash": generate_password_hash(otp),
        "otp_attempts": 0,
        "otp_max_attempts": Config.STEPUP_OTP_MAX_ATTEMPTS,
        "otp_used": False,
        "otp_expires_at_iso": otp_exp,
        "expires_at": exp_dt,
        "expires_at_iso": exp_dt.isoformat(),
        "created_at": now_utc.isoformat(),
    })
    if emp.get("email"):
        send_otp_email(emp["email"], otp, emp.get("name", ""))
    return cid


def _initiate_stepup_challenge(emp, ip):
    emp_id = emp["employee_id"]
    cid = secrets.token_urlsafe(24)
    yes_raw = secrets.token_urlsafe(32)
    no_raw = secrets.token_urlsafe(32)
    now_utc = datetime.now(timezone.utc)
    exp_dt = now_utc + timedelta(minutes=Config.STEPUP_TOKEN_EXPIRY_MIN)

    db["stepup_challenges"].delete_many({"employee_id": emp_id, "status": "AWAITING_EMAIL_CONFIRM"})
    db["stepup_challenges"].insert_one({
        "challenge_id": cid,
        "employee_id": emp_id,
        "email": emp.get("email", "").strip().lower(),
        "ip_address": ip,
        "yes_token_hash": _hash_token(yes_raw),
        "no_token_hash": _hash_token(no_raw),
        "token_used": False,
        "status": "AWAITING_EMAIL_CONFIRM",
        "otp_hash": None,
        "otp_attempts": 0,
        "otp_max_attempts": Config.STEPUP_OTP_MAX_ATTEMPTS,
        "otp_used": False,
        "otp_expires_at_iso": None,
        "expires_at": exp_dt,
        "expires_at_iso": exp_dt.isoformat(),
        "created_at": now_utc.isoformat(),
    })
    db["login_security_states"].update_one(
        {"employee_id": emp_id},
        {"$set": {"pending_verification_status": "AWAITING_EMAIL_CONFIRM", "updated_at": now_dt().strftime("%Y-%m-%d %H:%M:%S")}},
    )
    yes_url = url_for("stepup_confirm", cid=cid, token=yes_raw, _external=True)
    no_url = url_for("stepup_deny", cid=cid, token=no_raw, _external=True)
    send_security_confirmation_email(emp.get("email", ""), yes_url, no_url, emp.get("name", ""), ip)

    det = now_dt().strftime("%Y-%m-%d %H:%M:%S")
    _record_security_incident(
        emp_id, emp["name"], "Suspicious Login Step-Up Triggered", "HIGH",
        f"Correct password entered after {Config.STEPUP_FAIL_THRESHOLD}+ failed attempts from IP {ip}. Email confirmation sent.",
        ip,
    )
    _create_or_update_threat_alert(
        emp_id, emp["name"], "Suspicious Login Step-Up Triggered",
        f"{emp['name']} ({emp_id}) entered valid password after multiple failed logins from IP {ip}; awaiting email confirmation.",
        "HIGH", ip, det,
    )
    record_cloud_log(
        "UNAUTHORIZED_ACCESS", "DENIED",
        employee_id=emp_id, employee_name=emp["name"],
        resource="/auth/stepup", failure_reason="Step-up email verification required",
        details=f"Suspicious login after failed attempts for '{emp['username']}' — confirmation email sent",
        ip_address=ip,
    )
    return cid


@app.route("/auth/stepup/pending")
def stepup_pending():
    cid = request.args.get("cid", "").strip()
    ch = db["stepup_challenges"].find_one({"challenge_id": cid}) if cid else None
    masked = _mask_email(ch.get("email", "")) if ch else "your registered email"
    return render_template("stepup_pending.html", cid=cid, masked_email=masked)


@app.route("/api/auth/stepup/status")
def api_stepup_status():
    cid = request.args.get("cid", "").strip()
    ch = db["stepup_challenges"].find_one({"challenge_id": cid}) if cid else None
    if not ch:
        return jsonify(error="Challenge not found"), 404
    return jsonify(status=ch.get("status", "UNKNOWN"))


@app.route("/auth/stepup/confirm")
def stepup_confirm():
    cid = request.args.get("cid", "").strip()
    token = request.args.get("token", "").strip()
    with _stepup_lock:
        ch = db["stepup_challenges"].find_one({"challenge_id": cid})
        if not ch or not token or not hmac.compare_digest(_hash_token(token), ch.get("yes_token_hash", "")):
            return render_template("stepup_otp.html", cid=cid, blocked=True, title="Invalid Confirmation Link",
                                   subtitle="Verification token is invalid.", error="Access Blocked \u2013 Invalid or tampered confirmation link.")
        if ch.get("token_used"):
            return render_template("stepup_otp.html", cid=cid, blocked=True, title="Link Already Used",
                                   subtitle="Single-use token already consumed.", error="Access Blocked \u2013 This confirmation link has already been used.")
        now_utc = datetime.now(timezone.utc)
        exp_dt = datetime.fromisoformat(str(ch["expires_at_iso"]))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if now_utc > exp_dt:
            db["stepup_challenges"].update_one({"challenge_id": cid}, {"$set": {"token_used": True, "status": "EXPIRED"}})
            return render_template("stepup_otp.html", cid=cid, blocked=True, title="Link Expired",
                                   subtitle="Confirmation window expired.", error="Access Blocked \u2013 Confirmation link expired. Please sign in again.")

        emp = db["employees"].find_one({"employee_id": ch["employee_id"]})
        if not emp:
            return render_template("stepup_otp.html", cid=cid, blocked=True, title="Account Not Found", error="Access Blocked.")

        otp = generate_otp()
        otp_exp = (now_utc + timedelta(minutes=Config.OTP_EXPIRY_MINUTES)).isoformat()
        db["stepup_challenges"].update_one(
            {"challenge_id": cid},
            {"$set": {
                "token_used": True,
                "status": "AWAITING_OTP",
                "otp_hash": generate_password_hash(otp),
                "otp_attempts": 0,
                "otp_used": False,
                "otp_expires_at_iso": otp_exp,
            }},
        )
        db["login_security_states"].update_one(
            {"employee_id": emp["employee_id"]},
            {"$set": {"pending_verification_status": "AWAITING_OTP", "updated_at": now_dt().strftime("%Y-%m-%d %H:%M:%S")}},
        )
    try:
        send_otp_email(emp["email"], otp, emp.get("name", ""))
    except Exception as exc:
        return render_template("stepup_otp.html", cid=cid, blocked=True, title="Email Error", error=f"Failed to send OTP email: {exc}")
    return redirect(url_for("stepup_otp_page", cid=cid))


@app.route("/auth/stepup/deny")
def stepup_deny():
    cid = request.args.get("cid", "").strip()
    token = request.args.get("token", "").strip()
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
    with _stepup_lock:
        ch = db["stepup_challenges"].find_one({"challenge_id": cid})
        if not ch or not token or not hmac.compare_digest(_hash_token(token), ch.get("no_token_hash", "")):
            return render_template("stepup_otp.html", cid=cid, blocked=True, title="Invalid Security Link",
                                   error="Invalid or tampered security action link.")
        if ch.get("token_used"):
            return render_template("stepup_otp.html", cid=cid, blocked=True, title="Link Already Used",
                                   error="This security action link has already been used.")
        now_utc = datetime.now(timezone.utc)
        exp_dt = datetime.fromisoformat(str(ch["expires_at_iso"]))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if now_utc > exp_dt:
            return render_template("stepup_otp.html", cid=cid, blocked=True, title="Link Expired",
                                   error="This confirmation link has expired.")

        db["stepup_challenges"].update_one(
            {"challenge_id": cid},
            {"$set": {"token_used": True, "status": "DENIED_NO", "otp_hash": None, "otp_used": True}},
        )
        emp = db["employees"].find_one({"employee_id": ch["employee_id"]})
        if emp:
            _lock_employee_account(
                emp, ch.get("ip_address") or ip,
                f"User clicked 'NO, NOT ME' on security alert for login from IP {ch.get('ip_address') or ip}",
                status_label="DENIED_BY_USER",
                alert_title="Suspicious Login Denied by User",
            )
    return render_template(
        "stepup_otp.html", cid=cid, blocked=True,
        title="Login Blocked & Account Locked",
        subtitle="Thank you for reporting this suspicious login.",
        error=f"Access Blocked \u2013 The pending login was denied and your account is temporarily locked for {Config.STEPUP_LOCK_MINUTES} minutes.",
    )


@app.route("/auth/stepup/otp")
def stepup_otp_page():
    cid = request.args.get("cid", "").strip()
    ch = db["stepup_challenges"].find_one({"challenge_id": cid})
    if not ch or ch.get("status") != "AWAITING_OTP":
        return render_template("stepup_otp.html", cid=cid, blocked=True, title="Verification Unavailable",
                               error="Access Blocked \u2013 Identity Verification Failed.")
    csrf_tok = secrets.token_urlsafe(24)
    resp = Response(render_template(
        "stepup_otp.html", cid=cid, csrf_token=csrf_tok, blocked=False,
        msg=f"Identity confirmation received. Enter the 6-digit OTP sent to {_mask_email(ch.get('email', ''))}.",
    ))
    resp.set_cookie("cg_stepup_csrf", csrf_tok, httponly=True, samesite="Lax", max_age=600)
    return resp


@app.route("/auth/stepup/verify-otp", methods=["POST"])
def stepup_verify_otp():
    cid = request.form.get("cid", "").strip()
    otp = request.form.get("otp", "").strip()
    csrf_form = request.form.get("csrf_token", "").strip()
    csrf_cookie = request.cookies.get("cg_stepup_csrf", "").strip()
    ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()

    if not csrf_form or not csrf_cookie or not hmac.compare_digest(csrf_form, csrf_cookie):
        return render_template("stepup_otp.html", cid=cid, blocked=True, error="Access Blocked \u2013 Invalid CSRF security token."), 403

    rl_key = f"stepup_otp:{cid or ip}"
    if _is_rate_limited(rl_key):
        return render_template("stepup_otp.html", cid=cid, blocked=True, error="Access Blocked \u2013 Identity Verification Failed."), 429

    with _stepup_lock:
        ch = db["stepup_challenges"].find_one({"challenge_id": cid})
        if not ch or ch.get("status") != "AWAITING_OTP" or ch.get("otp_used"):
            return render_template("stepup_otp.html", cid=cid, blocked=True, error="Access Blocked \u2013 Identity Verification Failed."), 403

        emp = db["employees"].find_one({"employee_id": ch["employee_id"]})
        if not emp:
            return render_template("stepup_otp.html", cid=cid, blocked=True, error="Access Blocked \u2013 Identity Verification Failed."), 403

        locked, _, _ = _is_account_locked(emp["employee_id"])
        if locked:
            return render_template("stepup_otp.html", cid=cid, blocked=True, error="Access Blocked \u2013 Identity Verification Failed."), 423

        now_utc = datetime.now(timezone.utc)
        exp_dt = datetime.fromisoformat(str(ch["otp_expires_at_iso"]))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
        if now_utc > exp_dt:
            db["stepup_challenges"].update_one({"challenge_id": cid}, {"$set": {"status": "EXPIRED", "otp_used": True}})
            db["login_security_states"].update_one(
                {"employee_id": emp["employee_id"]},
                {"$set": {"pending_verification_status": "BLOCKED_OTP_FAILED"}},
            )
            return render_template("stepup_otp.html", cid=cid, blocked=True, error="Access Blocked \u2013 Identity Verification Failed. (OTP expired)"), 400

        attempts = int(ch.get("otp_attempts", 0))
        max_att = int(ch.get("otp_max_attempts", Config.STEPUP_OTP_MAX_ATTEMPTS))
        if not re.fullmatch(r"\d{6}", otp) or not check_password_hash(ch.get("otp_hash", ""), otp):
            _record_fail_attempt(rl_key)
            attempts += 1
            db["stepup_challenges"].update_one({"challenge_id": cid}, {"$set": {"otp_attempts": attempts}})
            if attempts >= max_att:
                db["stepup_challenges"].update_one({"challenge_id": cid}, {"$set": {"status": "BLOCKED", "otp_used": True}})
                _lock_employee_account(
                    emp, ip,
                    f"Exceeded {max_att} wrong step-up OTP attempts from IP {ip}",
                    status_label="BLOCKED_OTP_FAILED",
                    alert_title="Step-Up OTP Verification Failed",
                )
                return render_template("stepup_otp.html", cid=cid, blocked=True, error="Access Blocked \u2013 Identity Verification Failed."), 403
            rem = max_att - attempts
            return render_template("stepup_otp.html", cid=cid, csrf_token=csrf_cookie, blocked=False,
                                   error=f"Incorrect OTP. {rem} attempt(s) remaining before account lock."), 400

        # Step-Up OTP Verified! Mark single-use OTP consumed, reset counters, and issue JWT.
        db["stepup_challenges"].update_one({"challenge_id": cid}, {"$set": {"status": "COMPLETED", "otp_used": True}})
        _clear_fail_attempts(rl_key)
        _clear_fail_attempts(f"login:{emp.get('email', '')}")
        _clear_fail_attempts(f"login:{emp.get('username', '')}")
        _record_sec_login_attempt(emp, ip, "SUCCESS")
        sid, _, _ = _record_employee_login(emp, ip)
        token = create_jwt(emp["username"], "employee", emp["name"], emp["employee_id"], sid)
        resp = redirect(url_for("dashboard"))
        resp.set_cookie("auth_token", token, httponly=True, samesite="Lax", max_age=Config.JWT_EXPIRY_HOURS * 3600)
        resp.delete_cookie("cg_stepup_csrf")
        return resp


@app.route("/api/security/stepup-overview")
@login_required("admin")
def api_security_stepup_overview():
    states = [{k: v for k, v in s.items() if k != "_id"} for s in db["login_security_states"].find()]
    incidents = [{k: v for k, v in i.items() if k != "_id"} for i in db["security_incidents"].find(sort=("created_at", -1), limit=30)]
    now_utc = datetime.now(timezone.utc)
    locked_cnt = 0
    for s in states:
        lu = s.get("locked_until")
        is_l = False
        if lu:
            try:
                dt = datetime.fromisoformat(str(lu))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                is_l = dt > now_utc
            except Exception:
                pass
        s["is_locked"] = is_l
        if is_l:
            locked_cnt += 1
    return jsonify(
        states=sorted(states, key=lambda x: (-int(x.get("is_locked", False)), -int(x.get("failed_count", 0)))),
        incidents=incidents,
        summary={
            "total_tracked": len(states),
            "stepup_pending": sum(1 for s in states if s.get("pending_verification_status") in ("AWAITING_EMAIL_CONFIRM", "AWAITING_OTP")),
            "locked_accounts": locked_cnt,
            "total_incidents": len(incidents),
        },
    )


@app.route("/api/security/unlock/<employee_id>", methods=["POST"])
@login_required("admin")
def api_security_unlock(employee_id):
    emp = db["employees"].find_one({"employee_id": employee_id})
    if not emp:
        return jsonify(error="employee not found"), 404
    db["employees"].update_one({"employee_id": employee_id}, {"$set": {"is_active": True}})
    db["login_security_states"].update_one(
        {"employee_id": employee_id},
        {"$set": {
            "failed_count": 0,
            "stepup_required": False,
            "require_otp_next_login": True,
            "pending_verification_status": "OTP_REQUIRED_ON_LOGIN",
            "locked_until": None,
            "lock_reason": "",
            "updated_at": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
        }},
    )
    _clear_fail_attempts(f"login:{emp.get('username', '')}")
    _clear_fail_attempts(f"login:{emp.get('email', '')}")
    record_cloud_log(
        "CLOUD_ACTIVITY", "SUCCESS",
        employee_id=employee_id, employee_name=emp["name"],
        resource="/api/security/unlock", details=f"Admin unlocked account '{employee_id}' and reset step-up lock",
    )
    return jsonify(ok=True)


def _create_and_send_otp(email, name=""):
    """Generate a 6-digit OTP, store its hash with 5-min expiry in MongoDB, and send via Gmail SMTP."""
    email = email.strip().lower()
    otp = generate_otp()
    now_utc = datetime.now(timezone.utc)
    expires_at = now_utc + timedelta(minutes=Config.OTP_EXPIRY_MINUTES)
    existing = db["email_otps"].find_one({"email": email})
    resend_count = int(existing.get("resend_count", 0)) + 1 if existing else 0
    db["email_otps"].delete_many({"email": email})
    db["email_otps"].insert_one({
        "email": email,
        "otp_hash": generate_password_hash(otp),
        "attempts": 0,
        "max_attempts": Config.OTP_MAX_ATTEMPTS,
        "resend_count": resend_count,
        "last_sent_at": now_utc.timestamp(),
        "expires_at": expires_at,
        "expires_at_iso": expires_at.isoformat(),
        "created_at": now_utc.isoformat(),
    })
    send_otp_email(email, otp, name)
    return otp


def _verify_otp_code(email, otp_code):
    """Verify a 6-digit OTP against hashed value, expiry, and max attempts. Returns (ok, message, status_code)."""
    email = (email or "").strip().lower()
    otp_code = str(otp_code or "").strip()
    if not email or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return False, "Please enter a valid email address.", 400
    if not re.fullmatch(r"\d{6}", otp_code):
        return False, "Please enter a valid 6-digit OTP.", 400

    rec = db["email_otps"].find_one({"email": email})
    if not rec:
        return False, "No active OTP found for this email. Please request a new OTP.", 400

    now_utc = datetime.now(timezone.utc)
    exp_iso = rec.get("expires_at_iso") or rec.get("expires_at")
    try:
        exp_dt = exp_iso if isinstance(exp_iso, datetime) else datetime.fromisoformat(str(exp_iso))
        if exp_dt.tzinfo is None:
            exp_dt = exp_dt.replace(tzinfo=timezone.utc)
    except Exception:
        exp_dt = now_utc - timedelta(seconds=1)

    if now_utc > exp_dt:
        db["email_otps"].delete_many({"email": email})
        return False, "OTP has expired (5 minutes limit). Please request a new OTP.", 400

    attempts = int(rec.get("attempts", 0))
    max_att = int(rec.get("max_attempts", Config.OTP_MAX_ATTEMPTS))
    if attempts >= max_att:
        return False, "Maximum OTP verification attempts exceeded. Please request a new OTP.", 429

    if not check_password_hash(rec["otp_hash"], otp_code):
        new_attempts = attempts + 1
        db["email_otps"].update_one({"email": email}, {"$set": {"attempts": new_attempts}})
        rem = max(0, max_att - new_attempts)
        if rem == 0:
            return False, "Invalid OTP. Maximum attempts reached — please request a new OTP.", 429
        return False, f"Invalid OTP. {rem} attempt(s) remaining.", 400

    db["email_otps"].delete_many({"email": email})
    if rec.get("role") == "admin" or (not db["employees"].find_one({"email": email}) and db["admins"].find_one({"email": email})):
        db["admins"].update_one(
            {"email": email},
            {"$set": {"is_verified": True, "is_active": True, "verified_at": now_dt().strftime("%Y-%m-%d %H:%M:%S")}},
        )
        adm = db["admins"].find_one({"email": email})
        if adm:
            record_cloud_log(
                "CLOUD_ACTIVITY", "SUCCESS",
                employee_id=adm.get("username", email), employee_name=adm.get("name", "Admin"),
                resource="/verify-otp", details=f"Admin email '{email}' verified via OTP - SUCCESS",
            )
    else:
        db["employees"].update_one(
            {"email": email},
            {"$set": {"is_verified": True, "is_active": True, "verified_at": now_dt().strftime("%Y-%m-%d %H:%M:%S")}},
        )
        emp = db["employees"].find_one({"email": email})
        if emp:
            record_cloud_log(
                "CLOUD_ACTIVITY", "SUCCESS",
                employee_id=emp["employee_id"], employee_name=emp["name"],
                resource="/verify-otp", details=f"Account email '{email}' verified via OTP - SUCCESS",
            )
    return True, "Email verified successfully! You can now sign in.", 200


@app.route("/register", methods=["GET", "POST"])
def register():
    error = None
    form_name = ""
    form_email = ""
    form_role = "employee"
    if request.method == "POST":
        emp_id = request.form.get("employee_id", "").strip()
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        username = request.form.get("username", "").strip()
        role = request.form.get("role", "employee").strip().lower()
        if role not in ("employee", "admin"):
            role = "employee"
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", password)
        form_name, form_email, form_role = name, email, role

        if not all([name, email, password]):
            error = "Name, email, and password are required."
        elif not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            error = "Please enter a valid email address."
        elif len(password) < 6:
            error = "Password must be at least 6 characters."
        elif password != confirm:
            error = "Passwords do not match."
        elif role == "admin":
            existing_adm = db["admins"].find_one({"email": email})
            if existing_adm and existing_adm.get("is_verified", True):
                error = f"An admin account with email '{email}' already exists. Please sign in."
            elif username and db["admins"].find_one({"username": username}) and not (existing_adm and existing_adm.get("username") == username):
                error = f"Admin username '{username}' already exists."
            else:
                if existing_adm and existing_adm.get("is_verified") is False:
                    db["admins"].update_one(
                        {"email": email},
                        {"$set": {"name": name, "password_hash": generate_password_hash(password), "is_verified": False, "is_active": False}},
                    )
                else:
                    db["admins"].insert_one({
                        "username": username or email,
                        "name": name,
                        "email": email,
                        "password_hash": generate_password_hash(password),
                        "role": "admin",
                        "is_verified": False,
                        "is_active": False,
                        "created_at": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
                    })
                try:
                    _create_and_send_otp(email, name)
                    db["email_otps"].update_one({"email": email}, {"$set": {"role": "admin"}})
                except Exception as exc:
                    error = f"Failed to send verification OTP email: {exc}"
                else:
                    return redirect(url_for("verify_otp", email=email, msg="A 6-digit OTP has been sent to your admin email."))
        else:
            existing_email = db["employees"].find_one({"email": email})
            if existing_email and existing_email.get("is_verified", True):
                error = f"An account with email '{email}' already exists. Please sign in."
            elif emp_id and db["employees"].find_one({"employee_id": emp_id}) and not (existing_email and existing_email.get("employee_id") == emp_id):
                error = f"Employee ID '{emp_id}' already exists."
            elif username and db["employees"].find_one({"username": username}) and not (existing_email and existing_email.get("username") == username):
                error = f"Username '{username}' already exists."
            else:
                if existing_email and existing_email.get("is_verified") is False:
                    db["employees"].update_one(
                        {"email": email},
                        {"$set": {
                            "name": name,
                            "password_hash": generate_password_hash(password),
                            "is_verified": False,
                            "is_active": False,
                        }},
                    )
                else:
                    gen_emp_id = emp_id or f"EMP-{uuid.uuid4().hex[:6].upper()}"
                    gen_username = username or email
                    db["employees"].insert_one({
                        "employee_id": gen_emp_id,
                        "name": name,
                        "email": email,
                        "username": gen_username,
                        "password_hash": generate_password_hash(password),
                        "role": "employee",
                        "is_verified": False,
                        "is_active": False,
                        "online_status": "OFFLINE",
                        "active_session_id": None,
                        "session_expires_at": None,
                        "last_login_date": None,
                        "last_login_time": None,
                        "last_logout_date": None,
                        "last_logout_time": None,
                        "created_at": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
                    })
                try:
                    _create_and_send_otp(email, name)
                except Exception as exc:
                    error = f"Failed to send verification OTP email: {exc}"
                else:
                    return redirect(url_for("verify_otp", email=email, msg="A 6-digit OTP has been sent to your email."))
    return render_template("register.html", error=error, form_name=form_name, form_email=form_email, form_role=form_role)


@app.route("/verify-otp", methods=["GET", "POST"])
def verify_otp():
    email = (request.values.get("email") or "").strip().lower()
    msg = request.args.get("msg")
    error = None
    if request.method == "POST":
        otp = request.form.get("otp", "")
        ok, message, _ = _verify_otp_code(email, otp)
        if ok:
            return redirect(url_for("login", msg=message))
        error = message
    cooldown = 0
    if email:
        rec = db["email_otps"].find_one({"email": email})
        if rec and rec.get("last_sent_at"):
            elapsed = datetime.now(timezone.utc).timestamp() - float(rec["last_sent_at"])
            cooldown = max(0, int(Config.OTP_RESEND_COOLDOWN_SEC - elapsed))
    return render_template("verify_otp.html", email=email, error=error, msg=msg, cooldown=cooldown)


@app.route("/api/auth/verify-otp", methods=["POST"])
def api_verify_otp():
    body = request.get_json(force=True)
    ok, message, code = _verify_otp_code(body.get("email", ""), body.get("otp", ""))
    return jsonify(ok=ok, message=message, error=None if ok else message), code


@app.route("/api/auth/resend-otp", methods=["POST"])
def api_resend_otp():
    body = request.get_json(force=True)
    email = str(body.get("email", "")).strip().lower()
    if not email or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify(error="Please provide a valid email address."), 400
    acc = db["employees"].find_one({"email": email}) or db["admins"].find_one({"email": email})
    if not acc:
        return jsonify(error="No account found with this email address."), 404
    if acc.get("is_verified", True):
        return jsonify(error="This account is already verified. Please sign in."), 400

    rl_key = f"otp_resend:{email}"
    if _is_rate_limited(rl_key):
        rem = _rate_limit_remaining_text(rl_key)
        return jsonify(error=f"Too many OTP resend requests. Try again in {rem}.", retry_after=60), 429

    rec = db["email_otps"].find_one({"email": email})
    if rec and rec.get("last_sent_at"):
        elapsed = datetime.now(timezone.utc).timestamp() - float(rec["last_sent_at"])
        if elapsed < Config.OTP_RESEND_COOLDOWN_SEC:
            wait = int(Config.OTP_RESEND_COOLDOWN_SEC - elapsed) + 1
            return jsonify(error=f"Please wait {wait}s before requesting another OTP.", retry_after=wait), 429

    _record_fail_attempt(rl_key)
    try:
        _create_and_send_otp(email, acc.get("name", ""))
        if acc.get("role") == "admin":
            db["email_otps"].update_one({"email": email}, {"$set": {"role": "admin"}})
    except Exception as exc:
        return jsonify(error=f"Failed to send OTP email: {exc}"), 500
    return jsonify(ok=True, cooldown=Config.OTP_RESEND_COOLDOWN_SEC, message=f"A new 6-digit OTP has been sent to {email}.")


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    error = None
    if request.method == "POST":
        uname = request.form.get("username", "").strip()
        pwd = request.form.get("password", "")
        ip = request.headers.get("X-Forwarded-For", request.remote_addr or "127.0.0.1").split(",")[0].strip()
        adm = db["admins"].find_one({"email": uname.lower()}) or db["admins"].find_one({"username": uname})
        if adm and check_password_hash(adm["password_hash"], pwd):
            if adm.get("is_verified") is False:
                return render_template(
                    "login.html",
                    error="Your admin email is not verified yet. Please verify your OTP before signing in.",
                    unverified_email=adm.get("email", ""),
                    mode="admin",
                )
            token = create_jwt(adm["username"], "admin", adm.get("name", "Administrator"))
            resp = redirect(url_for("dashboard"))
            resp.set_cookie("auth_token", token, httponly=True, samesite="Lax", max_age=Config.JWT_EXPIRY_HOURS * 3600)
            resp.set_cookie("admin_auth_token", token, httponly=True, samesite="Lax", max_age=Config.JWT_EXPIRY_HOURS * 3600)
            return resp
        record_cloud_log(
            "FAILED_LOGIN", "FAILED",
            employee_id=uname or "ADMIN", employee_name=uname or "Admin",
            resource="/admin/login", failure_reason="Invalid administrator credentials",
            details=f"Failed admin login attempt for '{uname}' - FAILED", ip_address=ip,
        )
        error = "Invalid administrator credentials"
    return render_template("login.html", error=error, mode="admin")


@app.route("/api/auth/login", methods=["POST"])
def api_auth_login():
    body = request.get_json(force=True)
    uname = str(body.get("username", "")).strip()
    pwd = str(body.get("password", ""))
    role = str(body.get("role", "employee")).lower()
    ip = request.remote_addr or "127.0.0.1"
    if role == "admin":
        adm = db["admins"].find_one({"username": uname})
        if adm and check_password_hash(adm["password_hash"], pwd):
            token = create_jwt(adm["username"], "admin", adm.get("name", "Administrator"))
            resp = jsonify(ok=True, role="admin", token=token, name=adm.get("name", "Administrator"))
            resp.set_cookie("auth_token", token, httponly=True, samesite="Lax", max_age=Config.JWT_EXPIRY_HOURS * 3600)
            return resp
        return jsonify(error="Invalid administrator credentials"), 401
    rl_key = f"login:{ip}:{uname}"
    emp = db["employees"].find_one({"email": uname.lower()}) or db["employees"].find_one({"username": uname})
    if _is_rate_limited(rl_key):
        record_cloud_log(
            "UNAUTHORIZED_ACCESS", "DENIED",
            employee_id=emp["employee_id"] if emp else (uname or "UNKNOWN"),
            employee_name=emp["name"] if emp else (uname or "Unknown"),
            resource="/api/auth/login", failure_reason="Exceeded 3 failed login attempts",
            details=f"Exceeded 3 failed login attempts for '{uname}' - DENIED", ip_address=ip,
        )
        return jsonify(error="Too many failed login attempts (max 3). Access denied."), 429
    if not emp or not check_password_hash(emp["password_hash"], pwd):
        _record_fail_attempt(rl_key)
        record_cloud_log(
            "FAILED_LOGIN", "FAILED",
            employee_id=emp["employee_id"] if emp else (uname or "UNKNOWN"),
            employee_name=emp["name"] if emp else (uname or "Unknown"),
            resource="/api/auth/login", failure_reason="Invalid username or password",
            details=f"Employee entered incorrect login password for '{uname}' - FAILED", ip_address=ip,
        )
        return jsonify(error="Invalid employee credentials"), 401
    if emp.get("is_verified") is False:
        return jsonify(error="Email not verified. Please verify your OTP first."), 403
    if not emp.get("is_active", True):
        record_cloud_log(
            "FAILED_LOGIN", "FAILED",
            employee_id=emp["employee_id"], employee_name=emp["name"],
            resource="/api/auth/login", failure_reason="Account deactivated",
            details=f"Deactivated employee '{uname}' login attempt - FAILED", ip_address=ip,
        )
        return jsonify(error="Account is deactivated"), 403
    _clear_fail_attempts(rl_key)
    sid, d, t = _record_employee_login(emp, ip)
    token = create_jwt(emp["username"], "employee", emp["name"], emp["employee_id"], sid)
    resp = jsonify(ok=True, role="employee", token=token, employee_id=emp["employee_id"], name=emp["name"], login_date=d, login_time=t)
    resp.set_cookie("auth_token", token, httponly=True, samesite="Lax", max_age=Config.JWT_EXPIRY_HOURS * 3600)
    return resp


@app.route("/logout")
def logout():
    is_admin_portal = request.args.get("portal") == "admin" or request.cookies.get("cg_logout_portal") == "admin"
    claims = decode_jwt(_extract_token(prefer_admin=is_admin_portal))
    target = "admin_login" if is_admin_portal else "login"
    if claims:
        if claims.get("role") == "employee" and claims.get("employee_id") and not is_admin_portal:
            _record_employee_logout(claims["employee_id"], claims.get("session_id"), reason="manual")
        elif claims.get("role") == "admin":
            target = "admin_login"
    resp = redirect(url_for(target))
    resp.delete_cookie("cg_logout_portal")
    if is_admin_portal or (claims and claims.get("role") == "admin"):
        resp.delete_cookie("admin_auth_token")
        # Only clear auth_token if it belongs to admin (preserve active employee tab session)
        emp_claims = decode_jwt(request.cookies.get("auth_token"))
        if not emp_claims or emp_claims.get("role") == "admin":
            resp.delete_cookie("auth_token")
    else:
        resp.delete_cookie("auth_token")
    return resp


@app.route("/")
@login_required()
def dashboard():
    claims = g.user
    if claims["role"] == "employee":
        emp = db["employees"].find_one({"employee_id": claims["employee_id"]})
        if not emp:
            resp = redirect(url_for("login"))
            resp.delete_cookie("auth_token")
            return resp
        return render_template("employee.html", emp=emp, backend=DB_BACKEND)
    return render_template("dashboard.html", user=claims["sub"], name=claims.get("name", "Admin"), role="admin", backend=DB_BACKEND)


@app.route("/api/employee/me")
@login_required("employee")
def api_employee_me():
    emp_id = g.user.get("employee_id")
    emp = db["employees"].find_one({"employee_id": emp_id})
    if not emp:
        return jsonify(error="employee not found"), 404
    return jsonify({
        "employee_id": emp["employee_id"],
        "name": emp["name"],
        "online_status": emp.get("online_status", "ONLINE"),
        "last_login_date": emp.get("last_login_date") or "—",
        "last_login_time": emp.get("last_login_time") or "—",
        "last_logout_date": emp.get("last_logout_date") or "Active Session",
        "last_logout_time": emp.get("last_logout_time") or "—",
    })


@app.route("/api/employee/verify-file-access", methods=["POST"])
@login_required("employee")
def api_verify_file_access():
    """Verify the authenticated employee's login password before opening the File Picker."""
    if g.user.get("role") != "employee":
        return jsonify(error="employee session required"), 403
    emp_id = g.user.get("employee_id")
    emp = db["employees"].find_one({"employee_id": emp_id})
    rl_key = f"file_access:{emp_id}"
    if _is_rate_limited(rl_key):
        rem = _rate_limit_remaining_text(rl_key)
        record_cloud_log(
            "UNAUTHORIZED_ACCESS", "DENIED",
            employee_id=emp["employee_id"], employee_name=emp["name"],
            session_id=g.user.get("session_id", ""),
            resource="File Manager",
            failure_reason="Exceeded 3 incorrect file access password attempts",
            details=f"Employee exceeded 3 incorrect file access password attempts - DENIED (wait {rem})",
        )
        return jsonify(error=f"Too many failed file access attempts (more than 3). Please try again after 5 minutes ({rem} remaining)."), 429
    if not emp or not emp.get("is_active", True):
        return jsonify(error="employee account not active"), 403

    body = request.get_json(force=True)
    password = str(body.get("password", ""))
    if not password or not check_password_hash(emp["password_hash"], password):
        _record_fail_attempt(rl_key)
        record_cloud_log(
            "FILE_ACCESS", "FAILED",
            employee_id=emp["employee_id"], employee_name=emp["name"],
            session_id=g.user.get("session_id", ""),
            resource="File Manager",
            failure_reason="Incorrect password",
            details="Employee entered incorrect file access password - FAILED",
        )
        return jsonify(error="Incorrect Password. File Access Denied."), 403

    _clear_fail_attempts(rl_key)
    record_cloud_log(
        "FILE_ACCESS", "SUCCESS",
        employee_id=emp["employee_id"], employee_name=emp["name"],
        session_id=g.user.get("session_id", ""),
        resource="File Manager",
        details="Employee opened File Manager - SUCCESS",
    )
    return jsonify(ok=True)


@app.route("/api/employee/files", methods=["GET", "POST"])
@login_required("employee")
def api_employee_files():
    """List or record files accessed by the authenticated employee."""
    emp_id = g.user.get("employee_id")
    emp_name = g.user.get("name", emp_id)
    if request.method == "POST":
        b = request.get_json(force=True) or {}
        fname = str(b.get("file_name", "")).strip()
        if not fname:
            return jsonify(error="file_name is required"), 400
        fsize = int(b.get("file_size", 0) or 0)
        ftype = str(b.get("file_type", "")).strip() or "File"
        now = now_dt()
        doc = {
            "file_log_id": f"FL-{uuid.uuid4().hex[:10].upper()}",
            "employee_id": emp_id,
            "employee_name": emp_name,
            "file_name": fname,
            "file_size": fsize,
            "file_type": ftype,
            "date": now.strftime("%Y-%m-%d"),
            "time": now.strftime("%H:%M:%S"),
            "status": "ACCESSED",
            "created_at": now.strftime("%Y-%m-%d %H:%M:%S"),
        }
        db["employee_file_logs"].insert_one(doc)
        record_cloud_log(
            "FILE_ACCESS", "SUCCESS",
            employee_id=emp_id, employee_name=emp_name,
            session_id=g.user.get("session_id", ""),
            resource=fname,
            details=f"Employee accessed file {fname} ({fsize:,} bytes) - SUCCESS",
        )
    files = db["employee_file_logs"].find({"employee_id": emp_id}, sort=("created_at", -1), limit=50)
    return jsonify(ok=True, files=files)


@app.route("/api/employee/files/<file_log_id>", methods=["DELETE"])
@login_required("employee")
def api_delete_employee_file(file_log_id):
    emp_id = g.user.get("employee_id")
    db["employee_file_logs"].delete_many({"file_log_id": file_log_id, "employee_id": emp_id})
    files = db["employee_file_logs"].find({"employee_id": emp_id}, sort=("created_at", -1), limit=50)
    return jsonify(ok=True, files=files)


@app.route("/api/threat-alerts", methods=["GET"])
@login_required("admin")
def api_threat_alerts():
    all_alerts = db["threat_alerts"].find(sort=("created_at", -1))
    summary = {
        "total": len(all_alerts),
        "critical": sum(1 for a in all_alerts if a.get("severity") == "CRITICAL"),
        "high": sum(1 for a in all_alerts if a.get("severity") == "HIGH"),
        "medium": sum(1 for a in all_alerts if a.get("severity") == "MEDIUM"),
        "active": sum(1 for a in all_alerts if a.get("status") == "ACTIVE"),
        "resolved": sum(1 for a in all_alerts if a.get("status") == "RESOLVED"),
    }
    q = request.args.get("q", "").strip().lower()
    sev = request.args.get("severity", "").strip().upper()
    st = request.args.get("status", "").strip().upper()
    filtered = all_alerts
    if q:
        filtered = [a for a in filtered if q in a.get("employeeName", "").lower() or q in a.get("userId", "").lower() or q in a.get("threatType", "").lower() or q in a.get("ipAddress", "").lower()]
    if sev:
        filtered = [a for a in filtered if a.get("severity") == sev]
    if st:
        filtered = [a for a in filtered if a.get("status") == st]
    return jsonify(summary=summary, alerts=filtered)


@app.route("/api/threat-alerts/<alert_id>", methods=["DELETE"])
@login_required("admin")
def api_delete_threat_alert(alert_id):
    db["threat_alerts"].delete_many({"alert_id": alert_id})
    return jsonify(ok=True)


@app.route("/api/threat-alerts/<alert_id>/review", methods=["POST"])
@login_required("admin")
def api_review_alert(alert_id):
    a = db["threat_alerts"].find_one({"alert_id": alert_id})
    if not a:
        return jsonify(error="alert not found"), 404
    action = f"Reviewed by {g.user['sub']}"
    db["threat_alerts"].update_one({"alert_id": alert_id}, {"$set": {"status": "REVIEWED", "actionTaken": action}})
    updated = db["threat_alerts"].find_one({"alert_id": alert_id})
    # pyrefly: ignore[unexpected-keyword]
    socketio.emit("threat_alert", {k: v for k, v in updated.items() if k != "_id"}, room="admins")
    return jsonify(ok=True, alert=updated)


@app.route("/api/threat-alerts/<alert_id>/investigate", methods=["POST"])
@login_required("admin")
def api_investigate_alert(alert_id):
    a = db["threat_alerts"].find_one({"alert_id": alert_id})
    if not a:
        return jsonify(error="alert not found"), 404
    action = f"Investigation started by {g.user['sub']}"
    db["threat_alerts"].update_one({"alert_id": alert_id}, {"$set": {"status": "INVESTIGATING", "actionTaken": action}})
    updated = db["threat_alerts"].find_one({"alert_id": alert_id})
    # pyrefly: ignore[unexpected-keyword]
    socketio.emit("threat_alert", {k: v for k, v in updated.items() if k != "_id"}, room="admins")
    return jsonify(ok=True, alert=updated)


@app.route("/api/threat-alerts/<alert_id>/resolve", methods=["POST"])
@login_required("admin")
def api_resolve_alert(alert_id):
    a = db["threat_alerts"].find_one({"alert_id": alert_id})
    if not a:
        return jsonify(error="alert not found"), 404
    body = request.get_json(silent=True) or {}
    note = str(body.get("note", "")).strip()
    action = note or f"Marked as resolved by {g.user['sub']}"
    db["threat_alerts"].update_one({"alert_id": alert_id}, {"$set": {"status": "RESOLVED", "actionTaken": action}})
    # Unfreeze affected employee and require OTP on their next login
    emp = security_agent._find_target_employee(db, a.get("userId") or a.get("employeeName"))
    if emp:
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
                "updated_at": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
            }},
        )
        _clear_fail_attempts(f"login:{emp.get('username', '')}")
        _clear_fail_attempts(f"login:{emp.get('email', '')}")
    updated = db["threat_alerts"].find_one({"alert_id": alert_id})
    # pyrefly: ignore[unexpected-keyword]
    socketio.emit("threat_alert", {k: v for k, v in updated.items() if k != "_id"}, room="admins")
    return jsonify(ok=True, alert=updated)


@app.route("/api/threat-alerts/<alert_id>/block", methods=["POST"])
@login_required("admin")
def api_block_from_alert(alert_id):
    a = db["threat_alerts"].find_one({"alert_id": alert_id})
    if not a:
        return jsonify(error="alert not found"), 404
    uid = a["userId"]
    emp = db["employees"].find_one({"employee_id": uid}) or db["employees"].find_one({"username": uid})
    if not emp:
        return jsonify(error=f"No registered employee account found for '{uid}'"), 404
    db["employees"].update_one({"employee_id": emp["employee_id"]}, {"$set": {"is_active": False}})
    if emp.get("online_status") == "ONLINE":
        _record_employee_logout(emp["employee_id"], reason="blocked_by_admin")
    action = f"Employee account '{emp['employee_id']}' blocked by {g.user['sub']}"
    db["threat_alerts"].update_one({"alert_id": alert_id}, {"$set": {"status": "RESOLVED", "actionTaken": action}})
    # Unfreeze affected employee and require OTP on their next login
    emp = security_agent._find_target_employee(db, a.get("userId") or a.get("employeeName"))
    if emp:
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
                "updated_at": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
            }},
        )
        _clear_fail_attempts(f"login:{emp.get('username', '')}")
        _clear_fail_attempts(f"login:{emp.get('email', '')}")
    updated = db["threat_alerts"].find_one({"alert_id": alert_id})
    # pyrefly: ignore[unexpected-keyword]
    socketio.emit("threat_alert", {k: v for k, v in updated.items() if k != "_id"}, room="admins")
    return jsonify(ok=True, alert=updated)


@app.route("/api/threat-alerts/<alert_id>/logs", methods=["GET"])
@login_required("admin")
def api_alert_related_logs(alert_id):
    a = db["threat_alerts"].find_one({"alert_id": alert_id})
    if not a:
        return jsonify(error="alert not found"), 404
    uid = a["userId"]
    ip = a["ipAddress"]
    logs = [
        x for x in db["cloud_activity_logs"].find(sort=("created_at", -1), limit=100)
        if x.get("employee_id") == uid or x.get("employee_name") == a["employeeName"] or (ip and x.get("ip_address") == ip)
    ]
    return jsonify(alert=a, logs=logs[:30])


@app.route("/api/cloud-logs", methods=["GET"])
@login_required("admin")
def api_cloud_logs():
    """Admin Cloud Log Monitoring: summary counts, filtered logs with pagination, and security alerts."""
    all_logs = db["cloud_activity_logs"].find(sort=("created_at", -1))

    q = request.args.get("q", "").strip().lower()
    emp_f = request.args.get("employee_id", "").strip()
    atype = request.args.get("activity_type", "").strip().upper()
    date_f = request.args.get("date", "").strip()
    status_f = request.args.get("status", "").strip().upper()
    page = max(1, int(request.args.get("page", 1)))
    per_page = min(100, max(5, int(request.args.get("per_page", 15))))

    filtered = all_logs
    if q:
        filtered = [x for x in filtered if q in x["employee_name"].lower() or q in x["employee_id"].lower() or q in x.get("details", "").lower() or q in x.get("resource", "").lower()]
    if emp_f:
        filtered = [x for x in filtered if x["employee_id"] == emp_f]
    if atype:
        filtered = [x for x in filtered if x["activity_type"] == atype]
    if date_f:
        filtered = [x for x in filtered if x["date"] == date_f]
    if status_f:
        filtered = [x for x in filtered if x["status"] == status_f]

    summary = {
        "total_logs": len(filtered),
        "login_success": sum(1 for x in filtered if x["activity_type"] == "LOGIN" and x["status"] == "SUCCESS"),
        "logout_success": sum(1 for x in filtered if x["activity_type"] == "LOGOUT" and x["status"] == "SUCCESS"),
        "file_access_total": sum(1 for x in filtered if x["activity_type"] in ("FILE_ACCESS", "FILE_UPLOAD", "FILE_DOWNLOAD")),
        "failed_login_total": sum(1 for x in filtered if x["activity_type"] == "FAILED_LOGIN"),
        "unauthorized_total": sum(1 for x in filtered if x["activity_type"] == "UNAUTHORIZED_ACCESS"),
    }

    alerts = []
    fail_login_counts = {}
    fail_file_counts = {}
    unauth_counts = {}
    for x in filtered:
        k = f"{x['employee_name']} ({x['employee_id']})"
        if x["activity_type"] == "FAILED_LOGIN":
            fail_login_counts[k] = fail_login_counts.get(k, 0) + 1
        elif x["activity_type"] == "FILE_ACCESS" and x["status"] == "FAILED":
            fail_file_counts[k] = fail_file_counts.get(k, 0) + 1
        elif x["activity_type"] == "UNAUTHORIZED_ACCESS":
            unauth_counts[k] = unauth_counts.get(k, 0) + 1
    for who, cnt in fail_login_counts.items():
        if cnt >= 2:
            alerts.append({"severity": "high", "title": f"Repeated Failed Login Attempts ({cnt})", "detail": f"{who} had {cnt} failed login attempts."})
    for who, cnt in fail_file_counts.items():
        if cnt >= 2:
            alerts.append({"severity": "high", "title": f"Repeated Incorrect File Access Passwords ({cnt})", "detail": f"{who} failed file access password verification {cnt} times."})
    for who, cnt in unauth_counts.items():
        alerts.append({"severity": "critical", "title": f"Unauthorized Access Attempt ({cnt})", "detail": f"{who} triggered {cnt} unauthorized access event(s)."})

    total_count = len(filtered)
    total_pages = max(1, (total_count + per_page - 1) // per_page)
    page = min(page, total_pages)
    start = (page - 1) * per_page
    employees_list = sorted({(x["employee_id"], x["employee_name"]) for x in all_logs})

    return jsonify(
        summary=summary,
        logs=filtered[start:start + per_page],
        alerts=alerts,
        pagination={"page": page, "per_page": per_page, "total": total_count, "total_pages": total_pages},
        employees=[{"employee_id": eid, "name": ename} for eid, ename in employees_list],
    )


@app.route("/api/cloud-logs/<log_id>", methods=["DELETE"])
@login_required("admin")
def api_delete_cloud_log(log_id):
    db["cloud_activity_logs"].delete_many({"log_id": log_id})
    return jsonify(ok=True)


@app.route("/api/cloud-logs", methods=["DELETE"])
@login_required("admin")
def api_clear_cloud_logs():
    db["cloud_activity_logs"].delete_many({})
    return jsonify(ok=True)


# ------------------------------------------------------------------ Admin Employee Management APIs
def _safe_emp(e):
    return {
        "employee_id": e["employee_id"],
        "name": e["name"],
        "email": e["email"],
        "username": e["username"],
        "is_active": e.get("is_active", True),
        "online_status": e.get("online_status", "OFFLINE"),
        "last_login_date": e.get("last_login_date"),
        "last_login_time": e.get("last_login_time"),
        "last_logout_date": e.get("last_logout_date"),
        "last_logout_time": e.get("last_logout_time"),
        "created_at": e.get("created_at"),
    }


@app.route("/api/employees", methods=["GET"])
@login_required("admin")
def api_list_employees():
    cleanup_expired_sessions()
    q = request.args.get("q", "").strip().lower()
    status = request.args.get("status", "all").lower()
    emps = [_safe_emp(e) for e in db["employees"].find(sort=("created_at", -1))]
    if q:
        emps = [e for e in emps if q in e["name"].lower() or q in e["employee_id"].lower() or q in e["username"].lower() or q in e["email"].lower()]
    if status == "active":
        emps = [e for e in emps if e["is_active"]]
    elif status == "inactive":
        emps = [e for e in emps if not e["is_active"]]
    elif status == "online":
        emps = [e for e in emps if e["online_status"] == "ONLINE"]
    elif status == "offline":
        emps = [e for e in emps if e["online_status"] != "ONLINE"]
    return jsonify(emps)


@app.route("/api/employees", methods=["POST"])
@login_required("admin")
def api_create_employee():
    b = request.get_json(force=True)
    emp_id = str(b.get("employee_id", "")).strip()
    name = str(b.get("name", "")).strip()
    email = str(b.get("email", "")).strip()
    username = str(b.get("username", "")).strip()
    password = str(b.get("password", ""))
    if not all([emp_id, name, email, username, password]):
        return jsonify(error="employee_id, name, email, username, and password are required"), 400
    if len(password) < 6:
        return jsonify(error="password must be at least 6 characters"), 400
    if db["employees"].find_one({"employee_id": emp_id}):
        return jsonify(error=f"Employee ID '{emp_id}' already exists"), 409
    if db["employees"].find_one({"username": username}):
        return jsonify(error=f"Username '{username}' already exists"), 409
    doc = {
        "employee_id": emp_id,
        "name": name,
        "email": email,
        "username": username,
        "password_hash": generate_password_hash(password),
        "role": "employee",
        "is_active": True,
        "online_status": "OFFLINE",
        "active_session_id": None,
        "session_expires_at": None,
        "last_login_date": None,
        "last_login_time": None,
        "last_logout_date": None,
        "last_logout_time": None,
        "created_at": now_dt().strftime("%Y-%m-%d %H:%M:%S"),
    }
    db["employees"].insert_one(doc)
    return jsonify(ok=True, employee=_safe_emp(doc)), 201


def _find_employee_by_param(emp_id):
    raw = unquote(str(emp_id or "")).strip()
    if not raw:
        return None
    emp = (
        db["employees"].find_one({"employee_id": raw})
        or db["employees"].find_one({"employee_id": emp_id})
        or db["employees"].find_one({"_id": raw})
        or db["employees"].find_one({"username": raw})
    )
    if emp:
        return emp
    low = raw.lower()
    for candidate in db["employees"].find():
        if str(candidate.get("employee_id", "")).strip().lower() == low or str(candidate.get("username", "")).strip().lower() == low:
            return candidate
    return None


@app.route("/api/employees/<emp_id>", methods=["PUT"])
@login_required("admin")
def api_update_employee(emp_id):
    emp = _find_employee_by_param(emp_id)
    if not emp:
        return jsonify(error="employee not found"), 404
    real_id = emp["employee_id"]
    b = request.get_json(force=True)
    updates = {}
    for field in ("name", "email", "username"):
        if field in b and str(b[field]).strip():
            val = str(b[field]).strip()
            if field == "username" and val != emp["username"] and db["employees"].find_one({"username": val}):
                return jsonify(error="username already taken"), 409
            updates[field] = val
    if b.get("password"):
        if len(str(b["password"])) < 6:
            return jsonify(error="password must be at least 6 characters"), 400
        updates["password_hash"] = generate_password_hash(str(b["password"]))
    if updates:
        db["employees"].update_one({"employee_id": real_id}, {"$set": updates})
    return jsonify(ok=True, employee=_safe_emp(db["employees"].find_one({"employee_id": real_id})))


@app.route("/api/employees/<emp_id>/status", methods=["PATCH"])
@login_required("admin")
def api_toggle_employee(emp_id):
    emp = _find_employee_by_param(emp_id)
    if not emp:
        return jsonify(error="employee not found"), 404
    real_id = emp["employee_id"]
    b = request.get_json(force=True)
    active = bool(b.get("is_active"))
    db["employees"].update_one({"employee_id": real_id}, {"$set": {"is_active": active}})
    if not active and emp.get("online_status") == "ONLINE":
        _record_employee_logout(real_id, reason="deactivated")
    return jsonify(ok=True, is_active=active)


@app.route("/api/employees/<emp_id>", methods=["DELETE"])
@login_required("admin")
def api_delete_employee(emp_id):
    emp = _find_employee_by_param(emp_id)
    if not emp:
        return jsonify(error="employee not found"), 404
    real_id = emp["employee_id"]
    if emp.get("online_status") == "ONLINE":
        _record_employee_logout(real_id, reason="deleted")
    db["employees"].delete_many({"employee_id": real_id})
    return jsonify(ok=True)


# ------------------------------------------------------------------ Socket.IO events
@socketio.on("connect")
def on_ws_connect():
    claims = decode_jwt(request.cookies.get("auth_token"))
    if not claims:
        return False
    if claims["role"] == "admin":
        join_room("admins")
    elif claims["role"] == "employee" and claims.get("employee_id"):
        emp_id = claims["employee_id"]
        with _sock_lock:
            t = _emp_timers.pop(emp_id, None)
            if t:
                t.cancel()
            _emp_sockets.setdefault(emp_id, set()).add(request.sid)


@socketio.on("disconnect")
def on_ws_disconnect():
    claims = decode_jwt(request.cookies.get("auth_token"))
    if not claims or claims.get("role") != "employee" or not claims.get("employee_id"):
        return
    emp_id = claims["employee_id"]
    with _sock_lock:
        sids = _emp_sockets.get(emp_id, set())
        sids.discard(request.sid)
    # Keep employee ACTIVE/ONLINE until explicit /logout


# ------------------------------------------------------------------ Cloud Security AI APIs (existing)
@app.route("/api/summary")
@login_required("admin")
def api_summary():
    """Executive overview aggregating live metrics from all active modules."""
    logs = db["cloud_activity_logs"].find()
    daily = {}
    for x in logs:
        d = x.get("date", "")
        if not d:
            continue
        daily.setdefault(d, {"events": 0, "failures": 0})
        daily[d]["events"] += 1
        if x.get("status") in ("FAILED", "DENIED"):
            daily[d]["failures"] += 1

    alerts = db["threat_alerts"].find()
    active_alerts = [a for a in alerts if a.get("status") != "RESOLVED"]
    types = {}
    for a in active_alerts:
        t = a.get("threatType", "Other")
        types[t] = types.get(t, 0) + 1

    emps = db["employees"].find()
    baselines, _ = compute_behaviour_baselines(logs=logs, emps_list=emps, persist=False)
    risks = db["risk_assessments"].find()
    risk_dist = {lv: sum(1 for r in risks if r.get("risk_level") == lv) for lv in ("Critical", "High", "Medium", "Low")}
    findings = db["findings"].find()

    return jsonify(
        total_logs=len(logs),
        unauthorized_attempts=sum(1 for x in logs if x.get("activity_type") == "UNAUTHORIZED_ACCESS"),
        active_threats=len(active_alerts),
        resolved_threats=sum(1 for a in alerts if a.get("status") == "RESOLVED"),
        types=types,
        daily=[{"date": k, **v} for k, v in sorted(daily.items())[-14:]],
        monitored_users=len(baselines),
        normal_users=sum(1 for b in baselines if b.get("status") == "NORMAL"),
        unusual_users=sum(1 for b in baselines if b.get("status") == "UNUSUAL"),
        learning_users=sum(1 for b in baselines if b.get("status") == "LEARNING"),
        posture_score=misconfig.posture_score(findings),
        open_findings=sum(1 for f in findings if f.get("status") == "open"),
        fixed_findings=sum(1 for f in findings if f.get("status") != "open"),
        avg_risk=round(sum(float(r.get("risk_score", 0)) for r in risks) / max(1, len(risks)), 1),
        critical_high_risks=risk_dist["Critical"] + risk_dist["High"],
        risk_dist=risk_dist,
        total_employees=len(emps),
        online_employees=sum(1 for e in emps if e.get("online_status") == "ONLINE"),
    )


@app.route("/api/alerts")
@login_required("admin")
def api_alerts():
    level = request.args.get("level")
    user = request.args.get("user")
    alerts = [e for e in db["events"].find() if e["is_alert"]
              and (not level or e["risk_level"] == level) and (not user or e["user"] == user)]
    alerts.sort(key=lambda e: -e["risk_score"])
    return jsonify(alerts[: int(request.args.get("limit", 100))])


@app.route("/api/users")
@login_required("admin")
def api_users():
    baselines, charts = compute_behaviour_baselines()
    anomalies = db["behaviour_anomalies"].find(sort=("created_at", -1), limit=60)
    summary = {
        "total_monitored": len(baselines),
        "normal_count": sum(1 for b in baselines if b["status"] == "NORMAL"),
        "unusual_count": sum(1 for b in baselines if b["status"] == "UNUSUAL"),
        "learning_count": sum(1 for b in baselines if b["status"] == "LEARNING"),
        "total_anomalies": len(anomalies),
        "high_critical_count": sum(1 for a in anomalies if a.get("severity") in ("High", "Critical")),
    }
    return jsonify(summary=summary, employees=baselines, anomalies=anomalies, charts=charts)


def _excel_response(rows, columns, sheet_name, filename, report_name, module_name, download_url):
    """Build a styled .xlsx workbook in memory, log it to generated_reports, and return Response."""
    import openpyxl
    from openpyxl.styles import Font, PatternFill
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = sheet_name[:31]
    ws.append(columns)
    hdr_fill = PatternFill("solid", fgColor="1C2639")
    hdr_font = Font(bold=True, color="E6ECF5")
    for col_idx in range(1, len(columns) + 1):
        cell = ws.cell(row=1, column=col_idx)
        cell.fill = hdr_fill
        cell.font = hdr_font
    for r in rows:
        ws.append(r)
    for col in ws.columns:
        max_len = max((len(str(c.value or "")) for c in col), default=10)
        ws.column_dimensions[col[0].column_letter].width = min(max_len + 4, 48)
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    if request.args.get("redownload") != "1":
        d, t = now_date_time()
        rep_doc = {
            "report_id": f"RPT-{uuid.uuid4().hex[:10].upper()}",
            "report_name": report_name,
            "module": module_name,
            "file_name": filename,
            "format": "XLSX",
            "rows_count": len(rows),
            "generated_by": g.user.get("name", g.user["sub"]),
            "date": d,
            "time": t,
            "download_url": download_url,
            "created_at": f"{d} {t}",
        }
        db["generated_reports"].insert_one(rep_doc)
        # pyrefly: ignore[unexpected-keyword]
        socketio.emit("report_generated", {k: v for k, v in rep_doc.items() if k != "_id"}, room="admins")
    return Response(
        buf.getvalue(),
        mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/api/users/download")
@login_required("admin")
def api_users_download():
    q_str = request.args.get("q", "").strip().lower()
    atype = request.args.get("activity_type", "").strip().upper()
    st_flt = request.args.get("status", "").strip().upper()
    baselines, _ = compute_behaviour_baselines(persist=False)
    if q_str:
        baselines = [
            b for b in baselines
            if q_str in b.get("employee_id", "").lower() or q_str in b.get("employee_name", "").lower()
        ]
    if st_flt:
        def _eff_st(b):
            if atype == "FILE":
                return (b.get("fileStatus") or "NORMAL").upper()
            if atype == "LOGIN":
                return (b.get("status") or "NORMAL").upper()
            return "UNUSUAL" if (b.get("status") == "UNUSUAL" or b.get("fileStatus") == "UNUSUAL") else "NORMAL"
        baselines = [b for b in baselines if _eff_st(b) == st_flt]

    cols = ["Employee ID", "Employee Name", "Login Status", "Login Time", "Normal Window",
            "File Status", "Files Accessed", "Max Daily Files", "Downloads"]
    rows = [[
        b["employee_id"], b["employee_name"], b["status"], b["loginTime"],
        f"{b['normalStartTime']} - {b['normalEndTime']}", b.get("fileStatus", "NORMAL"),
        b.get("filesToday", 0), b.get("maxDailyFiles", Config.MAX_DAILY_FILE_ACCESS),
        b.get("downloadsToday", 0),
    ] for b in baselines]
    return _excel_response(rows, cols, "User Behaviour", "user_behaviour_report.xlsx",
                           "User Behaviour Report", "User Behaviour", request.full_path.rstrip("?"))


@app.route("/api/download/cloud-logs")
@login_required("admin")
def api_download_cloud_logs():
    q_str = request.args.get("q", "").strip().lower()
    emp_id = request.args.get("employee_id", "").strip()
    atype = request.args.get("activity_type", "").strip().upper()
    date_flt = request.args.get("date", "").strip()
    st_flt = request.args.get("status", "").strip().upper()

    logs = db["cloud_activity_logs"].find(sort=("created_at", -1))
    if emp_id:
        logs = [x for x in logs if x.get("employee_id") == emp_id]
    if atype:
        logs = [x for x in logs if x.get("activity_type") == atype]
    if date_flt:
        logs = [x for x in logs if x.get("date") == date_flt]
    if st_flt:
        logs = [x for x in logs if x.get("status") == st_flt]
    if q_str:
        logs = [
            x for x in logs
            if q_str in (x.get("employee_name", "") + " " + x.get("employee_id", "") + " " + x.get("resource", "") + " " + x.get("details", "")).lower()
        ]
    cols = ["Log ID", "Employee ID", "Employee Name", "Activity Type", "Date", "Time", "IP Address", "Resource", "Status", "Details"]
    rows = [[
        x.get("log_id", ""), x.get("employee_id", ""), x.get("employee_name", ""),
        x.get("activity_type", ""), x.get("date", ""), x.get("time", ""),
        x.get("ip_address", ""), x.get("resource", ""), x.get("status", ""), x.get("details", ""),
    ] for x in logs]
    return _excel_response(rows, cols, "Cloud Logs", "cloud_activity_logs.xlsx",
                           "Cloud Activity Logs Report", "Cloud Log Monitoring", request.full_path.rstrip("?"))


@app.route("/api/download/misconfig")
@login_required("admin")
def api_download_misconfig():
    findings = db["findings"].find()
    cols = ["Finding ID", "Finding", "Detail", "Resource", "Risk", "Status", "Recommendation"]
    rows = [[
        f.get("finding_id", ""), f.get("title", ""), f.get("detail", ""),
        f.get("resource", ""), f.get("severity", ""), f.get("status", ""), f.get("recommendation", ""),
    ] for f in findings]
    return _excel_response(rows, cols, "Cloud Configuration", "cloud_configuration_report.xlsx",
                           "Cloud Configuration Report", "Cloud Configuration", "/api/download/misconfig")


@app.route("/api/reports", methods=["GET"])
@login_required("admin")
def api_list_reports():
    reports = db["generated_reports"].find(sort=("created_at", -1), limit=100)
    summary = {
        "total": len(reports),
        "alerts_count": sum(1 for r in reports if r.get("module") == "Threat Alerts"),
        "behaviour_count": sum(1 for r in reports if r.get("module") == "User Behaviour"),
        "logs_count": sum(1 for r in reports if r.get("module") == "Cloud Log Monitoring"),
        "config_count": sum(1 for r in reports if r.get("module") == "Cloud Configuration"),
    }
    return jsonify(summary=summary, reports=reports)


@app.route("/api/reports/<report_id>", methods=["DELETE"])
@login_required("admin")
def api_delete_report(report_id):
    db["generated_reports"].delete_many({"report_id": report_id})
    return jsonify(ok=True)


@app.route("/api/reports", methods=["DELETE"])
@login_required("admin")
def api_clear_reports():
    db["generated_reports"].delete_many({})
    return jsonify(ok=True)


@app.route("/api/users/dummy-file")
@login_required("admin")
def api_users_dummy_file():
    base = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(base, "data", "user_behaviour_50.csv")
    with open(path, encoding="utf-8") as f:
        data = f.read()
    return Response(data, mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=user_behaviour_50.csv"})


@app.route("/api/users/<employee_id>")
@login_required("admin")
def api_user_detail(employee_id):
    compute_behaviour_baselines()
    base = db["behaviour_baselines"].find_one({"employee_id": employee_id})
    if not base:
        return jsonify(error="employee behaviour baseline not found"), 404
    logs = db["cloud_activity_logs"].find({"employee_id": employee_id}, sort=("created_at", -1), limit=200)
    logs.extend(x for x in _load_uba_login_csv() if x["employee_id"] == employee_id)
    logs.sort(key=lambda r: (r.get("date", ""), r.get("time", "")), reverse=True)
    login_logout = [x for x in logs if x["activity_type"] in ("LOGIN", "LOGOUT", "FAILED_LOGIN")][:20]
    file_history = [x for x in logs if x["activity_type"] in ("FILE_ACCESS", "FILE_UPLOAD")][:20]
    download_history = [x for x in logs if x["activity_type"] == "FILE_DOWNLOAD"][:20]
    today_str = now_date_time()[0]
    today_logs = [x for x in logs if x["date"] == today_str]
    today_logins = [x for x in today_logs if x["activity_type"] == "LOGIN" and x.get("status") == "SUCCESS"]
    current_login_time = today_logins[0]["time"] if today_logins else (login_logout[0]["time"] if login_logout else "—")
    current_hours = sorted({int(x["time"].split(":")[0]) for x in today_logs if ":" in x.get("time", "")})
    actual_today = {
        "logins": len(today_logins),
        "file_access": sum(1 for x in today_logs if x["activity_type"] in ("FILE_ACCESS", "FILE_UPLOAD", "FILE_DOWNLOAD")),
        "downloads": sum(1 for x in today_logs if x["activity_type"] == "FILE_DOWNLOAD"),
        "total_events": len(today_logs),
        "current_login_time": current_login_time,
        "current_activity_hours": current_hours,
    }
    daily_map = {}
    for x in logs:
        d = x["date"]
        daily_map.setdefault(d, {"date": d, "logins": 0, "file_access": 0, "downloads": 0, "failures": 0, "total": 0})
        daily_map[d]["total"] += 1
        if x["activity_type"] == "LOGIN":
            daily_map[d]["logins"] += 1
        elif x["activity_type"] == "FILE_DOWNLOAD":
            daily_map[d]["downloads"] += 1
            daily_map[d]["file_access"] += 1
        elif x["activity_type"] in ("FILE_ACCESS", "FILE_UPLOAD"):
            daily_map[d]["file_access"] += 1
        if x["status"] in ("FAILED", "DENIED"):
            daily_map[d]["failures"] += 1
    anomalies = db["behaviour_anomalies"].find({"employee_id": employee_id}, sort=("created_at", -1), limit=30)
    return jsonify(
        baseline=base,
        actual_today=actual_today,
        login_logout_patterns=login_logout,
        file_access_history=file_history,
        download_history=download_history,
        daily_stats=[daily_map[k] for k in sorted(daily_map.keys())],
        anomalies=anomalies,
    )


@app.route("/api/users/anomalies/<anomaly_id>/review", methods=["POST"])
@login_required("admin")
def api_review_behaviour_anomaly(anomaly_id):
    a = db["behaviour_anomalies"].find_one({"anomaly_id": anomaly_id})
    if not a:
        return jsonify(error="anomaly not found"), 404
    db["behaviour_anomalies"].update_one({"anomaly_id": anomaly_id}, {"$set": {"review_status": "REVIEWED"}})
    compute_behaviour_baselines()
    updated = db["behaviour_anomalies"].find_one({"anomaly_id": anomaly_id})
    # pyrefly: ignore[unexpected-keyword]
    socketio.emit("behaviour_anomaly", {k: v for k, v in updated.items() if k != "_id"}, room="admins")
    return jsonify(ok=True, anomaly=updated)


@app.route("/api/risk-assessments", methods=["GET"])
@login_required("admin")
def api_risk_assessments():
    all_ra = db["risk_assessments"].find(sort=("assessed_at", -1))
    summary = {
        "total": len(all_ra),
        "critical": sum(1 for r in all_ra if r.get("risk_level") == "Critical"),
        "high": sum(1 for r in all_ra if r.get("risk_level") == "High"),
        "medium": sum(1 for r in all_ra if r.get("risk_level") == "Medium"),
        "low": sum(1 for r in all_ra if r.get("risk_level") == "Low"),
        "avg_score": round(sum(float(r.get("risk_score", 0)) for r in all_ra) / max(1, len(all_ra)), 1),
    }
    trend_map = {}
    for r in all_ra:
        d = str(r.get("event_timestamp") or r.get("assessed_at", ""))[:10]
        if not d:
            continue
        trend_map.setdefault(d, {"date": d, "scores": [], "high_critical": 0})
        trend_map[d]["scores"].append(float(r.get("risk_score", 0)))
        if r.get("risk_level") in ("High", "Critical"):
            trend_map[d]["high_critical"] += 1
    trend = [
        {"date": k, "avg_score": round(sum(v["scores"]) / len(v["scores"]), 1), "high_critical": v["high_critical"]}
        for k, v in sorted(trend_map.items())[-14:]
    ]

    lvl = request.args.get("level", "").strip()
    cat = request.args.get("category", "").strip().lower()
    emp = request.args.get("employee", "").strip().lower()
    res = request.args.get("resource", "").strip().lower()
    fdate = request.args.get("from_date", "").strip()
    tdate = request.args.get("to_date", "").strip()

    filtered = all_ra
    if lvl:
        filtered = [r for r in filtered if r.get("risk_level", "").lower() == lvl.lower()]
    if cat:
        filtered = [r for r in filtered if cat in r.get("threat_category", "").lower()]
    if emp:
        filtered = [r for r in filtered if emp in r.get("employee_id", "").lower() or emp in r.get("employee_name", "").lower()]
    if res:
        filtered = [r for r in filtered if res in r.get("resource", "").lower()]
    if fdate:
        filtered = [r for r in filtered if str(r.get("event_timestamp", ""))[:10] >= fdate]
    if tdate:
        filtered = [r for r in filtered if str(r.get("event_timestamp", ""))[:10] <= tdate]

    filtered.sort(key=lambda r: (-float(r.get("risk_score", 0)), str(r.get("assessed_at", ""))))
    categories = sorted({r.get("threat_category", "") for r in all_ra if r.get("threat_category")})
    return jsonify(summary=summary, trend=trend, categories=categories, assessments=filtered[:150])


@app.route("/api/risk-assessments/<assessment_id>", methods=["GET"])
@login_required("admin")
def api_risk_assessment_detail(assessment_id):
    ra = db["risk_assessments"].find_one({"assessment_id": assessment_id})
    if not ra:
        return jsonify(error="risk assessment not found"), 404
    emp_id = ra.get("employee_id", "")
    related_logs = db["cloud_activity_logs"].find({"employee_id": emp_id}, sort=("created_at", -1), limit=15)
    related_alerts = [
        a for a in db["threat_alerts"].find(sort=("created_at", -1), limit=50)
        if a.get("userId") == emp_id or a.get("alert_id") == ra.get("alert_id")
    ][:10]
    return jsonify(assessment=ra, related_logs=related_logs, related_alerts=related_alerts)


def _nlp_analyze_query(message, selected_lang="english"):
    """Lightweight NLP preprocessing: language detection (English vs Tanglish) and intent classification."""
    text = (message or "").lower()
    tokens = set(re.findall(r"[a-z]+", text))
    tanglish_markers = {
        "epdi", "eppadi", "yen", "enna", "pannanu", "pannanum", "panrathu", "panna",
        "sollu", "sollunga", "vanthuchu", "aachu", "illa", "iruku", "irukku", "athu",
        "ithu", "intha", "antha", "konjam", "puriyala", "sari", "kudu", "bro", "machan",
        "thambi", "nalla", "romba", "lam", "la", "da", "nu", "ah", "aa", "mattum", "aprm",
    }
    detected_lang = "tanglish" if (selected_lang == "tanglish" or len(tokens & tanglish_markers) >= 1) else "english"

    if any(k in text for k in ("fix", "remediat", "resolve", "stop", "sari", "pannanu", "pannanum", "panrathu", "solve")):
        intent = "remediation_steps"
    elif any(k in text for k in ("block", "deactivat", "suspend", "disable", "lock")):
        intent = "account_action"
    elif any(k in text for k in ("ip", "location", "where", "network", "country")):
        intent = "network_ip_investigation"
    elif any(k in text for k in ("why", "score", "explain", "yen", "enna", "reason", "how")):
        intent = "risk_explanation"
    else:
        intent = "general_clarification"

    return {"language": detected_lang, "intent": intent}


def _xai_fallback_reply(ra, user_msg, lang="english"):
    """Grounded rule-based explanation & remediation reply when Gemini is unavailable."""
    factors = ra.get("contributing_factors") or []
    exps = ra.get("explanation") or []
    recs = ra.get("recommended_actions") or []
    score = ra.get("risk_score", 0)
    level = ra.get("risk_level", "Low")
    emp = f"{ra.get('employee_name', '')} ({ra.get('employee_id', '')})"
    cat = ra.get("threat_category", "security_event")
    res = ra.get("resource", "—")
    ip = ra.get("source_ip", "—")

    factor_lines = "\n".join(f"- +{f.get('points', 0)} pts: {f.get('label', '')}" for f in factors) or "- No elevated risk factors."
    rec_lines = "\n".join(f"{i+1}. {a}" for i, a in enumerate(recs)) or "1. Review the employee's recent activity logs and confirm if the action was authorized."

    if lang == "tanglish":
        return (
            f"### Risk Summary ({score}/100 · {level})\n"
            f"- **Employee:** {emp} | **Category:** {cat} | **Resource:** {res} | **IP:** {ip}\n\n"
            f"**Enna nadanthuchu & Yen intha score?**\n"
            + ("\n".join(f"- {e}" for e in exps) if exps else "- Normal baseline activity.")
            + f"\n\n**Score Breakdown:**\n{factor_lines}\n\n"
            f"**Admin-kaana Fix Steps (Eppadi sari panrathu):**\n{rec_lines}"
        )
    return (
        f"### Risk Summary ({score}/100 · {level})\n"
        f"- **Employee:** {emp} | **Category:** {cat} | **Resource:** {res} | **IP:** {ip}\n\n"
        f"**Why this score was assigned:**\n"
        + ("\n".join(f"- {e}" for e in exps) if exps else "- Activity matches normal baseline.")
        + f"\n\n**Contributing Factors:**\n{factor_lines}\n\n"
        f"**How Admin Should Fix It:**\n{rec_lines}"
    )


@app.route("/risk-explain/<assessment_id>")
@login_required("admin")
def risk_explain_page(assessment_id):
    """Separate ChatGPT-style Explainable AI page with persistent chat history."""
    ra = db["risk_assessments"].find_one({"assessment_id": assessment_id})
    if not ra:
        return redirect(url_for("dashboard"))
    return render_template("xai_chat.html", assessment_id=assessment_id, user=g.user)


@app.route("/api/xai-chats", methods=["GET"])
@login_required("admin")
def api_xai_chats_list():
    """List saved XAI chat sessions for the history sidebar."""
    chats = db["xai_chats"].find(sort=("updated_at", -1), limit=50)
    out = [
        {
            "chat_id": c.get("chat_id"),
            "assessment_id": c.get("assessment_id"),
            "title": c.get("title", "Risk Explanation"),
            "employee_name": c.get("employee_name", ""),
            "risk_score": c.get("risk_score", 0),
            "risk_level": c.get("risk_level", "Low"),
            "message_count": len(c.get("messages") or []),
            "updated_at": c.get("updated_at", ""),
        }
        for c in chats
    ]
    return jsonify(chats=out)


@app.route("/api/xai-chats/<chat_id>", methods=["GET"])
@login_required("admin")
def api_xai_chat_detail(chat_id):
    """Fetch a saved chat session along with its risk assessment and related context."""
    chat = db["xai_chats"].find_one({"chat_id": chat_id})
    if not chat:
        return jsonify(error="chat not found"), 404
    ra = db["risk_assessments"].find_one({"assessment_id": chat.get("assessment_id")})
    emp_id = (ra or {}).get("employee_id", "")
    related_logs = db["cloud_activity_logs"].find({"employee_id": emp_id}, sort=("created_at", -1), limit=10) if emp_id else []
    related_alerts = [
        a for a in db["threat_alerts"].find(sort=("created_at", -1), limit=30)
        if a.get("userId") == emp_id or a.get("alert_id") == (ra or {}).get("alert_id")
    ][:5] if ra else []
    return jsonify(chat=chat, assessment=ra, related_logs=related_logs, related_alerts=related_alerts)


@app.route("/api/xai-chats/<chat_id>", methods=["DELETE"])
@login_required("admin")
def api_xai_chat_delete(chat_id):
    """Delete a saved XAI chat session."""
    db["xai_chats"].delete_many({"chat_id": chat_id})
    return jsonify(ok=True)


@app.route("/api/risk-assessments/<assessment_id>", methods=["DELETE"])
@login_required("admin")
def api_delete_risk_assessment(assessment_id):
    db["risk_assessments"].delete_many({"assessment_id": assessment_id})
    db["xai_chats"].delete_many({"assessment_id": assessment_id})
    return jsonify(ok=True)


@app.route("/api/risk-assessments/<assessment_id>/chat", methods=["POST"])
@login_required("admin")
def api_risk_assessment_chat(assessment_id):
    """Interactive ChatGPT-style Explainable AI Q&A powered by NLP + Google Gemini LLM, persisted in xai_chats."""
    ra = db["risk_assessments"].find_one({"assessment_id": assessment_id})
    if not ra:
        return jsonify(error="risk assessment not found"), 404

    body = request.get_json(force=True) or {}
    message = str(body.get("message", "")).strip() or "Explain this risk assessment and tell me how to fix it step by step."
    history = body.get("history") if isinstance(body.get("history"), list) else []
    chat_id = str(body.get("chat_id", "")).strip()
    is_auto_init = bool(body.get("auto_init", False))
    selected_lang = str(body.get("language", "english")).strip().lower()
    if selected_lang not in ("english", "tanglish"):
        selected_lang = "english"

    nlp = _nlp_analyze_query(message, selected_lang)
    lang = nlp["language"]
    intent = nlp["intent"]

    # Resolve or create persistent chat session
    chat_doc = db["xai_chats"].find_one({"chat_id": chat_id}) if (chat_id and chat_id != "new") else None
    if not chat_doc and not chat_id:
        existing = [c for c in db["xai_chats"].find({"assessment_id": assessment_id}, sort=("updated_at", -1), limit=1)]
        chat_doc = existing[0] if existing else None
    if not chat_doc:
        chat_id = f"CHAT-{uuid.uuid4().hex[:10].upper()}"
        now_s = now_dt().strftime("%Y-%m-%d %H:%M:%S")
        chat_doc = {
            "chat_id": chat_id,
            "assessment_id": assessment_id,
            "title": f"{ra.get('threat_category', 'Risk')} · {ra.get('employee_name', ra.get('employee_id', ''))}",
            "employee_id": ra.get("employee_id", ""),
            "employee_name": ra.get("employee_name", ""),
            "threat_category": ra.get("threat_category", ""),
            "risk_score": ra.get("risk_score", 0),
            "risk_level": ra.get("risk_level", "Low"),
            "messages": [],
            "created_at": now_s,
            "updated_at": now_s,
        }
        db["xai_chats"].insert_one(chat_doc)
    else:
        chat_id = chat_doc["chat_id"]
        if not history and chat_doc.get("messages"):
            history = [{"role": m["role"], "text": m["text"]} for m in chat_doc["messages"]]

    def _save_turn(reply_txt, badge_txt):
        ts_now = now_dt().strftime("%Y-%m-%d %H:%M:%S")
        msgs = list(chat_doc.get("messages") or [])
        if not is_auto_init:
            msgs.append({"role": "user", "text": message, "ts": ts_now})
        msgs.append({"role": "assistant", "text": reply_txt, "badge": badge_txt, "ts": ts_now})
        db["xai_chats"].update_one({"chat_id": chat_id}, {"$set": {"messages": msgs, "updated_at": ts_now}})

    api_key = (os.environ.get("GEMINI_API_KEY") or Config.GEMINI_API_KEY or "").strip()
    if not api_key:
        fb = _xai_fallback_reply(ra, message, lang)
        _save_turn(fb, "Rule-based XAI")
        return jsonify(
            ok=True,
            chat_id=chat_id,
            reply=fb,
            powered_by="rule_fallback",
            nlp=nlp,
            gemini_configured=False,
        )

    emp_id = ra.get("employee_id", "")
    related_logs = db["cloud_activity_logs"].find({"employee_id": emp_id}, sort=("created_at", -1), limit=5)
    related_alerts = [
        a for a in db["threat_alerts"].find(sort=("created_at", -1), limit=30)
        if a.get("userId") == emp_id or a.get("alert_id") == ra.get("alert_id")
    ][:5]

    if lang == "tanglish":
        tone_rule = (
            "Speak like a warm, friendly, helpful teammate (like ChatGPT) in natural TANGLISH "
            "(Tamil words in English script mixed with simple English cloud security terms, e.g., "
            "'Hey! Vanga, ithu enna aachu nu simple-aa paakalam...'). Avoid robotic jargon; keep it super easy to understand."
        )
    else:
        tone_rule = (
            "Speak like a warm, friendly, helpful security teammate (like ChatGPT) in clear, conversational English. "
            "Explain technical details in plain language so any Admin can understand and act quickly."
        )

    system_prompt = (
        "You are Cloud Guardian AI, an interactive, friendly Explainable AI (XAI) assistant for the Cloud Security Admin.\n"
        f"{tone_rule}\n"
        f"Detected NLP Intent: {intent} | Preferred Language: {lang}\n"
        "Conversation Guidelines:\n"
        "1. Base every fact strictly on the assessment record, contributing factors, related logs, and alerts below. Never invent IDs, IPs, or events.\n"
        "2. Directly answer the Admin's question in a friendly ChatGPT style, using short paragraphs, **bold** highlights, and numbered steps when explaining how to fix.\n"
        "3. When explaining an issue for the first time or when asked how to fix, clearly cover: (a) What happened & why it got this score, (b) Step-by-step fix/containment actions for the Admin.\n"
        "4. End with one short, helpful follow-up question offering next help (e.g., checking logs, deciding whether to deactivate the account, or explaining a specific factor).\n\n"
        f"ASSESSMENT RECORD:\n{json.dumps({k: v for k, v in ra.items() if k != '_id'}, default=str)}\n\n"
        f"RECENT RELATED LOGS:\n{json.dumps([{k: v for k, v in l.items() if k != '_id'} for l in related_logs], default=str)}\n\n"
        f"RELATED THREAT ALERTS:\n{json.dumps([{k: v for k, v in a.items() if k != '_id'} for a in related_alerts], default=str)}"
    )

    contents = []
    for turn in history[-10:]:
        role = "model" if turn.get("role") == "assistant" else "user"
        txt = str(turn.get("text", "")).strip()
        if txt:
            contents.append({"role": role, "parts": [{"text": txt}]})
    contents.append({"role": "user", "parts": [{"text": message}]})

    primary_model = (os.environ.get("GEMINI_MODEL") or Config.GEMINI_MODEL or "gemini-2.5-flash").strip()
    candidates = []
    for m in (primary_model, "gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-2.5-pro", "gemini-2.0-flash"):
        if m and m not in candidates:
            candidates.append(m)

    try:
        # pyrefly: ignore[missing-import]
        import httpx
        last_err = ""
        for model_name in candidates:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={api_key}"
            gen_cfg = {"temperature": 0.5, "maxOutputTokens": 900}
            if "flash" in model_name and "2.5" in model_name:
                gen_cfg["thinkingConfig"] = {"thinkingBudget": 0}
            resp = httpx.post(
                url,
                json={
                    "system_instruction": {"parts": [{"text": system_prompt}]},
                    "contents": contents,
                    "generationConfig": gen_cfg,
                },
                timeout=20.0,
            )
            if resp.status_code == 200:
                data = resp.json()
                parts = data.get("candidates", [{}])[0].get("content", {}).get("parts", [])
                reply_text = "\n".join(p.get("text", "") for p in parts if p.get("text")).strip()
                if reply_text:
                    badge_txt = f"{model_name} · {'Tanglish' if lang == 'tanglish' else 'English'} · {intent}"
                    _save_turn(reply_text, badge_txt)
                    return jsonify(
                        ok=True,
                        chat_id=chat_id,
                        reply=reply_text,
                        powered_by="gemini",
                        model=model_name,
                        nlp=nlp,
                        gemini_configured=True,
                    )
            last_err = f"HTTP {resp.status_code}: {resp.text[:200]}"
            if resp.status_code not in (404, 429, 500, 503):
                break
        fb = _xai_fallback_reply(ra, message, lang) + f"\n\n*(Gemini fallback: {last_err})*"
        _save_turn(fb, "Rule-based XAI")
        return jsonify(
            ok=True,
            chat_id=chat_id,
            reply=fb,
            powered_by="rule_fallback",
            nlp=nlp,
            gemini_configured=True,
        )
    except Exception as exc:
        fb = _xai_fallback_reply(ra, message, lang) + f"\n\n*(Gemini request failed: {exc})*"
        _save_turn(fb, "Rule-based XAI")
        return jsonify(
            ok=True,
            chat_id=chat_id,
            reply=fb,
            powered_by="rule_fallback",
            nlp=nlp,
            gemini_configured=True,
        )


@app.route("/api/risk-assessments/assess", methods=["POST"])
@login_required("admin")
def api_assess_risk_manual():
    body = request.get_json(force=True)
    if not isinstance(body, dict):
        return jsonify(error="JSON object required"), 400
    ev = body.get("event") if isinstance(body.get("event"), dict) else body
    ctx = body.get("context") if isinstance(body.get("context"), dict) else {}
    try:
        saved = assess_and_save_risk(ev, ctx)
    except ValueError as err:
        return jsonify(error=str(err)), 400
    return jsonify(ok=True, assessment=saved)


@app.route("/api/misconfig")
@login_required("admin")
def api_misconfig():
    f = db["findings"].find()
    ev = db["events"].find()
    svc_counts = {}
    for e in ev:
        s = str(e.get("service", "")).lower()
        svc_counts[s] = svc_counts.get(s, 0) + 1
    for item in f:
        fid = item["finding_id"]
        if fid.startswith("S3-"):
            item["related_events"] = svc_counts.get("s3", 0)
        elif fid.startswith("IAM-"):
            item["related_events"] = svc_counts.get("iam", 0)
        elif fid.startswith("RDS-"):
            item["related_events"] = svc_counts.get("rds", 0)
        elif fid.startswith("SG-"):
            item["related_events"] = svc_counts.get("ec2", 0)
        else:
            item["related_events"] = len(ev)
    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    f.sort(key=lambda x: (x["status"] != "open", order[x["severity"]]))
    return jsonify(findings=f, posture_score=misconfig.posture_score(f))


@app.route("/api/misconfig/<finding_id>/fix", methods=["POST"])
@login_required("admin")
def api_fix_misconfig(finding_id):
    f = db["findings"].find_one({"finding_id": finding_id})
    if not f or f["status"] != "open":
        return jsonify(error="open finding not found"), 404
    if not f.get("auto_fixable"):
        return jsonify(error="this finding requires manual remediation"), 400
    cfg = current_config()
    if not misconfig.apply_fix(cfg, finding_id):
        return jsonify(error="unable to apply automatic fix"), 400
    save_config(cfg)
    db["findings"].update_one({"finding_id": finding_id}, {"$set": {"status": "fixed"}})
    _sync_misconfig_alerts(db["findings"].find())
    record_cloud_log(
        "CLOUD_ACTIVITY", "SUCCESS",
        employee_id=g.user["sub"], employee_name=g.user.get("name", g.user["sub"]),
        resource=f["resource"],
        details=f"Applied Cloud Configuration fix for {finding_id} ({f['title']}) - SUCCESS",
    )
    updated = db["findings"].find()
    return jsonify(ok=True, posture_score=misconfig.posture_score(updated), findings=updated)


@app.route("/api/metrics")
@login_required("admin")
def api_metrics():
    return jsonify(engine.metrics)


@app.route("/api/events/recent")
@login_required("admin")
def api_recent_events():
    limit = int(request.args.get("limit", 20))
    return jsonify(db["events"].find(sort=("timestamp", -1), limit=limit))


@app.route("/api/realtime/event", methods=["POST"])
@login_required("analyst")
def api_realtime_single_event():
    """Validate, ML-score, and apply login-time behaviour rules for a single real-time event."""
    b = request.get_json(force=True)
    if not isinstance(b, dict):
        return jsonify(error="JSON object required"), 400
    user = str(b.get("user", "")).strip()
    source_ip = str(b.get("source_ip", "")).strip()
    ts_raw = str(b.get("timestamp", "")).strip() or now_dt().isoformat(timespec="seconds")
    if not user:
        return jsonify(error="user is required"), 400
    try:
        ipaddress.ip_address(source_ip)
    except ValueError:
        return jsonify(error="invalid source_ip"), 400
    try:
        dt = datetime.fromisoformat(ts_raw.replace("Z", "+00:00").split("+")[0])
        ts_iso = dt.isoformat(timespec="seconds")
    except ValueError:
        return jsonify(error="invalid timestamp"), 400

    action = str(b.get("action", "")).strip()
    service = str(b.get("service", "")).strip()
    country = str(b.get("country", "IN")).strip() or "IN"
    status = str(b.get("status", "success")).strip().lower()
    if not action or not service or status not in ("success", "failure"):
        return jsonify(error="service, action, and valid status (success/failure) are required"), 400

    if action == "ConsoleLogin" and db["behaviour_logs"].find_one({"user": user, "timestamp": ts_iso}):
        return jsonify(error="duplicate login event for user and timestamp"), 409

    ev_id = f"RT-{uuid.uuid4().hex[:10].upper()}"
    ev = {
        "event_id": ev_id,
        "timestamp": ts_iso,
        "user": user,
        "source_ip": source_ip,
        "country": country,
        "service": service,
        "action": action,
        "status": status,
        "bytes_out": int(b.get("bytes_out", 0)),
        "mfa_used": str(b.get("mfa_used", True)).strip().lower() in ("true", "1", "yes") if isinstance(b.get("mfa_used"), str) else bool(b.get("mfa_used", True)),
        "label": "unknown",
        "attack_type": "unknown",
    }
    scored = record_realtime_events([ev])[0]

    if action == "ConsoleLogin":
        beh_doc = {
            "event_id": ev_id,
            "timestamp": ts_iso,
            "user": user,
            "source_ip": source_ip,
            "status": status,
        }
        db["behaviour_logs"].insert_one(beh_doc)
        user_logs = db["behaviour_logs"].find({"user": user})
        _, per_ev = behaviour.evaluate_user_logins(user_logs)
        beh = per_ev.get(ev_id, {"status": "learning", "progress": "0/7", "window": None, "deviation_minutes": 0, "severity": "low", "reason": "Learning"})
        boost = behaviour.risk_boost(beh)
        if boost > 0:
            new_score = min(100.0, round(float(scored["risk_score"]) + boost, 1))
            new_lvl = "critical" if new_score >= Config.RISK_CRITICAL else ("high" if new_score >= Config.RISK_HIGH else ("medium" if new_score >= Config.RISK_MEDIUM else "low"))
            reasons = list(scored.get("reasons", []))
            reasons.insert(0, {"feature": "login_window", "text": "Login time outside learned window", "impact": round(boost / 100.0, 3)})
            scored["risk_score"] = new_score
            scored["risk_level"] = new_lvl
            scored["reasons"] = reasons
            if beh["status"] in ("unusual", "suspicious"):
                scored["is_alert"] = 1
            db["events"].update_one({"event_id": ev_id}, {"$set": {
                "risk_score": new_score, "risk_level": new_lvl, "reasons": reasons, "is_alert": scored["is_alert"]
            }})
    else:
        beh = {"status": "skipped", "progress": None, "window": None, "deviation_minutes": 0, "severity": "low", "reason": "Non-login event (behaviour check skipped)"}

    mis_hits = _correlate_misconfig_context(ev)
    if mis_hits:
        new_score = min(100.0, round(float(scored["risk_score"]) + 10, 1))
        new_lvl = "critical" if new_score >= Config.RISK_CRITICAL else ("high" if new_score >= Config.RISK_HIGH else ("medium" if new_score >= Config.RISK_MEDIUM else "low"))
        reasons = list(scored.get("reasons", []))
        reasons.append({"feature": "cloud_misconfig", "text": f"Related open cloud misconfiguration: {mis_hits[0]}", "impact": 0.1})
        scored["risk_score"] = new_score
        scored["risk_level"] = new_lvl
        scored["reasons"] = reasons
        db["events"].update_one({"event_id": ev_id}, {"$set": {"risk_score": new_score, "risk_level": new_lvl, "reasons": reasons}})

    return jsonify(
        event_id=ev_id,
        risk_score=scored["risk_score"],
        risk_level=scored["risk_level"],
        behaviour=beh,
        saved=True,
        event=scored,
    )


@app.route("/api/behaviour", methods=["GET"])
@login_required("analyst")
def api_behaviour_list():
    """Return per-user 7-day login-time learning profiles and time-sorted login events."""
    all_logs = db["behaviour_logs"].find()
    by_user = {}
    for x in all_logs:
        by_user.setdefault(x["user"], []).append(x)
    profiles = []
    all_ev = []
    for uname, ulogs in sorted(by_user.items()):
        prof, res = behaviour.evaluate_user_logins(ulogs)
        profiles.append(prof)
        for x in ulogs:
            k = x.get("event_id") or f"{uname}:{x['timestamp']}"
            ev_copy = {kk: vv for kk, vv in x.items() if kk != "_id"}
            ev_copy["behaviour"] = res.get(k, {})
            all_ev.append(ev_copy)
    all_ev.sort(key=lambda r: str(r.get("timestamp", "")), reverse=True)
    return jsonify(profiles=profiles, events=all_ev)


@app.route("/api/behaviour/seed-week", methods=["POST"])
@login_required("analyst")
def api_behaviour_seed_week():
    b = request.get_json(force=True)
    user = str(b.get("user", "")).strip()
    if not user:
        return jsonify(error="user is required"), 400
    candidates = behaviour.build_seed_week(user)
    inserted = []
    for ev in candidates:
        if db["behaviour_logs"].find_one({"user": user, "timestamp": ev["timestamp"]}):
            continue
        ev_id = f"RT-{uuid.uuid4().hex[:10].upper()}"
        ev["event_id"] = ev_id
        db["behaviour_logs"].insert_one({
            "event_id": ev_id, "timestamp": ev["timestamp"], "user": user,
            "source_ip": ev["source_ip"], "status": "success",
        })
        inserted.append(ev)
    if inserted:
        record_realtime_events(inserted)
    prof, _ = behaviour.evaluate_user_logins(db["behaviour_logs"].find({"user": user}))
    return jsonify(ok=True, seeded=len(inserted), profile=prof)


@app.route("/api/behaviour/reset", methods=["POST"])
@login_required("admin")
def api_behaviour_reset():
    b = request.get_json(force=True)
    user = str(b.get("user", "")).strip()
    if not user:
        return jsonify(error="user is required"), 400
    db["behaviour_logs"].delete_many({"user": user})
    return jsonify(ok=True, user=user)


@app.route("/api/events/realtime", methods=["POST"])
@login_required("admin")
def api_realtime_event():
    payload = request.get_json(force=True)
    items = payload if isinstance(payload, list) else [payload]
    required = {"user", "source_ip", "country", "service", "action", "status", "bytes_out", "mfa_used"}
    if not items or any(not isinstance(e, dict) or not required <= set(e) for e in items):
        return jsonify(error=f"expected event object(s) with keys {sorted(required)}"), 400
    scored_new = record_realtime_events(items)
    return jsonify(ok=True, analyzed=len(scored_new), alerts=sum(e["is_alert"] for e in scored_new), events=scored_new)


@app.route("/api/download/alerts")
@login_required("admin")
def api_download_alerts():
    q_str = request.args.get("q", "").strip().lower()
    sev = request.args.get("severity", "").strip().upper()
    st_flt = request.args.get("status", "").strip().upper()

    alerts = db["threat_alerts"].find(sort=("created_at", -1))
    if sev:
        alerts = [a for a in alerts if (a.get("severity") or "").upper() == sev]
    if st_flt == "ACTIVE_ONLY":
        alerts = [a for a in alerts if (a.get("status") or "").upper() != "RESOLVED"]
    elif st_flt:
        alerts = [a for a in alerts if (a.get("status") or "").upper() == st_flt]
    if q_str:
        alerts = [
            a for a in alerts
            if q_str in (a.get("employeeName", "") + " " + a.get("userId", "") + " " + a.get("threatType", "") + " " + a.get("ipAddress", "") + " " + a.get("description", "")).lower()
        ]
    cols = ["Alert ID", "Threat Type", "Employee Name", "Employee ID", "IP Address", "Severity", "Status", "Detected At", "Description"]
    rows = [[
        a.get("alert_id", ""), a.get("threatType", ""), a.get("employeeName", ""),
        a.get("userId", ""), a.get("ipAddress", ""), a.get("severity", ""),
        a.get("status", ""), a.get("detectedAt", ""), a.get("description", ""),
    ] for a in alerts]
    return _excel_response(rows, cols, "Threat Alerts", "cloud_guardian_alerts.xlsx",
                           "Threat Alerts Report", "Threat Alerts", request.full_path.rstrip("?"))


@app.route("/api/download/report")
@login_required("admin")
def api_download_report():
    ev = db["events"].find()
    alerts = sorted([e for e in ev if e["is_alert"]], key=lambda e: -e["risk_score"])
    findings = db["findings"].find()
    report = {
        "generated_at": datetime.utcnow().isoformat(timespec="seconds"),
        "generated_by": g.user["sub"],
        "role": g.user["role"],
        "total_events": len(ev),
        "total_alerts": len(alerts),
        "posture_score": misconfig.posture_score(findings),
        "alerts": alerts,
        "user_behaviour": behaviour_profiles(ev),
        "misconfigurations": findings,
    }
    return Response(json.dumps(report, indent=2, default=str), mimetype="application/json",
                    headers={"Content-Disposition": "attachment; filename=cloud_guardian_report.json"})


@app.route("/api/ingest", methods=["POST"])
@login_required("admin")
def api_ingest():
    required = {"timestamp", "user", "source_ip", "country", "service", "action", "status", "bytes_out", "mfa_used"}
    if "file" in request.files:
        f = request.files["file"]
        df = pd.read_csv(io.BytesIO(f.read()))
        if not required <= set(df.columns):
            return jsonify(error=f"CSV missing required columns: {sorted(required - set(df.columns))}"), 400
        df["bytes_out"] = df["bytes_out"].astype(int)
        df["mfa_used"] = df["mfa_used"].apply(
            lambda v: str(v).strip().lower() in ("true", "1", "yes") if isinstance(v, str) else bool(v)
        )
        logs = df.to_dict("records")
    else:
        logs = request.get_json(force=True)
        if not isinstance(logs, list) or not logs or any(not required <= set(e) for e in logs):
            return jsonify(error=f"expected a non-empty JSON list of events with keys {sorted(required)}"), 400
    for i, e in enumerate(logs):
        e.setdefault("label", "unknown")
        e.setdefault("attack_type", "unknown")
        e.setdefault("event_id", f"UP-{i:06d}")
    scored = run_analysis(logs)
    engine.evaluate_dataset(logs)
    fname = request.files["file"].filename if "file" in request.files else "uploaded_logs.json"
    record_cloud_log(
        "FILE_UPLOAD", "SUCCESS",
        employee_id=g.user["sub"], employee_name=g.user.get("name", g.user["sub"]),
        resource=fname, details=f"Uploaded and analysed {len(scored)} log events ({fname}) - SUCCESS",
    )
    return jsonify(ok=True, events=len(scored), alerts=sum(e["is_alert"] for e in scored))


@app.route("/api/reanalyze", methods=["POST"])
@login_required("admin")
def api_reanalyze():
    logs = load_sample_dataset()
    scored = run_analysis(logs)
    m = engine.evaluate_dataset(logs)
    return jsonify(ok=True, events=len(scored), alerts=sum(e["is_alert"] for e in scored), metrics=m)


@app.before_request
def _ensure_vercel_ready():
    """On Vercel cold start with an empty DB, seed default admin and initial dataset once."""
    if not os.environ.get("VERCEL") or getattr(app, "_vercel_checked", False):
        return
    app._vercel_checked = True
    try:
        if db["admins"].count() == 0 or db["events"].count() == 0:
            bootstrap()
    except Exception:
        pass


# ------------------------------------------------------------------ Autonomous AI Security Agent APIs
@app.route("/agent/approval/<decision>")
def agent_email_decision(decision):
    if decision not in ("confirm", "reject"):
        return render_template("stepup_otp.html", cid="", blocked=True, title="Invalid Agent Action", error="Unsupported approval decision."), 400
    rid = request.args.get("rid", "").strip()
    token = request.args.get("token", "").strip()
    claims = decode_jwt(_extract_token(prefer_admin=True))
    actor = claims["sub"] if (claims and claims.get("role") == "admin") else "email_admin_token"

    if decision == "reject":
        ok, message, code, inc = security_agent.handle_approval_decision(
            db, rid, "reject", raw_token=token, actor=actor, require_token=True,
        )
        if not ok:
            return render_template("stepup_otp.html", cid="", blocked=True, title="Approval Verification Failed", error=message), code
        return render_template(
            "stepup_otp.html", cid="", blocked=True,
            title="Remediation Rejected",
            subtitle=f"Incident {(inc or {}).get('incident_id', '')}",
            msg=message,
        ), 200

    ok, message, code, inc = security_agent.begin_email_confirm_otp(db, rid, token, actor=actor)
    if not ok:
        return render_template("stepup_otp.html", cid="", blocked=True, title="Approval Verification Failed", error=message), code
    csrf_tok = secrets.token_urlsafe(24)
    resp = Response(render_template(
        "stepup_otp.html",
        cid="", rid=rid, csrf_token=csrf_tok, blocked=False,
        form_action=url_for("agent_approval_verify_otp"),
        title="Admin OTP Verification",
        subtitle=f"Incident {(inc or {}).get('incident_id', '')} — Enter the 6-digit OTP sent to your email.",
        msg=message,
    ), status=200)
    resp.set_cookie("cg_agent_csrf", csrf_tok, httponly=True, samesite="Lax", max_age=600)
    return resp


@app.route("/agent/approval/verify-otp", methods=["POST"])
def agent_approval_verify_otp():
    rid = request.form.get("rid", "").strip()
    otp = request.form.get("otp", "").strip()
    csrf_form = request.form.get("csrf_token", "").strip()
    csrf_cookie = request.cookies.get("cg_agent_csrf", "").strip()
    if not csrf_form or not csrf_cookie or not hmac.compare_digest(csrf_form, csrf_cookie):
        return render_template("stepup_otp.html", cid="", blocked=True, title="Verification Failed", error="Invalid CSRF security token."), 403
    ok, message, code, inc = security_agent.complete_email_confirm_otp(db, rid, otp)
    if not ok:
        blocked = code in (403, 400) and ("expired" in message.lower() or "maximum" in message.lower() or "invalid or already" in message.lower())
        return render_template(
            "stepup_otp.html", cid="", rid=rid, csrf_token=csrf_cookie, blocked=blocked,
            form_action=url_for("agent_approval_verify_otp"),
            title="Admin OTP Verification",
            error=message,
        ), code
    if inc:
        emp = security_agent._find_target_employee(db, inc.get("employee_id") or inc.get("affected_target_id"))
        if emp:
            _clear_fail_attempts(f"login:{emp.get('username', '')}")
            _clear_fail_attempts(f"login:{emp.get('email', '')}")
    resp = Response(render_template(
        "stepup_otp.html", cid="", blocked=True,
        title="Success \u2013 Issue Resolved",
        subtitle=f"Incident {(inc or {}).get('incident_id', '')}",
        msg=message,
    ), status=200)
    resp.delete_cookie("cg_agent_csrf")
    resp.delete_cookie("cg_frozen_user")
    return resp


@app.route("/api/agent/dashboard")
@login_required("admin")
def api_agent_dashboard():
    st_flt = request.args.get("status", "").strip().upper()
    sev_flt = request.args.get("severity", "").strip().upper()
    q_str = request.args.get("q", "").strip().lower()

    all_inc_raw = [{k: v for k, v in i.items() if k != "_id"} for i in db["security_incidents"].find(sort=("created_at", -1), limit=100)]
    plans_by_inc = {p["incident_id"]: {k: v for k, v in p.items() if k != "_id"} for p in db["remediation_plans"].find()}
    reqs_by_inc = {r["incident_id"]: {k: v for k, v in r.items() if k != "_id" and k != "token_hash"} for r in db["approval_requests"].find()}
    all_inc = [i for i in all_inc_raw if i.get("incident_id") in plans_by_inc or i.get("incident_id") in reqs_by_inc]
    execs_by_inc = {e["incident_id"]: {k: v for k, v in e.items() if k != "_id"} for e in db["remediation_execution_logs"].find()}
    vers_by_inc = {v["incident_id"]: {k: val for k, val in v.items() if k != "_id"} for v in db["recovery_verification"].find()}

    summary = {
        "total": len(all_inc),
        "active": sum(1 for i in all_inc if i.get("status") in ("DETECTED", "ANALYZING", "PENDING_APPROVAL", "APPROVED", "EXECUTING", "VERIFYING")),
        "pending_approval": sum(1 for i in all_inc if i.get("status") == "PENDING_APPROVAL"),
        "resolved": sum(1 for i in all_inc if i.get("status") == "RESOLVED"),
        "failed": sum(1 for i in all_inc if i.get("status") in ("EXECUTION_FAILED", "RECOVERY_FAILED")),
        "rejected": sum(1 for i in all_inc if i.get("status") == "REJECTED"),
    }

    filtered = all_inc
    if st_flt:
        filtered = [i for i in filtered if (i.get("status") or "").upper() == st_flt]
    if sev_flt:
        filtered = [i for i in filtered if (i.get("severity") or "").upper() == sev_flt]
    if q_str:
        filtered = [i for i in filtered if q_str in (i.get("incident_id", "") + " " + i.get("affected_target", "") + " " + i.get("incident_type", "") + " " + i.get("details", "")).lower()]

    enriched = []
    for i in filtered:
        iid = i["incident_id"]
        item = dict(i)
        item["plan"] = plans_by_inc.get(iid)
        item["approval"] = reqs_by_inc.get(iid)
        item["execution"] = execs_by_inc.get(iid)
        item["verification"] = vers_by_inc.get(iid)
        enriched.append(item)

    audits = [{k: v for k, v in a.items() if k != "_id"} for a in db["security_audit_logs"].find(sort=("created_at", -1), limit=50)]
    return jsonify(agent_status="ACTIVE", summary=summary, incidents=enriched, audit_logs=audits)


@app.route("/api/agent/analyze", methods=["POST"])
@login_required("admin")
def api_agent_analyze():
    body = request.get_json(force=True)
    inc = security_agent.process_security_event(db, body, url_builder=_agent_url_builder)
    return jsonify(ok=True, incident={k: v for k, v in inc.items() if k != "_id"})


@app.route("/api/agent/approve/<request_id>", methods=["POST"])
@login_required("admin")
def api_agent_approve(request_id):
    ok, msg, code, inc = security_agent.handle_approval_decision(
        db, request_id, "confirm", actor=g.user["sub"], require_token=False,
    )
    if ok and inc:
        emp = security_agent._find_target_employee(db, inc.get("employee_id") or inc.get("affected_target_id"))
        if emp:
            _clear_fail_attempts(f"login:{emp.get('username', '')}")
            _clear_fail_attempts(f"login:{emp.get('email', '')}")
    return jsonify(ok=ok, message=msg, incident={k: v for k, v in inc.items() if k != "_id"} if inc else None), code


@app.route("/api/agent/manual-fix/<incident_id>", methods=["POST"])
@login_required("admin")
def api_agent_manual_fix(incident_id):
    inc = db["security_incidents"].find_one({"incident_id": incident_id})
    if not inc:
        return jsonify(ok=False, message="Incident not found"), 404
    db["approval_requests"].update_one(
        {"incident_id": incident_id},
        {"$set": {"used": True, "status": "APPROVED", "decision_by": f"manual:{g.user['sub']}", "decision_at": now_dt().strftime("%Y-%m-%d %H:%M:%S")}},
    )
    updated = security_agent.execute_and_verify(db, incident_id, actor=f"manual:{g.user['sub']}")
    if updated:
        emp = security_agent._find_target_employee(db, updated.get("employee_id") or updated.get("affected_target_id"))
        if emp:
            _clear_fail_attempts(f"login:{emp.get('username', '')}")
            _clear_fail_attempts(f"login:{emp.get('email', '')}")
    ok = bool(updated and updated.get("status") == "RESOLVED")
    return jsonify(ok=ok, message="Manual fix applied and verified." if ok else "Manual fix completed with issues.", incident={k: v for k, v in updated.items() if k != "_id"} if updated else None)


@app.route("/api/agent/reject/<request_id>", methods=["POST"])
@login_required("admin")
def api_agent_reject(request_id):
    ok, msg, code, inc = security_agent.handle_approval_decision(
        db, request_id, "reject", actor=g.user["sub"], require_token=False,
    )
    return jsonify(ok=ok, message=msg, incident={k: v for k, v in inc.items() if k != "_id"} if inc else None), code


@app.route("/api/agent/incidents/<incident_id>")
@login_required("admin")
def api_agent_incident_detail(incident_id):
    inc = db["security_incidents"].find_one({"incident_id": incident_id})
    if not inc:
        return jsonify(error="incident not found"), 404
    return jsonify(
        incident={k: v for k, v in inc.items() if k != "_id"},
        plan=db["remediation_plans"].find_one({"incident_id": incident_id}),
        approval=db["approval_requests"].find_one({"incident_id": incident_id}),
        executions=db["remediation_execution_logs"].find({"incident_id": incident_id}),
        verifications=db["recovery_verification"].find({"incident_id": incident_id}),
        audit_logs=db["security_audit_logs"].find({"incident_id": incident_id}, sort=("created_at", -1)),
    )


if __name__ == "__main__":
    bootstrap()
    print(f"* Database backend: {DB_BACKEND}")
    print("* Admin Login: /admin/login (admin / Admin@123)")
    print("* Employee Login: /login")
    socketio.run(app, debug=False, host="127.0.0.1", port=5000, allow_unsafe_werkzeug=True)
