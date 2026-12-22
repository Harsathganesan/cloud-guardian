"""Centralized Risk Scoring & Explainable AI (XAI) Engine.

Combines transparent weighted rule factors with genuine ML SHAP feature
contributions (when available from ml/engine.py) to compute a 0-100 risk score,
risk level (Low/Medium/High/Critical), factual explanation, and recommended actions.
"""
from datetime import datetime, timezone

SENSITIVE_SERVICES = {"iam", "rds"}
SENSITIVE_ACTIONS = {"CreateAccessKey", "AttachUserPolicy", "CreateDBSnapshot", "StopInstances"}

CATEGORY_BASE = {
    "privilege_escalation": 35,
    "data_exfiltration": 32,
    "unauthorized_access": 30,
    "cloud_misconfiguration": 28,
    "brute_force": 25,
    "impossible_travel": 24,
    "suspicious_file_activity": 22,
    "failed_login": 14,
    "odd_hours": 16,
    "abnormal_login_time": 16,
    "anomalous_activity": 18,
    "file_access": 6,
    "file_upload": 8,
    "file_download": 10,
    "login": 0,
    "logout": 0,
    "cloud_activity": 5,
    "normal": 0,
    "none": 0,
}

SEVERITY_BONUS = {"critical": 20, "high": 14, "medium": 7, "low": 0}


def classify_risk(score):
    """Classify 0-100 score into Low (0-24), Medium (25-49), High (50-74), Critical (75-100)."""
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"


def _recommendations(category, factors):
    recs = []
    cat = category.lower()
    if cat in ("unauthorized_access", "suspicious_file_activity", "file_access"):
        recs.extend(["Investigate the employee activity", "Review file and IAM permissions"])
    if cat in ("brute_force", "failed_login", "impossible_travel", "abnormal_login_time", "odd_hours"):
        recs.extend(["Verify login identity with the employee", "Enforce MFA and review active sessions"])
    if cat in ("privilege_escalation",):
        recs.extend(["Review and revert newly created access keys or policies", "Temporarily suspend compromised identity"])
    if cat in ("data_exfiltration", "file_download"):
        recs.extend(["Review accessed objects and restrict bulk S3 downloads", "Verify business justification for data transfer"])
    if cat in ("cloud_misconfiguration",):
        recs.extend(["Apply the recommended cloud configuration fix", "Re-scan cloud posture to verify remediation"])
    if any(f["factor"] == "behaviour_deviation" for f in factors):
        recs.append("Compare activity against the employee's historical behaviour baseline")
    if not recs:
        recs.append("No immediate action required; continue standard monitoring")
    recs.append("Examine related activity logs and threat alerts")
    # Deduplicate preserving order
    return list(dict.fromkeys(recs))


def calculate_risk(event, context=None, weights=None):
    """Calculate factual 0-100 risk score, level, contributing factors, and explanation.

    event: dict with event_id, user/employee_id, service, action, status, timestamp, source_ip, bytes_out, etc.
    context: optional dict with:
      - category: str (e.g. 'unauthorized_access', 'privilege_escalation', 'normal')
      - severity: str ('critical'|'high'|'medium'|'low')
      - failed_login_count: int
      - file_access_count_today: int
      - repeated_suspicious_count: int
      - behaviour_deviation: bool
      - misconfig_title: str or None
      - shap_reasons: list[dict] from ml/engine.py
      - alert_id: str
      - is_simulated: bool
    """
    if not isinstance(event, dict):
        raise ValueError("event must be a dictionary")
    emp_id = str(event.get("employee_id") or event.get("user") or "").strip()
    event_id = str(event.get("event_id") or event.get("log_id") or "").strip()
    if not emp_id or not event_id:
        raise ValueError("event_id and employee_id/user are required")

    ctx = context or {}
    w = weights or {}
    factors = []

    raw_cat = str(ctx.get("category") or event.get("predicted_type") or event.get("activity_type") or "normal").lower().replace(" ", "_")
    if raw_cat == "none":
        raw_cat = "normal"
    sev = str(ctx.get("severity") or event.get("risk_level") or "low").lower()
    status = str(event.get("status") or "success").lower()

    # 1. Threat category base
    cat_pts = CATEGORY_BASE.get(raw_cat, 10)
    if cat_pts > 0 and status != "success" or raw_cat not in ("login", "logout", "file_access", "file_upload", "file_download", "cloud_activity", "normal"):
        if cat_pts > 0:
            factors.append({
                "factor": "threat_category",
                "label": f"Threat category ({raw_cat.replace('_', ' ')})",
                "points": float(cat_pts),
                "source": "rule",
                "detail": f"Detected category '{raw_cat.replace('_', ' ')}' carries a base weight of {cat_pts}.",
            })

    # 2. Threat severity bonus (only for actual threats/failures)
    if raw_cat not in ("normal", "login", "logout", "cloud_activity") or status in ("failure", "failed", "denied"):
        sev_pts = SEVERITY_BONUS.get(sev, 0)
        if sev_pts > 0:
            factors.append({
                "factor": "threat_severity",
                "label": f"Severity ({sev.upper()})",
                "points": float(sev_pts),
                "source": "rule",
                "detail": f"Classified at {sev.upper()} severity (+{sev_pts}).",
            })

    # 3. Unauthorized access
    if raw_cat == "unauthorized_access" or status == "denied":
        pts = float(w.get("unauthorized", 18))
        if raw_cat != "unauthorized_access":  # avoid double-counting base
            factors.append({
                "factor": "unauthorized_access",
                "label": "Unauthorized access attempt",
                "points": pts,
                "source": "rule",
                "detail": "Access was denied due to insufficient permissions or exceeded attempts.",
            })
        else:
            factors.append({
                "factor": "unauthorized_access",
                "label": "Restricted resource access",
                "points": pts,
                "source": "rule",
                "detail": "Attempted access to a restricted file, route, or admin resource.",
            })

    # 4. Failed login frequency
    fail_cnt = int(ctx.get("failed_login_count", 0))
    if fail_cnt >= 2:
        pts = float(min(15, fail_cnt * 3))
        factors.append({
            "factor": "failed_login_freq",
            "label": f"Repeated failed logins ({fail_cnt} attempts)",
            "points": pts,
            "source": "rule",
            "detail": f"Observed {fail_cnt} recent failed login attempts.",
        })

    # 5. Unusual login / activity time (outside 09:00-17:00)
    ts = str(event.get("timestamp") or f"{event.get('date', '')}T{event.get('time', '')}").strip()
    hr = None
    if "T" in ts or " " in ts:
        tpart = ts.replace("T", " ").split(" ")[-1]
        if ":" in tpart:
            try:
                hr = int(tpart.split(":")[0])
            except ValueError:
                hr = None
    work_start = int(w.get("work_start", 9))
    work_end = int(w.get("work_end", 17))
    if hr is not None and (hr < work_start or hr >= work_end) and raw_cat != "cloud_misconfiguration":
        pts = float(w.get("unusual_time", 12))
        factors.append({
            "factor": "unusual_time",
            "label": f"Activity outside working hours ({hr:02d}:00)",
            "points": pts,
            "source": "rule",
            "detail": f"Event occurred at {hr:02d}:00 outside {work_start:02d}:00–{work_end:02d}:00.",
        })

    # 6. Unusual file access frequency (> 5 files/day)
    file_cnt = int(ctx.get("file_access_count_today", 0))
    if file_cnt > int(w.get("max_daily_files", 5)):
        pts = float(min(15, 8 + (file_cnt - 5) * 2))
        factors.append({
            "factor": "unusual_file_freq",
            "label": f"High daily file access ({file_cnt} files)",
            "points": pts,
            "source": "rule",
            "detail": f"Accessed {file_cnt} files today (above daily limit of {w.get('max_daily_files', 5)}).",
        })

    # 7. Data transfer volume
    bytes_out = int(event.get("bytes_out") or 0)
    if bytes_out >= 1_000_000:
        pts = float(min(18, 10 + (bytes_out // 5_000_000) * 2))
        factors.append({
            "factor": "data_transfer",
            "label": f"Large data transfer ({bytes_out:,} bytes)",
            "points": pts,
            "source": "rule",
            "detail": f"Transferred {bytes_out:,} bytes out, well above normal baseline.",
        })

    # 8. Employee behaviour deviation
    if ctx.get("behaviour_deviation"):
        pts = float(w.get("behaviour_deviation", 15))
        factors.append({
            "factor": "behaviour_deviation",
            "label": "Deviates from employee behaviour baseline",
            "points": pts,
            "source": "rule",
            "detail": "Activity differs from the employee's historical behaviour pattern.",
        })

    # 9. Cloud misconfiguration exposure
    if ctx.get("misconfig_title"):
        pts = float(w.get("cloud_misconfig", 12))
        factors.append({
            "factor": "cloud_misconfig",
            "label": f"Exposed cloud misconfiguration ({ctx['misconfig_title']})",
            "points": pts,
            "source": "rule",
            "detail": f"Resource is impacted by open misconfiguration: {ctx['misconfig_title']}.",
        })

    # 10. Resource sensitivity
    svc = str(event.get("service") or "").lower()
    act = str(event.get("action") or "")
    res = str(event.get("resource") or "")
    if svc in SENSITIVE_SERVICES or act in SENSITIVE_ACTIONS or "File Manager" in res or "admin" in res.lower():
        if raw_cat not in ("login", "logout") or status in ("failure", "failed", "denied"):
            pts = float(w.get("resource_sensitivity", 10))
            factors.append({
                "factor": "resource_sensitivity",
                "label": "Sensitive resource or privileged action",
                "points": pts,
                "source": "rule",
                "detail": f"Involved sensitive resource/action ({res or f'{svc}:{act}'}).",
            })

    # 11. Repeated suspicious activities
    rep_cnt = int(ctx.get("repeated_suspicious_count", 0))
    if rep_cnt >= 2:
        pts = float(min(12, rep_cnt * 3))
        factors.append({
            "factor": "repeated_activity",
            "label": f"Repeated suspicious attempts ({rep_cnt})",
            "points": pts,
            "source": "rule",
            "detail": f"{rep_cnt} related suspicious/failed attempts observed.",
        })

    # Genuine ML SHAP contributions (when available from ml/engine.py)
    shap_reasons = ctx.get("shap_reasons") or event.get("reasons") or []
    shap_notes = []
    for r in shap_reasons[:3]:
        if isinstance(r, dict) and float(r.get("impact", 0)) > 0:
            shap_notes.append(f"ML SHAP factor: {r['text']} (weight +{r['impact']})")

    total_score = min(100.0, round(sum(f["points"] for f in factors), 1))
    risk_level = classify_risk(total_score)

    explanation = [f["detail"] for f in factors] + shap_notes
    if not explanation:
        explanation = ["Normal activity within expected parameters; no elevated risk factors detected."]
    explanation.append(f"Final score {total_score}/100 falls in the {risk_level} risk band.")

    return {
        "event_id": event_id,
        "alert_id": str(ctx.get("alert_id") or ""),
        "employee_id": emp_id,
        "employee_name": str(event.get("employee_name") or emp_id),
        "threat_category": raw_cat.replace("_", " ").title(),
        "source_ip": str(event.get("source_ip") or event.get("ip_address") or "—"),
        "resource": res or (f"{svc}:{act}" if svc or act else "—"),
        "event_timestamp": ts.replace("T", " "),
        "risk_score": total_score,
        "risk_level": risk_level,
        "contributing_factors": factors,
        "shap_notes": shap_notes,
        "explanation": explanation,
        "recommended_actions": _recommendations(raw_cat, factors),
        "is_simulated": bool(ctx.get("is_simulated", False)),
        "status": "RESOLVED" if risk_level == "Low" and raw_cat == "normal" else "OPEN",
        "assessed_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
    }

