"""Comprehensive module, API, and engine tests covering Misconfig, Log Generator, ML Engine, Reports, XAI Chat, and CRUD paths."""
# pyrefly: ignore[missing-import]
import httpx
# pyrefly: ignore[missing-import]
import pytest
import misconfig
from log_generator import generate_logs
from ml.engine import GuardianEngine


@pytest.mark.logic
def test_cov_01_misconfig_all_fix_rules_and_edge_cases():
    """Cover all misconfig.assess() and misconfig.apply_fix() branches."""
    cfg = {
        "cloudtrail_enabled": False,
        "password_policy": {"min_length": 6, "require_symbols": False, "max_age_days": 180},
        "s3_buckets": [
            {"name": "b1", "public_access": True, "encryption": False, "versioning": False, "logging": False},
        ],
        "security_groups": [
            {"id": "sg9", "name": "db-sg", "rules": [{"cidr": "0.0.0.0/0", "port": 3306}]},
        ],
        "iam_users": [
            {"name": "bob", "mfa": False, "is_admin": True, "access_key_age_days": 120},
        ],
        "rds_instances": [
            {"id": "rds1", "publicly_accessible": True, "backup_retention_days": 0},
        ],
    }
    findings = misconfig.assess(cfg)
    fids = {f["finding_id"] for f in findings}
    assert "CT-DISABLED" in fids
    assert "IAM-PWD-POLICY" in fids
    assert "RDS-PUBLIC-rds1" in fids
    assert "RDS-BKP-rds1" in fids

    for fid in (
        "CT-DISABLED", "S3-PUBLIC-b1", "S3-ENC-b1", "S3-VER-b1", "S3-LOG-b1",
        "SG-OPEN-sg9-3306", "IAM-KEY-bob", "IAM-PWD-POLICY", "RDS-PUBLIC-rds1", "RDS-BKP-rds1",
    ):
        assert misconfig.apply_fix(cfg, fid) is True

    assert misconfig.apply_fix(cfg, "UNKNOWN-FINDING") is False
    remaining = {f["finding_id"] for f in misconfig.assess(cfg)}
    assert {"IAM-MFA-bob", "RDS-ENC-rds1"} <= remaining


@pytest.mark.logic
def test_cov_02_log_generator_and_ml_engine_train_score_eval(tmp_path, monkeypatch):
    """Cover log_generator.generate_logs() and GuardianEngine train/score/evaluate."""
    import config as cg_config
    logs = generate_logs(n_events=250, seed=42)
    assert len(logs) >= 250
    assert any(x.get("label") != "normal" for x in logs)

    monkeypatch.setattr(cg_config.Config, "MODEL_DIR", str(tmp_path))
    eng = GuardianEngine(cg_config.Config)
    eng.train(logs)
    assert eng.load() is True
    scored = eng.analyze(logs[:20])
    assert len(scored) == 20
    assert all("risk_score" in s and "reasons" in s for s in scored)
    metrics = eng.evaluate_dataset(logs)
    assert "random_forest" in metrics and "isolation_forest" in metrics


@pytest.mark.api
def test_cov_03_excel_reports_and_reports_management_crud(admin_client):
    """Cover all Excel exports, /api/reports listing, redownload, and DELETE endpoints."""
    for ep in (
        "/api/download/alerts",
        "/api/download/alerts?severity=CRITICAL&status=ACTIVE_ONLY",
        "/api/users/download",
        "/api/users/download?activity_type=LOGIN&status=UNUSUAL",
        "/api/download/cloud-logs",
        "/api/download/cloud-logs?activity_type=LOGIN&status=SUCCESS",
        "/api/download/misconfig",
    ):
        r = admin_client.get(ep)
        assert r.status_code == 200
        assert r.content[:2] == b"PK"

    r_rep_json = admin_client.get("/api/download/report")
    assert r_rep_json.status_code == 200

    r_list = admin_client.get("/api/reports")
    assert r_list.status_code == 200
    reports = r_list.json()["reports"]
    assert len(reports) >= 4

    # Redownload does not duplicate
    rid = reports[0]["report_id"]
    r_redl = admin_client.get(reports[0]["download_url"] + "?redownload=1")
    assert r_redl.status_code == 200

    # Delete single report
    r_del = admin_client.delete(f"/api/reports/{rid}")
    assert r_del.status_code == 200

    # Clear all reports
    r_clr = admin_client.delete("/api/reports")
    assert r_clr.status_code == 200
    assert admin_client.get("/api/reports").json()["summary"]["total"] == 0


@pytest.mark.api
def test_cov_04_xai_chat_pages_and_history_crud(admin_client, app_module):
    """Cover /risk-explain/<id>, /chat, /api/xai-chats, and DELETE /api/risk-assessments/<id>."""
    # Create a dedicated risk assessment to test chat + deletion safely
    r_create = admin_client.post("/api/risk-assessments/assess", json={
        "event": {
            "event_id": "QA-COV-RSK-1",
            "user": "qa_cov_user",
            "source_ip": "198.51.100.44",
            "service": "iam",
            "action": "CreateAccessKey",
            "status": "failure",
            "bytes_out": 50000,
            "mfa_used": False,
        },
        "context": {"category": "privilege_escalation"},
    })
    assert r_create.status_code == 200
    aid = r_create.json()["assessment"]["assessment_id"]

    r_page = admin_client.get(f"/risk-explain/{aid}")
    assert r_page.status_code == 200

    r_chat = admin_client.post(f"/api/risk-assessments/{aid}/chat", json={
        "message": "ithu yen high risk aachu epdi fix pannanu?",
        "language": "english",
        "auto_init": False,
    })
    assert r_chat.status_code == 200
    chat_id = r_chat.json()["chat_id"]

    assert admin_client.get("/api/xai-chats").status_code == 200
    assert admin_client.get(f"/api/xai-chats/{chat_id}").status_code == 200
    assert admin_client.delete(f"/api/xai-chats/{chat_id}").status_code == 200
    assert admin_client.delete(f"/api/risk-assessments/{aid}").status_code == 200


@pytest.mark.api
def test_cov_05_register_employee_files_and_misc_endpoints(base_url, admin_client, app_module, fresh_employee, monkeypatch):
    """Cover /register -> /verify-otp, /api/employee/files CRUD, /api/alerts, /api/metrics, /api/events/realtime, /api/users/<id>."""
    sent = {}
    monkeypatch.setattr(app_module, "send_otp_email", lambda to, otp, name="": sent.update({"to": to, "otp": otp}))
    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        assert c.get("/register").status_code == 200
        # Mismatched passwords -> 200 with error
        r_bad = c.post("/register", data={
            "employee_id": "EMP-REG-99", "name": "Reg User", "email": "reg@test.local",
            "username": "reg_user_99", "password": "Password1!", "confirm_password": "Password2!",
        })
        assert r_bad.status_code == 200

        # Valid registration -> 302 redirect to /verify-otp
        app_module.db["employees"].delete_many({"employee_id": "EMP-REG-99"})
        app_module.db["email_otps"].delete_many({"email": "reg@test.local"})
        r_ok = c.post("/register", data={
            "employee_id": "EMP-REG-99", "name": "Reg User", "email": "reg@test.local",
            "username": "reg_user_99", "password": "Password1!", "confirm_password": "Password1!",
        })
        assert r_ok.status_code == 302
        assert "/verify-otp" in r_ok.headers["location"]
        assert sent.get("to") == "reg@test.local" and len(sent.get("otp", "")) == 6

        # Verify OTP -> 302 redirect to /login
        r_v = c.post("/verify-otp", data={"email": "reg@test.local", "otp": sent["otp"]})
        assert r_v.status_code == 302

        # Log in as newly verified employee and test /api/employee/files CRUD
        assert c.post("/login", data={"username": "reg@test.local", "password": "Password1!"}).status_code == 302
        r_fpost = c.post("/api/employee/files", json={"file_name": "budget.xlsx", "file_size": 2048, "file_type": "application/xlsx"})
        assert r_fpost.status_code == 200
        fid = r_fpost.json()["files"][0]["file_log_id"]
        assert c.get("/api/employee/files").status_code == 200
        assert c.delete(f"/api/employee/files/{fid}").status_code == 200
        c.get("/logout")

    # Clean up registered employee
    admin_client.delete("/api/employees/EMP-REG-99")

    # Admin misc endpoints
    assert admin_client.get("/api/alerts").status_code == 200
    assert admin_client.get("/api/metrics").status_code == 200
    assert admin_client.get("/api/events/recent").status_code == 200
    assert admin_client.get("/api/users/dummy-file").status_code == 200
    app_module.compute_behaviour_baselines(persist=True)
    assert admin_client.get(f"/api/users/{fresh_employee['employee_id']}").status_code == 200

    # Threat alert investigate / review / resolve / delete on a temp alert
    app_module.db["threat_alerts"].insert_one({
        "alert_id": "ALT-QA-TMP-1", "userId": "EMP-QA-TMP", "employeeName": "QA Tmp",
        "threatType": "Test Threat", "description": "desc", "severity": "HIGH",
        "ipAddress": "1.2.3.4", "detectedAt": "2026-12-22 10:00:00", "status": "ACTIVE",
        "actionTaken": "", "source": "rule_engine", "created_at": "2026-12-22 10:00:00",
    })
    assert admin_client.post("/api/threat-alerts/ALT-QA-TMP-1/investigate").status_code == 200
    assert admin_client.post("/api/threat-alerts/ALT-QA-TMP-1/review").status_code == 200
    assert admin_client.post("/api/threat-alerts/ALT-QA-TMP-1/resolve").status_code == 200
    assert admin_client.delete("/api/threat-alerts/ALT-QA-TMP-1").status_code == 200

    # Cloud log single delete
    r_logs = admin_client.get("/api/cloud-logs?page=1&per_page=5")
    if r_logs.json()["logs"]:
        lid = r_logs.json()["logs"][0]["log_id"]
        assert admin_client.delete(f"/api/cloud-logs/{lid}").status_code == 200


@pytest.mark.api
def test_cov_06_reanalyze_ingest_realtime_and_alert_block(admin_client, app_module):
    """Cover /api/reanalyze, /api/ingest, /api/events/realtime, and /api/threat-alerts/<id>/block."""
    assert admin_client.post("/api/reanalyze").status_code == 200
    assert admin_client.post("/api/ingest", json=[{
        "timestamp": "2026-12-22T10:00:00",
        "user": "qa_ing", "source_ip": "198.51.100.77", "country": "US",
        "service": "s3", "action": "GetObject", "status": "success", "bytes_out": 5000000, "mfa_used": False,
    }]).status_code == 200
    assert admin_client.post("/api/events/realtime", json={
        "user": "qa_rt", "source_ip": "203.0.113.5", "country": "SG",
        "service": "iam", "action": "AttachUserPolicy", "status": "failure", "bytes_out": 1000, "mfa_used": False,
    }).status_code == 200

    # Block temp employee via threat alert
    admin_client.post("/api/employees", json={
        "employee_id": "EMP-BLK-1", "name": "Blk User", "email": "blk@test.local",
        "username": "blk_user", "password": "BlkUser@123",
    })
    app_module.db["threat_alerts"].insert_one({
        "alert_id": "ALT-BLK-1", "userId": "EMP-BLK-1", "employeeName": "Blk User",
        "threatType": "Brute Force", "description": "desc", "severity": "HIGH",
        "ipAddress": "1.2.3.4", "detectedAt": "2026-12-22 10:00:00", "status": "ACTIVE",
        "actionTaken": "", "source": "rule_engine", "created_at": "2026-12-22 10:00:00",
    })
    assert admin_client.post("/api/threat-alerts/ALT-BLK-1/block").status_code == 200
    assert admin_client.delete("/api/threat-alerts/ALT-BLK-1").status_code == 200
    assert admin_client.delete("/api/employees/EMP-BLK-1").status_code == 200


@pytest.mark.api
def test_cov_07_realtime_validation_xai_fallback_and_anomalies(admin_client, app_module):
    """Cover /api/realtime/event validation, non-login events, anomaly review, and XAI fallback."""
    assert admin_client.post("/api/realtime/event", json={"user": "u1", "source_ip": "bad_ip"}).status_code == 400
    assert admin_client.post("/api/realtime/event", json={"user": "", "source_ip": "1.2.3.4"}).status_code == 400

    r_s3 = admin_client.post("/api/realtime/event", json={
        "user": "qa_s3_user", "source_ip": "198.51.100.22", "country": "US",
        "service": "s3", "action": "GetObject", "status": "success", "bytes_out": 12000, "mfa_used": True,
        "timestamp": "2026-12-22T11:00:00",
    })
    assert r_s3.status_code == 200
    assert r_s3.json()["behaviour"]["status"] == "skipped"

    app_module.db["behaviour_anomalies"].insert_one({
        "anomaly_id": "ANM-QA-1", "employee_id": "EMP-QA-1", "anomaly_type": "Login Anomaly",
        "expected_behaviour": "09-17", "actual_behaviour": "23:00", "deviation_details": "late",
        "risk_score": 45, "severity": "Medium", "detected_at": "2026-12-22 23:00:00",
        "review_status": "OPEN", "created_at": "2026-12-22 23:00:00",
    })
    assert admin_client.post("/api/users/anomalies/ANM-QA-1/review").status_code == 200
    app_module.db["behaviour_anomalies"].delete_many({"anomaly_id": "ANM-QA-1"})

    sample_ra = {"risk_score": 80, "risk_level": "Critical", "employee_name": "Test", "employee_id": "E1",
                 "threat_category": "unauthorized_access", "resource": "File Manager", "source_ip": "1.2.3.4",
                 "contributing_factors": [{"points": 30, "label": "Unauthorized"}], "explanation": ["Denied"], "recommended_actions": ["Block"]}
    assert "Risk Summary" in app_module._xai_fallback_reply(sample_ra, "why", "english")
    assert "Admin-kaana Fix Steps" in app_module._xai_fallback_reply(sample_ra, "why", "tanglish")


@pytest.mark.logic
def test_cov_08_mongo_wrapper_and_fallback_store_methods(tmp_path):
    """Cover db._MongoCollection, db._MongoDB, and db._FallbackCollection methods."""
    from unittest.mock import MagicMock
    import db as cg_db

    mock_raw_db = MagicMock()
    mock_col = MagicMock()
    mock_cursor = MagicMock()
    mock_cursor.__iter__.return_value = iter([{"_id": 123, "k": "v"}])
    mock_cursor.sort.return_value = mock_cursor
    mock_cursor.limit.return_value = mock_cursor
    mock_col.find.return_value = mock_cursor
    mock_col.find_one.return_value = {"_id": 123, "k": "v"}
    mock_col.update_one.return_value.matched_count = 1
    mock_col.count_documents.return_value = 1
    mock_raw_db.__getitem__.return_value = mock_col

    mdb = cg_db._MongoDB(mock_raw_db)
    mcol = mdb["test_col"]
    mcol.insert_one({"a": 1})
    assert len(mcol.find({"a": 1}, sort=("a", -1), limit=5)) == 1
    assert mcol.find_one({"a": 1})["k"] == "v"
    assert mcol.update_one({"a": 1}, {"$set": {"b": 2}}) is True
    assert mcol.count({"a": 1}) == 1
    mcol.delete_many({"a": 1})

    fb_path = str(tmp_path / "fb.json")
    store = cg_db._FallbackStore(fb_path)
    col = store["items"]
    col.insert_one({"x": 1, "y": "a"})
    assert col.count({"x": 1}) == 1
    assert col.find_one({"x": 1})["y"] == "a"
    assert col.update_one({"x": 1}, {"$set": {"y": "b"}}) is True
    assert len(col.find(sort=("x", -1), limit=1)) == 1
    col.delete_many({"x": 1})
    assert col.count() == 0
