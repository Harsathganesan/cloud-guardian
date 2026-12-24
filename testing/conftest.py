"""Shared pytest fixtures for Cloud Security Guardian automated test suite.

Uses an isolated test database (cloud_guardian_test) and starts a live
Flask-SocketIO server on port 5055 so UI, API, integration, and security
tests run against the real application without touching production data.
"""
import os
import sys
import threading
import time

# pyrefly: ignore[missing-import]
import httpx
# pyrefly: ignore[missing-import]
import pytest
# pyrefly: ignore[missing-import]
from playwright.sync_api import sync_playwright

TESTING_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(TESTING_DIR)
REPORTS_DIR = os.path.join(TESTING_DIR, "reports")
SCREENSHOTS_DIR = os.path.join(REPORTS_DIR, "screenshots")
os.makedirs(SCREENSHOTS_DIR, exist_ok=True)

# Isolate test database BEFORE importing app/config
os.environ["CG_TESTING"] = "1"
os.environ["MONGO_DB"] = "cloud_guardian_test"
os.environ["ALLOW_FALLBACK_DB"] = "true"
sys.path.insert(0, PROJECT_DIR)

import config as cg_config  # noqa: E402

cg_config.Config.MONGO_DB = "cloud_guardian_test"
cg_config.Config.FALLBACK_DB_FILE = os.path.join(REPORTS_DIR, "test_fallback_db.json")
if os.path.exists(cg_config.Config.FALLBACK_DB_FILE):
    os.remove(cg_config.Config.FALLBACK_DB_FILE)

import app as cg_app  # noqa: E402


TEST_PORT = 5055
TEST_URL = f"http://127.0.0.1:{TEST_PORT}"


@pytest.fixture(scope="session", autouse=True)
def live_server():
    """Bootstrap isolated test DB and start Flask-SocketIO test server once per session."""
    if os.path.exists(cg_config.Config.FALLBACK_DB_FILE):
        os.remove(cg_config.Config.FALLBACK_DB_FILE)
    for col in (
        "admins", "employees", "employee_login_records", "employee_logout_records",
        "attendance_history", "cloud_activity_logs", "threat_alerts",
        "behaviour_baselines", "behaviour_anomalies", "behaviour_logs",
        "risk_assessments", "events", "cloud_config", "findings", "rate_limits", "email_otps",
        "login_security_states", "stepup_challenges", "security_incidents",
        "remediation_plans", "approval_requests", "remediation_execution_logs",
        "recovery_verification", "security_audit_logs",
    ):
        cg_app.db[col].delete_many({})
    cg_app.bootstrap()

    t = threading.Thread(
        target=lambda: cg_app.socketio.run(
            cg_app.app, host="127.0.0.1", port=TEST_PORT, debug=False, use_reloader=False, allow_unsafe_werkzeug=True
        ),
        daemon=True,
    )
    t.start()
    for _ in range(40):
        try:
            r = httpx.get(f"{TEST_URL}/login", timeout=1.0)
            if r.status_code == 200:
                break
        except Exception:
            time.sleep(0.25)
    yield TEST_URL


@pytest.fixture(scope="session")
def base_url(live_server):
    return live_server


@pytest.fixture(scope="session")
def app_module(live_server):
    return cg_app


@pytest.fixture
def admin_client(base_url):
    """Authenticated HTTPX client logged in as Admin."""
    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=30.0) as client:
        r = client.post("/admin/login", data={"username": "admin", "password": "Admin@123"})
        assert r.status_code == 302
        yield client


@pytest.fixture
def fresh_employee(admin_client, app_module):
    """Create a temporary test employee and clean up all test records afterwards."""
    emp_id = "EMP-QA-901"
    uname = "qa_emp_901"
    for col in (
        "employees", "cloud_activity_logs", "threat_alerts", "behaviour_baselines",
        "behaviour_anomalies", "behaviour_logs", "risk_assessments", "events",
        "employee_login_records", "employee_logout_records", "attendance_history",
        "login_security_states", "stepup_challenges", "security_incidents",
        "remediation_plans", "approval_requests", "remediation_execution_logs",
        "recovery_verification", "security_audit_logs",
    ):
        app_module.db[col].delete_many({"employee_id": emp_id})
        app_module.db[col].delete_many({"userId": emp_id})
        app_module.db[col].delete_many({"user": uname})
    app_module._fail_attempts.clear()
    app_module.db["rate_limits"].delete_many({})

    r = admin_client.post("/api/employees", json={
        "employee_id": emp_id, "name": "QA Employee", "email": "qa@cloudguardian.test",
        "username": uname, "password": "QaUser@123",
    })
    assert r.status_code == 201
    yield {"employee_id": emp_id, "name": "QA Employee", "username": uname, "password": "QaUser@123"}

    for col in (
        "employees", "cloud_activity_logs", "threat_alerts", "behaviour_baselines",
        "behaviour_anomalies", "behaviour_logs", "risk_assessments", "events",
        "employee_login_records", "employee_logout_records", "attendance_history",
        "login_security_states", "stepup_challenges", "security_incidents",
        "remediation_plans", "approval_requests", "remediation_execution_logs",
        "recovery_verification", "security_audit_logs",
    ):
        app_module.db[col].delete_many({"employee_id": emp_id})
        app_module.db[col].delete_many({"userId": emp_id})
        app_module.db[col].delete_many({"user": uname})
    app_module._fail_attempts.clear()
    app_module.db["rate_limits"].delete_many({})


@pytest.fixture(scope="session")
def browser():
    with sync_playwright() as p:
        b = p.chromium.launch(headless=True)
        yield b
        b.close()


@pytest.fixture
def page(browser, request):
    ctx = browser.new_context(viewport={"width": 1366, "height": 820})
    pg = ctx.new_page()
    yield pg
    rep = getattr(request.node, "rep_call", None)
    if rep and rep.failed:
        fname = f"{request.node.name}.png".replace("/", "_").replace(":", "_")
        pg.screenshot(path=os.path.join(SCREENSHOTS_DIR, fname), full_page=True)
    ctx.close()


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_makereport(item, call):
    outcome = yield
    rep = outcome.get_result()
    setattr(item, f"rep_{rep.when}", rep)

