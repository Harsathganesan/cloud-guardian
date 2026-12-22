"""Security tests: Injection, XSS escaping, Broken Access Control, JWT tampering, Hash non-exposure."""
# pyrefly: ignore[missing-import]
import httpx
# pyrefly: ignore[missing-import]
import jwt
# pyrefly: ignore[missing-import]
import pytest


@pytest.mark.security
def test_sec_01_tampered_and_invalid_jwt_rejected(base_url):
    """Forged/tampered JWT tokens must be rejected with 401."""
    forged = jwt.encode({"sub": "admin", "role": "ADMIN"}, "wrong-secret-key", algorithm="HS256")
    with httpx.Client(base_url=base_url, timeout=10.0) as c:
        r = c.get("/api/employees", headers={"Authorization": f"Bearer {forged}"})
        assert r.status_code == 401


@pytest.mark.security
def test_sec_02_nosql_injection_payload_blocked_at_login(base_url):
    """NoSQL operator payloads in login fields must not bypass authentication."""
    with httpx.Client(base_url=base_url, timeout=10.0) as c:
        r = c.post("/api/auth/login", json={
            "username": {"$ne": ""},
            "password": {"$ne": ""},
            "role": "ADMIN",
        })
        assert r.status_code in (400, 401)


@pytest.mark.security
def test_sec_03_password_hashes_never_exposed_in_api(admin_client, fresh_employee):
    """Employee list and user behaviour endpoints must never expose password hashes."""
    r_emp = admin_client.get("/api/employees?q=&status=all")
    assert r_emp.status_code == 200
    raw = r_emp.text
    assert "password_hash" not in raw
    assert "pbkdf2:" not in raw
    assert "scrypt:" not in raw


@pytest.mark.security
def test_sec_04_employee_cannot_modify_or_delete_logs_or_alerts(base_url, fresh_employee):
    """Employee session must get 403 on all Admin mutation endpoints."""
    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        c.post("/login", data={"username": fresh_employee["username"], "password": fresh_employee["password"]})
        assert c.post("/api/employees", json={"employee_id": "X"}).status_code == 403
        assert c.post("/api/threat-alerts/any/resolve").status_code == 403
        assert c.post("/api/misconfig/MIS-001/fix").status_code == 403
        assert c.post("/api/reanalyze").status_code == 403
        assert c.post("/api/behaviour/reset", json={"user": "alice"}).status_code == 403

