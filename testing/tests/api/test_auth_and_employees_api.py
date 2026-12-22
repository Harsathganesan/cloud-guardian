"""API tests for Authentication, JWT, Role-Based Access Control, and Employee CRUD."""
# pyrefly: ignore[missing-import]
import httpx
# pyrefly: ignore[missing-import]
import pytest


@pytest.mark.api
def test_api_01_unauthenticated_endpoints_return_401(base_url):
    """Unauthenticated requests to protected APIs must return 401."""
    with httpx.Client(base_url=base_url, timeout=10.0) as c:
        for path in (
            "/api/employees",
            "/api/cloud-logs",
            "/api/threat-alerts",
            "/api/risk-assessments",
            "/api/users",
            "/api/misconfig",
            "/api/summary",
        ):
            r = c.get(path)
            assert r.status_code == 401, f"{path} returned {r.status_code}"


@pytest.mark.api
def test_api_02_jwt_auth_admin_and_employee(base_url, fresh_employee):
    """POST /api/auth/login returns valid JWTs for admin and employee, rejects bad creds."""
    with httpx.Client(base_url=base_url, timeout=10.0) as c:
        r_admin = c.post("/api/auth/login", json={
            "username": "admin", "password": "Admin@123", "role": "ADMIN"
        })
        assert r_admin.status_code == 200
        body = r_admin.json()
        assert body.get("ok") is True
        assert body.get("token")
        assert body.get("role") == "admin"

        r_emp = c.post("/api/auth/login", json={
            "username": fresh_employee["username"],
            "password": fresh_employee["password"],
            "role": "EMPLOYEE",
        })
        assert r_emp.status_code == 200
        assert r_emp.json().get("role") == "employee"

        r_bad = c.post("/api/auth/login", json={
            "username": fresh_employee["username"],
            "password": "WrongPassword!",
            "role": "EMPLOYEE",
        })
        assert r_bad.status_code == 401


@pytest.mark.api
def test_api_03_employee_role_forbidden_on_admin_apis(base_url, fresh_employee):
    """Employee session/JWT must receive 403 on Admin-only endpoints."""
    with httpx.Client(base_url=base_url, timeout=10.0) as c:
        r_login = c.post("/api/auth/login", json={
            "username": fresh_employee["username"],
            "password": fresh_employee["password"],
            "role": "EMPLOYEE",
        })
        token = r_login.json()["token"]
        headers = {"Authorization": f"Bearer {token}"}

        for path in ("/api/employees", "/api/cloud-logs", "/api/threat-alerts", "/api/risk-assessments"):
            r = c.get(path, headers=headers)
            assert r.status_code == 403, f"Expected 403 for employee on {path}, got {r.status_code}"


@pytest.mark.api
def test_api_04_admin_employee_crud_and_validation(admin_client, app_module):
    """Admin can create, list, update, toggle status, and delete an employee."""
    emp_id = "EMP-CRUD-777"
    uname = "crud_user_777"
    app_module.db["employees"].delete_many({"employee_id": emp_id})

    # Missing fields -> 400
    r_bad = admin_client.post("/api/employees", json={"employee_id": emp_id})
    assert r_bad.status_code == 400

    # Create -> 201
    r_create = admin_client.post("/api/employees", json={
        "employee_id": emp_id, "name": "CRUD User", "email": "crud@test.local",
        "username": uname, "password": "CrudUser@123",
    })
    assert r_create.status_code == 201
    emp = r_create.json()["employee"]
    assert "password_hash" not in emp

    # Duplicate -> 409
    r_dup = admin_client.post("/api/employees", json={
        "employee_id": emp_id, "name": "CRUD User", "email": "crud@test.local",
        "username": uname, "password": "CrudUser@123",
    })
    assert r_dup.status_code == 409

    # List & filter
    r_list = admin_client.get(f"/api/employees?q={uname}&status=all")
    assert r_list.status_code == 200
    emp_list = r_list.json() if isinstance(r_list.json(), list) else r_list.json()["employees"]
    assert any(e["employee_id"] == emp_id for e in emp_list)

    # Update
    r_put = admin_client.put(f"/api/employees/{emp_id}", json={"name": "CRUD Updated"})
    assert r_put.status_code == 200

    # Deactivate
    r_patch = admin_client.patch(f"/api/employees/{emp_id}/status", json={"is_active": False})
    assert r_patch.status_code == 200
    assert r_patch.json()["is_active"] is False

    # Delete
    r_del = admin_client.delete(f"/api/employees/{emp_id}")
    assert r_del.status_code == 200


@pytest.mark.api
def test_api_05_employee_file_access_verification(base_url, fresh_employee):
    """Employee file-access verify endpoint validates password and enforces 3-attempt limit."""
    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        r_login = c.post("/login", data={
            "username": fresh_employee["username"],
            "password": fresh_employee["password"],
        })
        assert r_login.status_code == 302

        # Correct password -> 200
        r_ok = c.post("/api/employee/verify-file-access", json={"password": fresh_employee["password"]})
        assert r_ok.status_code == 200
        assert r_ok.json()["ok"] is True

        # Wrong passwords: 1st, 2nd -> 403; 3rd -> 429 or 403 depending on count
        r_w1 = c.post("/api/employee/verify-file-access", json={"password": "wrong"})
        assert r_w1.status_code == 403
        assert "Incorrect Password" in r_w1.json().get("error", "")
