"""Automated tests for Email OTP-based Registration, Verification, and Secure Login."""
from datetime import datetime, timedelta, timezone

# pyrefly: ignore[missing-import]
import httpx
# pyrefly: ignore[missing-import]
import pytest


@pytest.mark.logic
def test_otp_01_register_sends_hashed_otp_blocks_unverified_and_verifies(base_url, app_module, monkeypatch):
    """Registration creates unverified account, stores hashed 6-digit OTP, blocks unverified login, then verifies."""
    email = "otp.user1@example.com"
    app_module.db["employees"].delete_many({"email": email})
    app_module.db["email_otps"].delete_many({"email": email})

    sent = []
    monkeypatch.setattr(app_module, "send_otp_email", lambda to, otp, name="": sent.append((to, otp, name)))

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        r = c.post("/register", data={
            "name": "OTP User One",
            "email": email,
            "password": "StrongPassword1!",
            "confirm_password": "StrongPassword1!",
        })
        assert r.status_code == 302
        assert "/verify-otp" in r.headers["location"]
        assert len(sent) == 1
        assert sent[0][0] == email
        otp_code = sent[0][1]
        assert len(otp_code) == 6 and otp_code.isdigit()

        # Verify OTP is stored hashed (never plaintext) in MongoDB/store
        otp_doc = app_module.db["email_otps"].find_one({"email": email})
        assert otp_doc is not None
        assert otp_doc["otp_hash"] != otp_code

        # Unverified account must be rejected at /login
        r_unv = c.post("/login", data={"username": email, "password": "StrongPassword1!"})
        assert r_unv.status_code == 200
        assert "not verified" in r_unv.text.lower()

        # Verify OTP activates account and allows login via email
        r_ver = c.post("/verify-otp", data={"email": email, "otp": otp_code})
        assert r_ver.status_code == 302
        emp = app_module.db["employees"].find_one({"email": email})
        assert emp["is_verified"] is True and emp["is_active"] is True

        r_in = c.post("/login", data={"username": email, "password": "StrongPassword1!"})
        assert r_in.status_code == 302

        # Duplicate verified email registration must be rejected
        r_dup = c.post("/register", data={
            "name": "Duplicate",
            "email": email,
            "password": "StrongPassword1!",
            "confirm_password": "StrongPassword1!",
        })
        assert r_dup.status_code == 200
        assert "already exists" in r_dup.text.lower()

    app_module.db["employees"].delete_many({"email": email})
    app_module.db["email_otps"].delete_many({"email": email})


@pytest.mark.logic
def test_otp_02_wrong_otp_max_attempts_expired_and_resend_rate_limit(base_url, app_module, monkeypatch):
    """Wrong OTP increments attempts up to max, expired OTP is rejected, and resend OTP is rate-limited."""
    email = "otp.user2@example.com"
    app_module.db["employees"].delete_many({"email": email})
    app_module.db["email_otps"].delete_many({"email": email})
    app_module.db["rate_limits"].delete_many({"key": f"otp_resend:{email}"})

    sent = []
    monkeypatch.setattr(app_module, "send_otp_email", lambda to, otp, name="": sent.append((to, otp)))

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        assert c.post("/register", data={
            "name": "OTP User Two", "email": email, "password": "Password1!", "confirm_password": "Password1!",
        }).status_code == 302

        # Immediate resend should hit cooldown (429)
        r_cd = c.post("/api/auth/resend-otp", json={"email": email})
        assert r_cd.status_code == 429

        # Wrong OTP attempts up to max (5)
        for i in range(4):
            r_w = c.post("/api/auth/verify-otp", json={"email": email, "otp": "999999"})
            assert r_w.status_code == 400
        r_max = c.post("/api/auth/verify-otp", json={"email": email, "otp": "999999"})
        assert r_max.status_code == 429

        # Expired OTP rejection
        past = datetime.now(timezone.utc) - timedelta(minutes=1)
        app_module.db["email_otps"].update_one(
            {"email": email},
            {"$set": {"attempts": 0, "expires_at": past, "expires_at_iso": past.isoformat()}},
        )
        r_exp = c.post("/api/auth/verify-otp", json={"email": email, "otp": sent[0][1]})
        assert r_exp.status_code == 400
        assert "expired" in r_exp.json()["error"].lower()

    app_module.db["employees"].delete_many({"email": email})
    app_module.db["email_otps"].delete_many({"email": email})
    app_module.db["rate_limits"].delete_many({"key": f"otp_resend:{email}"})


@pytest.mark.logic
def test_otp_03_admin_registration_via_role_dropdown_and_login(base_url, app_module, monkeypatch):
    """Registering with role='admin' sends OTP, verifies admin account, and allows /admin/login with email."""
    email = "otp.admin@example.com"
    app_module.db["admins"].delete_many({"email": email})
    app_module.db["email_otps"].delete_many({"email": email})

    sent = []
    monkeypatch.setattr(app_module, "send_otp_email", lambda to, otp, name="": sent.append((to, otp)))

    with httpx.Client(base_url=base_url, follow_redirects=False, timeout=10.0) as c:
        r = c.post("/register", data={
            "name": "OTP Admin",
            "email": email,
            "role": "admin",
            "password": "AdminPassword1!",
            "confirm_password": "AdminPassword1!",
        })
        assert r.status_code == 302
        assert "/verify-otp" in r.headers["location"]
        assert len(sent) == 1

        # Unverified admin blocked at /admin/login
        r_unv = c.post("/admin/login", data={"username": email, "password": "AdminPassword1!"})
        assert r_unv.status_code == 200
        assert "not verified" in r_unv.text.lower()

        # Verify OTP activates admin account
        assert c.post("/verify-otp", data={"email": email, "otp": sent[0][1]}).status_code == 302
        adm = app_module.db["admins"].find_one({"email": email})
        assert adm["is_verified"] is True and adm["is_active"] is True

        # Admin login with email succeeds
        r_in = c.post("/admin/login", data={"username": email, "password": "AdminPassword1!"})
        assert r_in.status_code == 302

    app_module.db["admins"].delete_many({"email": email})
    app_module.db["email_otps"].delete_many({"email": email})

