"""Business logic tests for User Behaviour Analytics (7-day learning & 9-5 / 5-file rules) and Cloud Misconfiguration."""
# pyrefly: ignore[missing-import]
import pytest
import behaviour
import misconfig


@pytest.mark.logic
def test_logic_04_behaviour_7day_learning_and_unusual_6pm_detection():
    """Verify 7-day learning -> ready -> 18:05 unusual -> next day 09:10 normal without poisoning."""
    logs = []
    # 4 days -> learning
    for d in range(1, 5):
        logs.append({"user": "qa_beh", "timestamp": f"2026-12-0{d}T09:05:00", "status": "success"})
    prof4, res4 = behaviour.evaluate_user_logins(logs)
    assert prof4["state"] == "learning"
    assert res4["qa_beh:2026-12-04T09:05:00"]["status"] == "learning"
    assert res4["qa_beh:2026-12-04T09:05:00"]["progress"] == "4/7"

    # Days 5, 6, 7 -> ready
    for d in range(5, 8):
        logs.append({"user": "qa_beh", "timestamp": f"2026-12-0{d}T09:15:00", "status": "success"})
    prof7, _ = behaviour.evaluate_user_logins(logs)
    assert prof7["state"] == "ready"
    assert prof7["days_observed"] == 7

    # Day 8 at 18:05 -> unusual, high severity, never added to learned window
    logs.append({"user": "qa_beh", "timestamp": "2026-12-08T18:05:00", "status": "success"})
    prof8, res8 = behaviour.evaluate_user_logins(logs)
    assert res8["qa_beh:2026-12-08T18:05:00"]["status"] == "unusual"
    assert res8["qa_beh:2026-12-08T18:05:00"]["severity"] == "high"
    window_after_8 = prof8["window"]

    # Day 9 at 09:10 -> normal, window unchanged
    logs.append({"user": "qa_beh", "timestamp": "2026-12-09T09:10:00", "status": "success"})
    prof9, res9 = behaviour.evaluate_user_logins(logs)
    assert res9["qa_beh:2026-12-09T09:10:00"]["status"] == "normal"
    assert prof9["window"] == window_after_8


@pytest.mark.logic
def test_logic_05_behaviour_same_day_and_out_of_order_idempotency():
    """Two logins on same day count as 1 learning day; out-of-order insert yields same profile."""
    ordered = [
        {"user": "qa_ooo", "timestamp": f"2026-12-0{d}T09:10:00", "status": "success"}
        for d in range(1, 8)
    ] + [{"user": "qa_ooo", "timestamp": "2026-12-08T18:30:00", "status": "success"}]

    # Same day duplicate day-1 login
    with_same_day = ordered[:1] + [{"user": "qa_ooo", "timestamp": "2026-12-01T09:20:00", "status": "success"}] + ordered[1:]
    assert behaviour.evaluate_user_logins(with_same_day)[0]["days_observed"] == 7

    # Out-of-order (insert day 3 at the end)
    shuffled = [ordered[0], ordered[1], ordered[3], ordered[4], ordered[5], ordered[6], ordered[7], ordered[2]]
    assert behaviour.evaluate_user_logins(shuffled)[0]["window"] == behaviour.evaluate_user_logins(ordered)[0]["window"]


@pytest.mark.logic
def test_logic_06_behaviour_failed_login_rules():
    """Failed login outside learned window is suspicious; inside window is plain failed."""
    base = [
        {"user": "qa_fail", "timestamp": f"2026-12-0{d}T09:10:00", "status": "success"}
        for d in range(1, 8)
    ]
    _, res_out = behaviour.evaluate_user_logins(base + [{"user": "qa_fail", "timestamp": "2026-12-08T03:12:00", "status": "failure"}])
    assert res_out["qa_fail:2026-12-08T03:12:00"]["status"] == "suspicious"
    assert res_out["qa_fail:2026-12-08T03:12:00"]["severity"] == "high"

    _, res_in = behaviour.evaluate_user_logins(base + [{"user": "qa_fail", "timestamp": "2026-12-08T09:15:00", "status": "failure"}])
    assert res_in["qa_fail:2026-12-08T09:15:00"]["status"] == "failed"


@pytest.mark.logic
def test_logic_07_misconfig_assessment_and_remediation_fix():
    """Public/unencrypted S3 and open SG trigger findings; secure config produces 0 findings."""
    insecure = {
        "s3_buckets": [{"name": "public-bucket", "public_access": True, "encryption": False, "versioning": True, "logging": True}],
        "security_groups": [{"id": "sg-1", "name": "open-ssh", "rules": [{"cidr": "0.0.0.0/0", "port": 22}]}],
        "iam_users": [{"name": "alice", "mfa": True, "access_key_age_days": 10}],
    }
    findings = misconfig.assess(insecure)
    ids = {f["finding_id"] for f in findings}
    assert "S3-PUBLIC-public-bucket" in ids
    assert "S3-ENC-public-bucket" in ids
    assert "SG-OPEN-sg-1-22" in ids

    ok = misconfig.apply_fix(insecure, "S3-PUBLIC-public-bucket")
    assert ok is True
    assert "S3-PUBLIC-public-bucket" not in {f["finding_id"] for f in misconfig.assess(insecure)}

    secure = {
        "cloudtrail_enabled": True,
        "password_policy": {"min_length": 12, "require_symbols": True, "max_age_days": 90},
        "s3_buckets": [{"name": "safe-bucket", "public_access": False, "encryption": True, "versioning": True, "logging": True}],
        "security_groups": [],
        "iam_users": [{"name": "alice", "mfa": True, "access_key_age_days": 10}],
    }
    assert misconfig.assess(secure) == []
