"""Synthetic, labeled CloudTrail-style log generator.

Normal behaviour: each user has a home country, usual working hours, usual
services and a small set of usual IPs. Attack patterns are injected with labels
so the detection models can be evaluated (precision / recall / FPR).
"""
import random
from datetime import datetime, timedelta

COUNTRIES = ["IN", "US", "GB", "DE", "SG"]
FOREIGN = ["RU", "CN", "KP", "NG", "BR"]
SERVICES = ["s3", "ec2", "iam", "rds", "lambda", "cloudwatch"]
ACTIONS = {
    "s3": ["GetObject", "PutObject", "ListBucket"],
    "ec2": ["DescribeInstances", "StartInstances", "StopInstances"],
    "iam": ["ListUsers", "GetUser", "CreateAccessKey", "AttachUserPolicy"],
    "rds": ["DescribeDBInstances", "CreateDBSnapshot"],
    "lambda": ["InvokeFunction", "ListFunctions"],
    "cloudwatch": ["GetMetricData", "DescribeAlarms"],
}
SENSITIVE_ACTIONS = {"CreateAccessKey", "AttachUserPolicy", "CreateDBSnapshot", "StopInstances"}

USERS = [
    {"user": "alice", "country": "IN", "hours": (9, 18), "services": ["s3", "ec2", "cloudwatch"], "role": "dev"},
    {"user": "bob", "country": "IN", "hours": (10, 19), "services": ["ec2", "rds", "lambda"], "role": "dev"},
    {"user": "carol", "country": "US", "hours": (8, 17), "services": ["s3", "cloudwatch"], "role": "analyst"},
    {"user": "dave", "country": "GB", "hours": (9, 17), "services": ["rds", "s3"], "role": "dba"},
    {"user": "eve", "country": "DE", "hours": (8, 16), "services": ["lambda", "cloudwatch", "ec2"], "role": "dev"},
    {"user": "admin", "country": "IN", "hours": (9, 20), "services": ["iam", "ec2", "s3"], "role": "admin"},
    {"user": "frank", "country": "SG", "hours": (9, 18), "services": ["s3", "ec2"], "role": "dev"},
    {"user": "grace", "country": "IN", "hours": (9, 18), "services": ["cloudwatch", "lambda"], "role": "ops"},
]


def _ip(rng, country_idx):
    return f"{10 + country_idx}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"


def _normal_event(rng, u, base_day, ips):
    hour = rng.randint(*u["hours"])
    ts = base_day.replace(hour=min(hour, 23), minute=rng.randint(0, 59), second=rng.randint(0, 59))
    svc = rng.choice(u["services"])
    action = rng.choice(ACTIONS[svc])
    failed = rng.random() < 0.03
    return {
        "timestamp": ts.isoformat(), "user": u["user"], "source_ip": rng.choice(ips[u["user"]]),
        "country": u["country"], "service": svc, "action": action,
        "status": "failure" if failed else "success",
        "bytes_out": int(abs(rng.gauss(50_000, 20_000))),
        "mfa_used": rng.random() < 0.9, "label": "normal", "attack_type": "none",
    }


def generate_logs(n_events=6000, seed=42, days=14):
    rng = random.Random(seed)
    now = datetime(2026, 12, 1)
    ips = {u["user"]: [_ip(rng, COUNTRIES.index(u["country"])) for _ in range(3)] for u in USERS}
    logs = []
    n_attack_target = int(n_events * 0.06)

    # --- normal traffic (with ~8% benign "hard negatives" that look suspicious but are legitimate)
    for _ in range(n_events - n_attack_target):
        u = rng.choice(USERS)
        day = now + timedelta(days=rng.randint(0, days - 1))
        e = _normal_event(rng, u, day, ips)
        r = rng.random()
        if r < 0.025:    # legitimate on-call night work
            e["timestamp"] = day.replace(hour=rng.randint(0, 5), minute=rng.randint(0, 59), second=0).isoformat()
        elif r < 0.045:  # business travel, MFA used
            e["country"] = rng.choice(COUNTRIES)
            e["mfa_used"] = True
        elif r < 0.060:  # large but legitimate backup / report download
            e["bytes_out"] = rng.randint(2_000_000, 12_000_000)
        elif r < 0.075:  # routine sensitive admin action
            e["service"], e["action"] = "iam", rng.choice(["CreateAccessKey", "AttachUserPolicy"])
        elif r < 0.085:  # user mistyped password a few times
            e["status"], e["action"], e["service"] = "failure", "ConsoleLogin", "iam"
        logs.append(e)

    # --- injected attacks (labeled)
    attack_kinds = ["brute_force", "impossible_travel", "privilege_escalation", "data_exfiltration", "odd_hours"]
    produced = 0
    while produced < n_attack_target:
        kind = rng.choice(attack_kinds)
        u = rng.choice(USERS)
        day = now + timedelta(days=rng.randint(0, days - 1))
        n_before = len(logs)
        if kind == "brute_force":
            ip = f"{200 + rng.randint(0, 20)}.{rng.randint(0, 255)}.{rng.randint(0, 255)}.{rng.randint(1, 254)}"
            for i in range(rng.randint(8, 14)):
                ts = day.replace(hour=rng.randint(0, 23), minute=rng.randint(0, 5), second=i * 3)
                logs.append({"timestamp": ts.isoformat(), "user": u["user"], "source_ip": ip,
                             "country": rng.choice(FOREIGN), "service": "iam", "action": "ConsoleLogin",
                             "status": "failure", "bytes_out": 0, "mfa_used": False,
                             "label": "attack", "attack_type": "brute_force"})
                produced += 1
        elif kind == "impossible_travel":
            ts = day.replace(hour=rng.randint(9, 17), minute=rng.randint(0, 59), second=0)
            logs.append({"timestamp": ts.isoformat(), "user": u["user"], "source_ip": f"{190}.{rng.randint(0,255)}.1.1",
                         "country": rng.choice(FOREIGN), "service": rng.choice(u["services"]), "action": "ConsoleLogin",
                         "status": "success", "bytes_out": int(abs(rng.gauss(80_000, 30_000))),
                         "mfa_used": False, "label": "attack", "attack_type": "impossible_travel"})
            produced += 1
        elif kind == "privilege_escalation":
            ts = day.replace(hour=rng.randint(0, 5), minute=rng.randint(0, 59), second=0)
            for act in ("CreateAccessKey", "AttachUserPolicy"):
                logs.append({"timestamp": ts.isoformat(), "user": u["user"], "source_ip": rng.choice(ips[u["user"]]),
                             "country": u["country"], "service": "iam", "action": act, "status": "success",
                             "bytes_out": 1000, "mfa_used": False, "label": "attack",
                             "attack_type": "privilege_escalation"})
                produced += 1
        elif kind == "data_exfiltration":
            ts = day.replace(hour=rng.randint(1, 4), minute=rng.randint(0, 59), second=0)
            logs.append({"timestamp": ts.isoformat(), "user": u["user"], "source_ip": rng.choice(ips[u["user"]]),
                         "country": u["country"], "service": "s3", "action": "GetObject", "status": "success",
                         "bytes_out": rng.randint(5_000_000, 40_000_000), "mfa_used": True,
                         "label": "attack", "attack_type": "data_exfiltration"})
            produced += 1
        else:  # odd_hours
            ts = day.replace(hour=rng.randint(0, 4), minute=rng.randint(0, 59), second=0)
            logs.append({"timestamp": ts.isoformat(), "user": u["user"], "source_ip": rng.choice(ips[u["user"]]),
                         "country": u["country"], "service": rng.choice(u["services"]),
                         "action": rng.choice(["StopInstances", "CreateDBSnapshot"]), "status": "success",
                         "bytes_out": int(abs(rng.gauss(60_000, 20_000))), "mfa_used": False,
                         "label": "attack", "attack_type": "odd_hours"})
            produced += 1
        # make ~25% of attack events stealthy: working hours, MFA flag set, known IP / home country
        for e in logs[n_before:]:
            if e["attack_type"] != "brute_force" and rng.random() < 0.25:
                e["timestamp"] = day.replace(hour=rng.randint(*u["hours"]), minute=rng.randint(0, 59), second=0).isoformat()
                e["mfa_used"] = rng.random() < 0.5
                e["country"], e["source_ip"] = u["country"], rng.choice(ips[u["user"]])
                if e["attack_type"] == "data_exfiltration":
                    e["bytes_out"] = rng.randint(1_500_000, 6_000_000)

    rng.shuffle(logs)
    logs.sort(key=lambda e: e["timestamp"])
    for i, e in enumerate(logs):
        e["event_id"] = f"EVT-{i:06d}"
    return logs


def sample_cloud_config(seed=7):
    """A small simulated cloud account configuration with deliberate weaknesses."""
    return {
        "s3_buckets": [
            {"name": "prod-customer-data", "public_access": True, "encryption": False, "versioning": False, "logging": False},
            {"name": "app-logs", "public_access": False, "encryption": True, "versioning": True, "logging": True},
            {"name": "backup-archive", "public_access": False, "encryption": False, "versioning": True, "logging": False},
        ],
        "security_groups": [
            {"id": "sg-0a1", "name": "web", "rules": [{"port": 443, "cidr": "0.0.0.0/0"}, {"port": 22, "cidr": "0.0.0.0/0"}]},
            {"id": "sg-0b2", "name": "db", "rules": [{"port": 3306, "cidr": "0.0.0.0/0"}]},
            {"id": "sg-0c3", "name": "internal", "rules": [{"port": 8080, "cidr": "10.0.0.0/16"}]},
        ],
        "iam_users": [
            {"name": "admin", "mfa": False, "is_admin": True, "access_key_age_days": 210},
            {"name": "alice", "mfa": True, "is_admin": False, "access_key_age_days": 30},
            {"name": "bob", "mfa": False, "is_admin": False, "access_key_age_days": 120},
        ],
        "password_policy": {"min_length": 6, "require_symbols": False, "max_age_days": 0},
        "rds_instances": [
            {"id": "prod-db", "publicly_accessible": True, "encrypted": False, "backup_retention_days": 0},
        ],
        "cloudtrail_enabled": False,
    }
