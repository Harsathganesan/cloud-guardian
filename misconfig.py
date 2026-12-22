"""Cloud misconfiguration assessment: rule checks over a cloud config snapshot."""

SEVERITY_WEIGHT = {"critical": 8, "high": 5, "medium": 3, "low": 1}


def _f(fid, severity, resource, title, detail, fix, auto_fixable=True):
    return {"finding_id": fid, "severity": severity, "resource": resource, "title": title,
            "detail": detail, "recommendation": fix, "auto_fixable": auto_fixable, "status": "open"}


def assess(config):
    findings = []

    for b in config.get("s3_buckets", []):
        n = b["name"]
        if b.get("public_access"):
            findings.append(_f(f"S3-PUBLIC-{n}", "critical", f"s3://{n}", "S3 bucket is publicly accessible",
                               "Anyone on the internet can read this bucket.", "Enable 'Block Public Access' on the bucket."))
        if not b.get("encryption"):
            findings.append(_f(f"S3-ENC-{n}", "high", f"s3://{n}", "S3 bucket is not encrypted",
                               "Data at rest is stored unencrypted.", "Enable default server-side encryption (AES-256 / KMS)."))
        if not b.get("versioning"):
            findings.append(_f(f"S3-VER-{n}", "low", f"s3://{n}", "Versioning disabled",
                               "Deleted or overwritten objects cannot be recovered.", "Enable bucket versioning."))
        if not b.get("logging"):
            findings.append(_f(f"S3-LOG-{n}", "low", f"s3://{n}", "Access logging disabled",
                               "Bucket access is not audited.", "Enable server access logging."))

    for sg in config.get("security_groups", []):
        for r in sg.get("rules", []):
            if r["cidr"] == "0.0.0.0/0" and r["port"] in (22, 3389, 3306, 5432, 1433, 27017):
                sev = "critical" if r["port"] in (3306, 5432, 1433, 27017) else "high"
                findings.append(_f(f"SG-OPEN-{sg['id']}-{r['port']}", sev, sg["id"],
                                   f"Port {r['port']} open to the world",
                                   f"Security group '{sg['name']}' allows 0.0.0.0/0 on port {r['port']}.",
                                   "Restrict the CIDR to trusted IP ranges or a VPN/bastion."))

    for u in config.get("iam_users", []):
        if not u.get("mfa"):
            sev = "critical" if u.get("is_admin") else "medium"
            findings.append(_f(f"IAM-MFA-{u['name']}", sev, f"iam:{u['name']}", "MFA not enabled",
                               "Account protected by password only.", "Enforce MFA for this user.", auto_fixable=False))
        if u.get("access_key_age_days", 0) > 90:
            findings.append(_f(f"IAM-KEY-{u['name']}", "medium", f"iam:{u['name']}", "Access key older than 90 days",
                               f"Key age is {u['access_key_age_days']} days.", "Rotate the access key."))

    pp = config.get("password_policy", {})
    if pp.get("min_length", 0) < 12 or not pp.get("require_symbols") or not pp.get("max_age_days"):
        findings.append(_f("IAM-PWD-POLICY", "medium", "account", "Weak password policy",
                           f"Current policy: {pp}", "Set min length >= 12, require symbols, rotate within 90 days."))

    for db in config.get("rds_instances", []):
        if db.get("publicly_accessible"):
            findings.append(_f(f"RDS-PUBLIC-{db['id']}", "critical", f"rds:{db['id']}", "Database is publicly accessible",
                               "RDS endpoint is reachable from the internet.", "Disable public accessibility."))
        if not db.get("encrypted"):
            findings.append(_f(f"RDS-ENC-{db['id']}", "high", f"rds:{db['id']}", "Database storage not encrypted",
                               "Encryption at rest is off.", "Create an encrypted snapshot copy and restore from it.", auto_fixable=False))
        if db.get("backup_retention_days", 0) == 0:
            findings.append(_f(f"RDS-BKP-{db['id']}", "medium", f"rds:{db['id']}", "Automated backups disabled",
                               "No point-in-time recovery possible.", "Set backup retention to >= 7 days."))

    if not config.get("cloudtrail_enabled"):
        findings.append(_f("CT-DISABLED", "critical", "account", "CloudTrail is disabled",
                           "No API activity audit trail is being recorded.", "Enable a multi-region CloudTrail trail."))

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda x: order[x["severity"]])
    return findings


def posture_score(findings):
    """100 = perfectly configured; penalised by open findings."""
    penalty = sum(SEVERITY_WEIGHT[f["severity"]] for f in findings if f["status"] == "open")
    return max(0, 100 - penalty)


def apply_fix(config, finding_id):
    """Safe, simulated remediation: mutates the stored config snapshot. Returns True if applied."""
    parts = finding_id.split("-")
    kind = parts[0]
    if finding_id == "CT-DISABLED":
        config["cloudtrail_enabled"] = True
        return True
    if kind == "S3":
        name = "-".join(parts[2:])
        for b in config["s3_buckets"]:
            if b["name"] == name:
                key = {"PUBLIC": ("public_access", False), "ENC": ("encryption", True),
                       "VER": ("versioning", True), "LOG": ("logging", True)}[parts[1]]
                b[key[0]] = key[1]
                return True
    if kind == "SG":
        sg_id, port = parts[2], int(parts[3])
        for sg in config["security_groups"]:
            if sg["id"] == sg_id:
                for r in sg["rules"]:
                    if r["port"] == port and r["cidr"] == "0.0.0.0/0":
                        r["cidr"] = "10.0.0.0/16"
                return True
    if kind == "IAM" and parts[1] == "KEY":
        for u in config["iam_users"]:
            if u["name"] == parts[2]:
                u["access_key_age_days"] = 0
                return True
    if finding_id == "IAM-PWD-POLICY":
        config["password_policy"] = {"min_length": 12, "require_symbols": True, "max_age_days": 90}
        return True
    if kind == "RDS":
        for db in config["rds_instances"]:
            if db["id"] == "-".join(parts[2:]):
                if parts[1] == "PUBLIC":
                    db["publicly_accessible"] = False
                    return True
                if parts[1] == "BKP":
                    db["backup_retention_days"] = 7
                    return True
    return False
