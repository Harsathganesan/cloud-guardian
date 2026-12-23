"""Email OTP generation and Gmail SMTP delivery helper."""
import secrets
import smtplib
from email.message import EmailMessage

from config import Config


def generate_otp():
    """Return a cryptographically random 6-digit OTP string."""
    return f"{secrets.randbelow(1000000):06d}"


def send_otp_email(to_email, otp_code, recipient_name=""):
    """Send a 6-digit verification OTP to the user's email via Gmail SMTP SSL (port 465)."""
    sender = Config.SMTP_EMAIL
    app_pwd = Config.SMTP_APP_PASSWORD.replace(" ", "")
    if not sender or not app_pwd:
        raise RuntimeError("SMTP_EMAIL and SMTP_APP_PASSWORD must be configured in .env")

    greeting = f"Hi {recipient_name}," if recipient_name else "Hello,"
    msg = EmailMessage()
    msg["Subject"] = f"Cloud Guardian - Your Email Verification OTP: {otp_code}"
    msg["From"] = f"Cloud Guardian Security <{sender}>"
    msg["To"] = to_email

    msg.set_content(
        f"{greeting}\n\n"
        f"Your 6-digit verification code for AI-Based Autonomous Cloud Security Guardian is:\n\n"
        f"    {otp_code}\n\n"
        f"This OTP is valid for {Config.OTP_EXPIRY_MINUTES} minutes. "
        f"Do not share this code with anyone.\n\n"
        f"If you did not request this account, please ignore this email.\n"
    )
    msg.add_alternative(
        f"""
        <div style="font-family:Arial,sans-serif;max-width:520px;margin:0 auto;padding:24px;background:#0b1220;color:#e6edf7;border-radius:12px;border:1px solid #1e2d4a">
          <h2 style="margin:0 0 8px;color:#4cc2ff">Cloud Guardian</h2>
          <p style="margin:0 0 16px;color:#9bb0cf;font-size:14px">AI-Based Autonomous Cloud Security Guardian</p>
          <p style="font-size:15px">{greeting}</p>
          <p style="font-size:14px;color:#cbd5e1">Use the 6-digit OTP below to verify your email address and activate your account:</p>
          <div style="margin:20px 0;padding:16px;text-align:center;background:#111c33;border:1px solid #2b426d;border-radius:10px;font-size:32px;font-weight:bold;letter-spacing:8px;color:#4cc2ff">
            {otp_code}
          </div>
          <p style="font-size:13px;color:#9bb0cf">This code expires in <b>{Config.OTP_EXPIRY_MINUTES} minutes</b>. Never share your OTP with anyone.</p>
        </div>
        """,
        subtype="html",
    )

    with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
        server.login(sender, app_pwd)
        server.send_message(msg)


def send_admin_approval_email(admin_email, incident, plan, confirm_url, reject_url):
    """Send Admin Approval Request email with Confirm Remediation and Reject buttons."""
    sender = Config.SMTP_EMAIL
    app_pwd = Config.SMTP_APP_PASSWORD.replace(" ", "")
    if not sender or not app_pwd or not admin_email:
        raise RuntimeError("SMTP_EMAIL, SMTP_APP_PASSWORD, and ADMIN_ALERT_EMAIL must be configured")

    inc_id = incident.get("incident_id", "")
    target = incident.get("affected_target", "")
    desc = incident.get("details", "")
    score = incident.get("risk_score", 0)
    sev = incident.get("severity", "HIGH")
    analysis = plan.get("ai_analysis", "")
    root_cause = plan.get("root_cause", "")
    action_title = plan.get("action_title", "")
    impact = plan.get("expected_impact", "")

    msg = EmailMessage()
    msg["Subject"] = f"[Action Required] Cloud Guardian Incident {inc_id} ({sev}) - Approval Needed"
    msg["From"] = f"Cloud Guardian AI Agent <{sender}>"
    msg["To"] = admin_email

    msg.set_content(
        f"Autonomous AI Security Agent - Remediation Approval Request\n\n"
        f"Incident ID: {inc_id}\n"
        f"Affected User / Resource: {target}\n"
        f"Risk Score / Severity: {score}/100 ({sev})\n"
        f"Threat Description: {desc}\n\n"
        f"AI Analysis: {analysis}\n"
        f"Root Cause: {root_cause}\n"
        f"Proposed Remediation: {action_title}\n"
        f"Expected Impact: {impact}\n\n"
        f"Confirm Remediation: {confirm_url}\n"
        f"Reject: {reject_url}\n\n"
        f"This single-use approval link expires in {Config.AGENT_APPROVAL_EXPIRY_MIN} minutes.\n"
    )
    msg.add_alternative(
        f"""
        <div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:24px;background:#0b1220;color:#e6edf7;border-radius:12px;border:1px solid #2b426d">
          <h2 style="margin:0 0 6px;color:#4cc2ff">Autonomous AI Security Agent &ndash; Approval Required</h2>
          <p style="margin:0 0 16px;color:#9bb0cf;font-size:13px">Incident ID: <b style="color:#fff">{inc_id}</b> &middot; Risk: <b style="color:#ff5c77">{score}/100 ({sev})</b></p>
          <table style="width:100%;border-collapse:collapse;font-size:13.5px;margin-bottom:16px">
            <tr><td style="padding:6px 0;color:#9bb0cf;width:165px">Affected User / Resource</td><td><b>{target}</b></td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">Threat Description</td><td>{desc}</td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">AI Analysis</td><td>{analysis}</td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">Root Cause</td><td>{root_cause}</td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">Proposed Remediation</td><td><b style="color:#58d68d">{action_title}</b></td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">Expected Impact</td><td>{impact}</td></tr>
          </table>
          <div style="display:flex;gap:12px;flex-wrap:wrap;margin:18px 0">
            <a href="{confirm_url}" style="display:inline-block;padding:12px 22px;background:#22c55e;color:#06130b;text-decoration:none;border-radius:8px;font-weight:bold;font-size:14px">Confirm Remediation</a>
            <a href="{reject_url}" style="display:inline-block;padding:12px 22px;background:#ef4444;color:#ffffff;text-decoration:none;border-radius:8px;font-weight:bold;font-size:14px">Reject</a>
          </div>
          <p style="font-size:12px;color:#9bb0cf">Single-use approval token valid for {Config.AGENT_APPROVAL_EXPIRY_MIN} minutes. Admin sign-in is required to authorize execution.</p>
        </div>
        """,
        subtype="html",
    )
    with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
        server.login(sender, app_pwd)
        server.send_message(msg)


def send_user_resolved_email(user_email, user_name=""):
    """Send 'Security Issue Resolved – Cloud Guardian' email to the affected user after verified recovery."""
    sender = Config.SMTP_EMAIL
    app_pwd = Config.SMTP_APP_PASSWORD.replace(" ", "")
    if not sender or not app_pwd or not user_email:
        return
    greeting = f"Hello {user_name}," if user_name else "Hello,"
    msg = EmailMessage()
    msg["Subject"] = "Security Issue Resolved \u2013 Cloud Guardian"
    msg["From"] = f"Cloud Guardian Security Team <{sender}>"
    msg["To"] = user_email

    msg.set_content(
        f"{greeting}\n\n"
        "A security issue related to your account was detected and addressed by our Cloud Guardian security system.\n\n"
        "The required security action was successfully completed and recovery was verified.\n\n"
        "Your account security status has been updated.\n\n"
        "If you did not perform the activity that triggered this alert, please contact the administrator.\n\n"
        "Regards,\n"
        "Cloud Guardian Security Team\n"
    )
    msg.add_alternative(
        f"""
        <div style="font-family:Arial,sans-serif;max-width:540px;margin:0 auto;padding:24px;background:#0b1220;color:#e6edf7;border-radius:12px;border:1px solid #22c55e">
          <h2 style="margin:0 0 10px;color:#58d68d">Security Issue Resolved &ndash; Cloud Guardian</h2>
          <p style="font-size:14.5px">{greeting}</p>
          <p style="font-size:14px;color:#cbd5e1;line-height:1.6">
            A security issue related to your account was detected and addressed by our Cloud Guardian security system.
          </p>
          <p style="font-size:14px;color:#cbd5e1;line-height:1.6">
            The required security action was successfully completed and recovery was verified. Your account security status has been updated.
          </p>
          <p style="font-size:13.5px;color:#9bb0cf;line-height:1.6">
            If you did not perform the activity that triggered this alert, please contact the administrator.
          </p>
          <p style="margin-top:16px;font-size:13.5px;color:#e6edf7">Regards,<br><b>Cloud Guardian Security Team</b></p>
        </div>
        """,
        subtype="html",
    )
    with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
        server.login(sender, app_pwd)
        server.send_message(msg)


def send_recovery_failed_email(admin_email, incident_id, target, details):
    """Notify Admin when autonomous recovery verification fails."""
    sender = Config.SMTP_EMAIL
    app_pwd = Config.SMTP_APP_PASSWORD.replace(" ", "")
    if not sender or not app_pwd or not admin_email:
        return
    msg = EmailMessage()
    msg["Subject"] = f"[RECOVERY_FAILED] Cloud Guardian Incident {incident_id}"
    msg["From"] = f"Cloud Guardian AI Agent <{sender}>"
    msg["To"] = admin_email
    msg.set_content(
        f"Recovery verification failed for Incident {incident_id} ({target}).\n\n"
        f"Details: {details}\n\n"
        "Please review this incident in the Cloud Guardian AI Security Agent dashboard.\n"
    )
    with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
        server.login(sender, app_pwd)
        server.send_message(msg)


def send_security_confirmation_email(to_email, yes_url, no_url, recipient_name="", ip_address=""):
    """Send 'Security Alert – Was This You?' email with single-use YES/NO action buttons."""
    sender = Config.SMTP_EMAIL
    app_pwd = Config.SMTP_APP_PASSWORD.replace(" ", "")
    if not sender or not app_pwd:
        raise RuntimeError("SMTP_EMAIL and SMTP_APP_PASSWORD must be configured in .env")

    greeting = f"Hi {recipient_name}," if recipient_name else "Hello,"
    msg = EmailMessage()
    msg["Subject"] = "Security Alert \u2013 Was This You?"
    msg["From"] = f"Cloud Guardian Security <{sender}>"
    msg["To"] = to_email

    msg.set_content(
        f"{greeting}\n\n"
        "We detected an unusual login attempt on your Cloud Guardian account after multiple failed login attempts.\n\n"
        "Was this login attempt made by you?\n\n"
        f"YES, IT WAS ME: {yes_url}\n"
        f"NO, NOT ME: {no_url}\n\n"
        f"Source IP: {ip_address or 'Unknown'}\n"
        f"This link expires in {Config.STEPUP_TOKEN_EXPIRY_MIN} minutes and can only be used once.\n"
    )
    msg.add_alternative(
        f"""
        <div style="font-family:Arial,sans-serif;max-width:560px;margin:0 auto;padding:24px;background:#0b1220;color:#e6edf7;border-radius:12px;border:1px solid #2b426d">
          <h2 style="margin:0 0 6px;color:#ff5c77">Security Alert &ndash; Was This You?</h2>
          <p style="margin:0 0 16px;color:#9bb0cf;font-size:13px">AI-Based Autonomous Cloud Security Guardian</p>
          <p style="font-size:15px">{greeting}</p>
          <p style="font-size:14px;color:#cbd5e1;line-height:1.6">
            We detected an unusual login attempt on your Cloud Guardian account after multiple failed login attempts.
          </p>
          <p style="font-size:15px;font-weight:bold;color:#ffffff;margin:14px 0">
            Was this login attempt made by you?
          </p>
          <p style="font-size:12.5px;color:#9bb0cf;margin:0 0 18px">Source IP: <b>{ip_address or 'Unknown'}</b> &middot; Valid for {Config.STEPUP_TOKEN_EXPIRY_MIN} minutes (single-use)</p>
          <div style="display:flex;gap:12px;flex-wrap:wrap;margin:18px 0">
            <a href="{yes_url}" style="display:inline-block;padding:12px 22px;background:#22c55e;color:#06130b;text-decoration:none;border-radius:8px;font-weight:bold;font-size:14px">YES, IT WAS ME</a>
            <a href="{no_url}" style="display:inline-block;padding:12px 22px;background:#ef4444;color:#ffffff;text-decoration:none;border-radius:8px;font-weight:bold;font-size:14px">NO, NOT ME</a>
          </div>
          <p style="font-size:12px;color:#9bb0cf;margin-top:16px">
            Clicking YES will send a 6-digit OTP to verify your identity. Clicking NO will immediately block the login and lock your account.
          </p>
        </div>
        """,
        subtype="html",
    )
    with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
        server.login(sender, app_pwd)
        server.send_message(msg)


def send_admin_approval_email(admin_email, incident, plan, confirm_url, reject_url):
    """Send Admin Approval Request email with Confirm Remediation and Reject buttons."""
    sender = Config.SMTP_EMAIL
    app_pwd = Config.SMTP_APP_PASSWORD.replace(" ", "")
    if not sender or not app_pwd or not admin_email:
        raise RuntimeError("SMTP_EMAIL, SMTP_APP_PASSWORD, and ADMIN_ALERT_EMAIL must be configured")

    inc_id = incident.get("incident_id", "")
    target = incident.get("affected_target", "")
    desc = incident.get("details", "")
    score = incident.get("risk_score", 0)
    sev = incident.get("severity", "HIGH")
    analysis = plan.get("ai_analysis", "")
    root_cause = plan.get("root_cause", "")
    action_title = plan.get("action_title", "")
    impact = plan.get("expected_impact", "")

    msg = EmailMessage()
    msg["Subject"] = f"[Action Required] Cloud Guardian Incident {inc_id} ({sev}) - Approval Needed"
    msg["From"] = f"Cloud Guardian AI Agent <{sender}>"
    msg["To"] = admin_email

    msg.set_content(
        f"Autonomous AI Security Agent - Remediation Approval Request\n\n"
        f"Incident ID: {inc_id}\n"
        f"Affected User / Resource: {target}\n"
        f"Risk Score / Severity: {score}/100 ({sev})\n"
        f"Threat Description: {desc}\n\n"
        f"AI Analysis: {analysis}\n"
        f"Root Cause: {root_cause}\n"
        f"Proposed Remediation: {action_title}\n"
        f"Expected Impact: {impact}\n\n"
        f"Confirm Remediation: {confirm_url}\n"
        f"Reject: {reject_url}\n\n"
        f"This single-use approval link expires in {Config.AGENT_APPROVAL_EXPIRY_MIN} minutes.\n"
    )
    msg.add_alternative(
        f"""
        <div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:24px;background:#0b1220;color:#e6edf7;border-radius:12px;border:1px solid #2b426d">
          <h2 style="margin:0 0 6px;color:#4cc2ff">Autonomous AI Security Agent &ndash; Approval Required</h2>
          <p style="margin:0 0 16px;color:#9bb0cf;font-size:13px">Incident ID: <b style="color:#fff">{inc_id}</b> &middot; Risk: <b style="color:#ff5c77">{score}/100 ({sev})</b></p>
          <table style="width:100%;border-collapse:collapse;font-size:13.5px;margin-bottom:16px">
            <tr><td style="padding:6px 0;color:#9bb0cf;width:165px">Affected User / Resource</td><td><b>{target}</b></td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">Threat Description</td><td>{desc}</td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">AI Analysis</td><td>{analysis}</td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">Root Cause</td><td>{root_cause}</td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">Proposed Remediation</td><td><b style="color:#58d68d">{action_title}</b></td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">Expected Impact</td><td>{impact}</td></tr>
          </table>
          <div style="display:flex;gap:12px;flex-wrap:wrap;margin:18px 0">
            <a href="{confirm_url}" style="display:inline-block;padding:12px 22px;background:#22c55e;color:#06130b;text-decoration:none;border-radius:8px;font-weight:bold;font-size:14px">Confirm Remediation</a>
            <a href="{reject_url}" style="display:inline-block;padding:12px 22px;background:#ef4444;color:#ffffff;text-decoration:none;border-radius:8px;font-weight:bold;font-size:14px">Reject</a>
          </div>
          <p style="font-size:12px;color:#9bb0cf">Single-use approval token valid for {Config.AGENT_APPROVAL_EXPIRY_MIN} minutes. Admin sign-in is required to authorize execution.</p>
        </div>
        """,
        subtype="html",
    )
    with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
        server.login(sender, app_pwd)
        server.send_message(msg)


def send_user_resolved_email(user_email, user_name=""):
    """Send 'Security Issue Resolved – Cloud Guardian' email to the affected user after verified recovery."""
    sender = Config.SMTP_EMAIL
    app_pwd = Config.SMTP_APP_PASSWORD.replace(" ", "")
    if not sender or not app_pwd or not user_email:
        return
    greeting = f"Hello {user_name}," if user_name else "Hello,"
    msg = EmailMessage()
    msg["Subject"] = "Security Issue Resolved \u2013 Cloud Guardian"
    msg["From"] = f"Cloud Guardian Security Team <{sender}>"
    msg["To"] = user_email

    msg.set_content(
        f"{greeting}\n\n"
        "A security issue related to your account was detected and addressed by our Cloud Guardian security system.\n\n"
        "The required security action was successfully completed and recovery was verified.\n\n"
        "Your account security status has been updated.\n\n"
        "If you did not perform the activity that triggered this alert, please contact the administrator.\n\n"
        "Regards,\n"
        "Cloud Guardian Security Team\n"
    )
    msg.add_alternative(
        f"""
        <div style="font-family:Arial,sans-serif;max-width:540px;margin:0 auto;padding:24px;background:#0b1220;color:#e6edf7;border-radius:12px;border:1px solid #22c55e">
          <h2 style="margin:0 0 10px;color:#58d68d">Security Issue Resolved &ndash; Cloud Guardian</h2>
          <p style="font-size:14.5px">{greeting}</p>
          <p style="font-size:14px;color:#cbd5e1;line-height:1.6">
            A security issue related to your account was detected and addressed by our Cloud Guardian security system.
          </p>
          <p style="font-size:14px;color:#cbd5e1;line-height:1.6">
            The required security action was successfully completed and recovery was verified. Your account security status has been updated.
          </p>
          <p style="font-size:13.5px;color:#9bb0cf;line-height:1.6">
            If you did not perform the activity that triggered this alert, please contact the administrator.
          </p>
          <p style="margin-top:16px;font-size:13.5px;color:#e6edf7">Regards,<br><b>Cloud Guardian Security Team</b></p>
        </div>
        """,
        subtype="html",
    )
    with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
        server.login(sender, app_pwd)
        server.send_message(msg)


def send_recovery_failed_email(admin_email, incident_id, target, details):
    """Notify Admin when autonomous recovery verification fails."""
    sender = Config.SMTP_EMAIL
    app_pwd = Config.SMTP_APP_PASSWORD.replace(" ", "")
    if not sender or not app_pwd or not admin_email:
        return
    msg = EmailMessage()
    msg["Subject"] = f"[RECOVERY_FAILED] Cloud Guardian Incident {incident_id}"
    msg["From"] = f"Cloud Guardian AI Agent <{sender}>"
    msg["To"] = admin_email
    msg.set_content(
        f"Recovery verification failed for Incident {incident_id} ({target}).\n\n"
        f"Details: {details}\n\n"
        "Please review this incident in the Cloud Guardian AI Security Agent dashboard.\n"
    )
    with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
        server.login(sender, app_pwd)
        server.send_message(msg)


def send_security_lock_email(to_email, recipient_name="", lock_minutes=15, ip_address="", reason="Suspicious login attempt blocked"):
    """Notify user that their account was temporarily locked due to a security incident."""
    sender = Config.SMTP_EMAIL
    app_pwd = Config.SMTP_APP_PASSWORD.replace(" ", "")
    if not sender or not app_pwd:
        raise RuntimeError("SMTP_EMAIL and SMTP_APP_PASSWORD must be configured in .env")

    greeting = f"Hi {recipient_name}," if recipient_name else "Hello,"
    msg = EmailMessage()
    msg["Subject"] = "Cloud Guardian Security Notice \u2013 Account Temporarily Locked"
    msg["From"] = f"Cloud Guardian Security <{sender}>"
    msg["To"] = to_email

    msg.set_content(
        f"{greeting}\n\n"
        f"{reason}.\n"
        f"Your Cloud Guardian account has been temporarily locked for {lock_minutes} minutes.\n"
        f"Source IP: {ip_address or 'Unknown'}\n\n"
        "If you need immediate access, please contact your Cloud Guardian Administrator.\n"
    )
    msg.add_alternative(
        f"""
        <div style="font-family:Arial,sans-serif;max-width:540px;margin:0 auto;padding:24px;background:#0b1220;color:#e6edf7;border-radius:12px;border:1px solid #ef4444">
          <h2 style="margin:0 0 8px;color:#ff5c77">Account Temporarily Locked</h2>
          <p style="font-size:15px">{greeting}</p>
          <p style="font-size:14px;color:#cbd5e1;line-height:1.6">{reason}.</p>
          <p style="font-size:14px;color:#fca5a5">Your account has been temporarily locked for <b>{lock_minutes} minutes</b> (IP: {ip_address or 'Unknown'}).</p>
          <p style="font-size:13px;color:#9bb0cf">Contact your Administrator if you need immediate account recovery.</p>
        </div>
        """,
        subtype="html",
    )
    with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
        server.login(sender, app_pwd)
        server.send_message(msg)


def send_admin_approval_email(admin_email, incident, plan, confirm_url, reject_url):
    """Send Admin Approval Request email with Confirm Remediation and Reject buttons."""
    sender = Config.SMTP_EMAIL
    app_pwd = Config.SMTP_APP_PASSWORD.replace(" ", "")
    if not sender or not app_pwd or not admin_email:
        raise RuntimeError("SMTP_EMAIL, SMTP_APP_PASSWORD, and ADMIN_ALERT_EMAIL must be configured")

    inc_id = incident.get("incident_id", "")
    target = incident.get("affected_target", "")
    desc = incident.get("details", "")
    score = incident.get("risk_score", 0)
    sev = incident.get("severity", "HIGH")
    analysis = plan.get("ai_analysis", "")
    root_cause = plan.get("root_cause", "")
    action_title = plan.get("action_title", "")
    impact = plan.get("expected_impact", "")

    msg = EmailMessage()
    msg["Subject"] = f"[Action Required] Cloud Guardian Incident {inc_id} ({sev}) - Approval Needed"
    msg["From"] = f"Cloud Guardian AI Agent <{sender}>"
    msg["To"] = admin_email

    msg.set_content(
        f"Autonomous AI Security Agent - Remediation Approval Request\n\n"
        f"Incident ID: {inc_id}\n"
        f"Affected User / Resource: {target}\n"
        f"Risk Score / Severity: {score}/100 ({sev})\n"
        f"Threat Description: {desc}\n\n"
        f"AI Analysis: {analysis}\n"
        f"Root Cause: {root_cause}\n"
        f"Proposed Remediation: {action_title}\n"
        f"Expected Impact: {impact}\n\n"
        f"Confirm Remediation: {confirm_url}\n"
        f"Reject: {reject_url}\n\n"
        f"This single-use approval link expires in {Config.AGENT_APPROVAL_EXPIRY_MIN} minutes.\n"
    )
    msg.add_alternative(
        f"""
        <div style="font-family:Arial,sans-serif;max-width:600px;margin:0 auto;padding:24px;background:#0b1220;color:#e6edf7;border-radius:12px;border:1px solid #2b426d">
          <h2 style="margin:0 0 6px;color:#4cc2ff">Autonomous AI Security Agent &ndash; Approval Required</h2>
          <p style="margin:0 0 16px;color:#9bb0cf;font-size:13px">Incident ID: <b style="color:#fff">{inc_id}</b> &middot; Risk: <b style="color:#ff5c77">{score}/100 ({sev})</b></p>
          <table style="width:100%;border-collapse:collapse;font-size:13.5px;margin-bottom:16px">
            <tr><td style="padding:6px 0;color:#9bb0cf;width:165px">Affected User / Resource</td><td><b>{target}</b></td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">Threat Description</td><td>{desc}</td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">AI Analysis</td><td>{analysis}</td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">Root Cause</td><td>{root_cause}</td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">Proposed Remediation</td><td><b style="color:#58d68d">{action_title}</b></td></tr>
            <tr><td style="padding:6px 0;color:#9bb0cf">Expected Impact</td><td>{impact}</td></tr>
          </table>
          <div style="display:flex;gap:12px;flex-wrap:wrap;margin:18px 0">
            <a href="{confirm_url}" style="display:inline-block;padding:12px 22px;background:#22c55e;color:#06130b;text-decoration:none;border-radius:8px;font-weight:bold;font-size:14px">Confirm Remediation</a>
            <a href="{reject_url}" style="display:inline-block;padding:12px 22px;background:#ef4444;color:#ffffff;text-decoration:none;border-radius:8px;font-weight:bold;font-size:14px">Reject</a>
          </div>
          <p style="font-size:12px;color:#9bb0cf">Single-use approval token valid for {Config.AGENT_APPROVAL_EXPIRY_MIN} minutes. Admin sign-in is required to authorize execution.</p>
        </div>
        """,
        subtype="html",
    )
    with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
        server.login(sender, app_pwd)
        server.send_message(msg)


def send_user_resolved_email(user_email, user_name=""):
    """Send 'Security Issue Resolved – Cloud Guardian' email to the affected user after verified recovery."""
    sender = Config.SMTP_EMAIL
    app_pwd = Config.SMTP_APP_PASSWORD.replace(" ", "")
    if not sender or not app_pwd or not user_email:
        return
    greeting = f"Hello {user_name}," if user_name else "Hello,"
    msg = EmailMessage()
    msg["Subject"] = "Security Issue Resolved \u2013 Cloud Guardian"
    msg["From"] = f"Cloud Guardian Security Team <{sender}>"
    msg["To"] = user_email

    msg.set_content(
        f"{greeting}\n\n"
        "A security issue related to your account was detected and addressed by our Cloud Guardian security system.\n\n"
        "The required security action was successfully completed and recovery was verified.\n\n"
        "Your account security status has been updated.\n\n"
        "If you did not perform the activity that triggered this alert, please contact the administrator.\n\n"
        "Regards,\n"
        "Cloud Guardian Security Team\n"
    )
    msg.add_alternative(
        f"""
        <div style="font-family:Arial,sans-serif;max-width:540px;margin:0 auto;padding:24px;background:#0b1220;color:#e6edf7;border-radius:12px;border:1px solid #22c55e">
          <h2 style="margin:0 0 10px;color:#58d68d">Security Issue Resolved &ndash; Cloud Guardian</h2>
          <p style="font-size:14.5px">{greeting}</p>
          <p style="font-size:14px;color:#cbd5e1;line-height:1.6">
            A security issue related to your account was detected and addressed by our Cloud Guardian security system.
          </p>
          <p style="font-size:14px;color:#cbd5e1;line-height:1.6">
            The required security action was successfully completed and recovery was verified. Your account security status has been updated.
          </p>
          <p style="font-size:13.5px;color:#9bb0cf;line-height:1.6">
            If you did not perform the activity that triggered this alert, please contact the administrator.
          </p>
          <p style="margin-top:16px;font-size:13.5px;color:#e6edf7">Regards,<br><b>Cloud Guardian Security Team</b></p>
        </div>
        """,
        subtype="html",
    )
    with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
        server.login(sender, app_pwd)
        server.send_message(msg)


def send_recovery_failed_email(admin_email, incident_id, target, details):
    """Notify Admin when autonomous recovery verification fails."""
    sender = Config.SMTP_EMAIL
    app_pwd = Config.SMTP_APP_PASSWORD.replace(" ", "")
    if not sender or not app_pwd or not admin_email:
        return
    msg = EmailMessage()
    msg["Subject"] = f"[RECOVERY_FAILED] Cloud Guardian Incident {incident_id}"
    msg["From"] = f"Cloud Guardian AI Agent <{sender}>"
    msg["To"] = admin_email
    msg.set_content(
        f"Recovery verification failed for Incident {incident_id} ({target}).\n\n"
        f"Details: {details}\n\n"
        "Please review this incident in the Cloud Guardian AI Security Agent dashboard.\n"
    )
    with smtplib.SMTP_SSL(Config.SMTP_HOST, Config.SMTP_PORT, timeout=15) as server:
        server.login(sender, app_pwd)
        server.send_message(msg)

