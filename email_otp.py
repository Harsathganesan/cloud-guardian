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

