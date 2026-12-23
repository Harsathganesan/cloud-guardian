import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

_env_path = os.path.join(BASE_DIR, ".env")
if os.path.exists(_env_path):
    with open(_env_path, encoding="utf-8") as _f:
        for _line in _f:
            _line = _line.strip()
            if _line and not _line.startswith("#") and "=" in _line:
                _k, _v = _line.split("=", 1)
                os.environ.setdefault(_k.strip(), _v.strip().strip('"').strip("'"))


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY", "change-me-in-production")
    MONGO_URI = os.environ.get("MONGO_URI", "mongodb://localhost:27017")
    MONGO_DB = os.environ.get("MONGO_DB", "cloud_guardian")
    # If MongoDB is not reachable, fall back to a JSON-file store so the demo still runs.
    ALLOW_FALLBACK_DB = os.environ.get("ALLOW_FALLBACK_DB", "true").lower() in ("true", "1", "yes")
    JWT_EXPIRY_HOURS = int(os.environ.get("JWT_EXPIRY_HOURS", "8"))
    WORK_HOUR_START = int(os.environ.get("WORK_HOUR_START", "9"))
    WORK_HOUR_END = int(os.environ.get("WORK_HOUR_END", "17"))
    MAX_DAILY_FILE_ACCESS = int(os.environ.get("MAX_DAILY_FILE_ACCESS", "5"))
    MIN_BASELINE_LOGS = int(os.environ.get("MIN_BASELINE_LOGS", "3"))
    LEARN_DAYS = int(os.environ.get("LEARN_DAYS", "7"))
    TOLERANCE_MIN = int(os.environ.get("TOLERANCE_MIN", "60"))
    UBA_LOOKBACK_DAYS = int(os.environ.get("UBA_LOOKBACK_DAYS", "30"))
    UBA_MIN_BASELINE_DAYS = int(os.environ.get("UBA_MIN_BASELINE_DAYS", "7"))
    UBA_WEIGHT_LOGIN = int(os.environ.get("UBA_WEIGHT_LOGIN", "25"))
    UBA_WEIGHT_FILE = int(os.environ.get("UBA_WEIGHT_FILE", "30"))
    UBA_WEIGHT_DOWNLOAD = int(os.environ.get("UBA_WEIGHT_DOWNLOAD", "35"))
    UBA_WEIGHT_TIME = int(os.environ.get("UBA_WEIGHT_TIME", "20"))
    UBA_WEIGHT_FREQ = int(os.environ.get("UBA_WEIGHT_FREQ", "25"))
    UBA_WEIGHT_RESTRICTED = int(os.environ.get("UBA_WEIGHT_RESTRICTED", "40"))
    FALLBACK_DB_FILE = os.path.join(BASE_DIR, "data", "fallback_db.json")
    MODEL_DIR = os.path.join(BASE_DIR, "ml", "models")
    N_LOG_EVENTS = 6000
    RANDOM_STATE = 42
    # Risk thresholds (0-100)
    RISK_CRITICAL = 75
    RISK_HIGH = 50
    RISK_MEDIUM = 25
    # Gemini AI (for interactive Explainable AI chat)
    GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()
    GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash").strip()
    # Gmail SMTP & Email OTP settings
    SMTP_EMAIL = os.environ.get("SMTP_EMAIL", "").strip()
    SMTP_APP_PASSWORD = os.environ.get("SMTP_APP_PASSWORD", "").strip()
    SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
    SMTP_PORT = int(os.environ.get("SMTP_PORT", "465"))
    OTP_EXPIRY_MINUTES = int(os.environ.get("OTP_EXPIRY_MINUTES", "5"))
    OTP_MAX_ATTEMPTS = int(os.environ.get("OTP_MAX_ATTEMPTS", "5"))
    OTP_RESEND_COOLDOWN_SEC = int(os.environ.get("OTP_RESEND_COOLDOWN_SEC", "60"))
    # Step-Up Authentication & Suspicious Login settings
    STEPUP_FAIL_THRESHOLD = int(os.environ.get("STEPUP_FAIL_THRESHOLD", "3"))
    STEPUP_TOKEN_EXPIRY_MIN = int(os.environ.get("STEPUP_TOKEN_EXPIRY_MIN", "10"))
    STEPUP_LOCK_MINUTES = int(os.environ.get("STEPUP_LOCK_MINUTES", "15"))
    STEPUP_OTP_MAX_ATTEMPTS = int(os.environ.get("STEPUP_OTP_MAX_ATTEMPTS", "3"))
    # Autonomous AI Security Agent settings
    ADMIN_ALERT_EMAIL = os.environ.get("ADMIN_ALERT_EMAIL", os.environ.get("SMTP_EMAIL", "")).strip()
    AGENT_APPROVAL_EXPIRY_MIN = int(os.environ.get("AGENT_APPROVAL_EXPIRY_MIN", "30"))
    AGENT_AUTO_HEAL_LOW_RISK = os.environ.get("AGENT_AUTO_HEAL_LOW_RISK", "true").lower() in ("true", "1", "yes")
