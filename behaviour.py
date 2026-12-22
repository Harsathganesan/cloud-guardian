"""Rule-based login-time User Behaviour Analytics (single source of truth).

Learns each user's normal ConsoleLogin window over LEARN_DAYS distinct calendar days,
then flags logins outside [earliest - TOLERANCE_MIN, latest + TOLERANCE_MIN] without
poisoning the baseline with unusual or failed logins.
"""
import random
from datetime import datetime, timedelta

LEARN_DAYS = 7
TOLERANCE_MIN = 60
POLICY_START_MIN = 9 * 60   # 09:00
POLICY_END_MIN = 17 * 60    # 17:00


def _parse_ts(ts_str):
    return datetime.fromisoformat(str(ts_str).replace("Z", "+00:00").split("+")[0])


def _fmt_min(m):
    m = max(0, min(1439, int(m)))
    return f"{m // 60:02d}:{m % 60:02d}"


def _minutes_of_day(dt):
    return dt.hour * 60 + dt.minute


def evaluate_user_logins(logs):
    """Deterministically evaluate a single user's ConsoleLogin events in chronological order.

    Returns (profile_dict, per_event_results_by_key).
    Each log dict must have: timestamp, user, status, and optional event_id.
    """
    if not logs:
        return {
            "user": "",
            "state": "learning",
            "days_observed": 0,
            "window": None,
            "typical_time": None,
            "unusual_count": 0,
            "failed_count": 0,
            "daily": [{"day": i + 1, "date": None, "time": None, "status": "pending", "failed_attempts": 0} for i in range(LEARN_DAYS)],
        }, {}

    # Deduplicate exact (user, timestamp) and sort chronologically
    seen_keys = set()
    ordered = []
    for raw in sorted(logs, key=lambda x: (str(x.get("timestamp", "")), str(x.get("event_id", "")))):
        k = (str(raw.get("user", "")), str(raw.get("timestamp", "")))
        if k in seen_keys:
            continue
        seen_keys.add(k)
        ordered.append(raw)

    user = str(ordered[0].get("user", ""))
    learned_minutes = []
    learned_days = []          # ordered distinct YYYY-MM-DD dates with successful login
    day_entries = {}           # date -> {date, time, status, failed_attempts}
    unusual_count = 0
    failed_count = 0
    results = {}

    for ev in ordered:
        dt = _parse_ts(ev["timestamp"])
        d_str = dt.strftime("%Y-%m-%d")
        t_str = dt.strftime("%H:%M")
        m = _minutes_of_day(dt)
        ok = str(ev.get("status", "")).lower() == "success"
        ev_key = ev.get("event_id") or f"{user}:{ev['timestamp']}"

        if len(learned_days) < LEARN_DAYS:
            # Learning phase
            if ok:
                if d_str not in learned_days:
                    learned_days.append(d_str)
                    day_entries[d_str] = {"date": d_str, "time": t_str, "status": "normal", "failed_attempts": 0}
                learned_minutes.append(m)
                n_days = len(learned_days)
                rem = LEARN_DAYS - n_days
                reason = (
                    f"Baseline learned ({LEARN_DAYS}/{LEARN_DAYS} days)"
                    if rem == 0 else f"Learning {n_days}/{LEARN_DAYS} - {rem} more days needed"
                )
                results[ev_key] = {
                    "status": "learning",
                    "progress": f"{n_days}/{LEARN_DAYS}",
                    "window": None,
                    "deviation_minutes": 0,
                    "severity": "low",
                    "reason": reason,
                }
            else:
                failed_count += 1
                if d_str in day_entries:
                    day_entries[d_str]["failed_attempts"] += 1
                n_days = len(learned_days)
                results[ev_key] = {
                    "status": "learning",
                    "progress": f"{n_days}/{LEARN_DAYS}",
                    "window": None,
                    "deviation_minutes": 0,
                    "severity": "low",
                    "reason": f"Failed login during learning ({n_days}/{LEARN_DAYS})",
                }
        else:
            # Baseline ready: clamp window to [00:00, 23:59]
            w_start = max(0, min(learned_minutes) - TOLERANCE_MIN)
            w_end = min(1439, max(learned_minutes) + TOLERANCE_MIN)
            win_str = f"{_fmt_min(w_start)}-{_fmt_min(w_end)}"
            inside = w_start <= m <= w_end
            outside_policy = m < POLICY_START_MIN or m > POLICY_END_MIN

            if ok:
                if inside:
                    learned_minutes.append(m)
                    results[ev_key] = {
                        "status": "normal",
                        "progress": f"{LEARN_DAYS}/{LEARN_DAYS}",
                        "window": win_str,
                        "deviation_minutes": 0,
                        "severity": "low",
                        "reason": f"Normal - within learned window {win_str}",
                    }
                else:
                    # Do NOT add unusual login to learned_minutes (prevents poisoning)
                    dev = min(abs(m - w_start), abs(m - w_end))
                    sev = "high" if outside_policy else "medium"
                    unusual_count += 1
                    pol_note = " (outside working hours)" if outside_policy else ""
                    results[ev_key] = {
                        "status": "unusual",
                        "progress": f"{LEARN_DAYS}/{LEARN_DAYS}",
                        "window": win_str,
                        "deviation_minutes": int(dev),
                        "severity": sev,
                        "reason": f"UNUSUAL - login at {t_str} is {dev} min outside usual window {win_str}{pol_note}",
                    }
            else:
                failed_count += 1
                if inside:
                    results[ev_key] = {
                        "status": "failed",
                        "progress": f"{LEARN_DAYS}/{LEARN_DAYS}",
                        "window": win_str,
                        "deviation_minutes": 0,
                        "severity": "low",
                        "reason": f"Failed login inside usual window {win_str}",
                    }
                else:
                    dev = min(abs(m - w_start), abs(m - w_end))
                    results[ev_key] = {
                        "status": "suspicious",
                        "progress": f"{LEARN_DAYS}/{LEARN_DAYS}",
                        "window": win_str,
                        "deviation_minutes": int(dev),
                        "severity": "high",
                        "reason": f"Suspicious failed login at {t_str} ({dev} min outside {win_str}) - possible unauthorized attempt",
                    }

    # Build final profile
    if len(learned_days) >= LEARN_DAYS and learned_minutes:
        w_start = max(0, min(learned_minutes) - TOLERANCE_MIN)
        w_end = min(1439, max(learned_minutes) + TOLERANCE_MIN)
        win_str = f"{_fmt_min(w_start)}-{_fmt_min(w_end)}"
        typ = _fmt_min(round(sum(learned_minutes) / len(learned_minutes)))
        state = "ready"
    else:
        win_str = None
        typ = _fmt_min(round(sum(learned_minutes) / len(learned_minutes))) if learned_minutes else None
        state = "learning"

    daily = []
    for i in range(LEARN_DAYS):
        if i < len(learned_days):
            d = learned_days[i]
            ent = day_entries[d]
            daily.append({"day": i + 1, "date": ent["date"], "time": ent["time"], "status": ent["status"], "failed_attempts": ent["failed_attempts"]})
        else:
            daily.append({"day": i + 1, "date": None, "time": None, "status": "pending", "failed_attempts": 0})

    profile = {
        "user": user,
        "state": state,
        "days_observed": len(learned_days),
        "window": win_str,
        "typical_time": typ,
        "unusual_count": unusual_count,
        "failed_count": failed_count,
        "daily": daily,
    }
    return profile, results


def risk_boost(beh):
    """Return risk score boost for a behaviour evaluation result."""
    st = beh.get("status")
    sev = beh.get("severity")
    if st in ("unusual", "suspicious") and sev == "high":
        return 35
    if st == "unusual" and sev == "medium":
        return 20
    return 0


def build_seed_week(user, base_date=None):
    """Generate 7 consecutive days of successful ConsoleLogin events at 09:00-09:30."""
    rng = random.Random(f"seed-{user}")
    start = base_date or (datetime.utcnow() - timedelta(days=7)).replace(hour=9, minute=0, second=0, microsecond=0)
    events = []
    for i in range(LEARN_DAYS):
        dt = start + timedelta(days=i)
        dt = dt.replace(hour=9, minute=rng.randint(0, 30), second=0, microsecond=0)
        events.append({
            "user": user,
            "timestamp": dt.isoformat(timespec="seconds"),
            "source_ip": "10.5.21.14",
            "country": "IN",
            "service": "iam",
            "action": "ConsoleLogin",
            "status": "success",
            "bytes_out": 4096,
            "mfa_used": True,
        })
    return events

