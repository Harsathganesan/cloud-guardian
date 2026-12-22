"""ML engine: feature engineering, anomaly detection, threat classification,
user behaviour analysis, risk scoring and SHAP explanations."""
import os
import time

import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score
from sklearn.model_selection import train_test_split

from log_generator import SENSITIVE_ACTIONS, USERS

FEATURES = [
    "hour", "is_night", "is_weekend", "is_failed", "no_mfa", "sensitive_action", "is_login",
    "bytes_out_log", "foreign_country", "new_ip_for_user", "fails_last_5min", "user_hour_z",
    "user_bytes_z", "events_last_hour",
]
FEATURE_DESC = {
    "hour": "hour of day", "is_night": "activity at night (00:00-05:59)", "is_weekend": "weekend activity",
    "is_failed": "failed operation", "no_mfa": "MFA not used", "sensitive_action": "sensitive API action",
    "is_login": "console login event", "bytes_out_log": "data transferred out (log scale)",
    "foreign_country": "login from a country unusual for this user", "new_ip_for_user": "source IP never seen for this user",
    "fails_last_5min": "number of failures by the user in a 5-minute window",
    "user_hour_z": "deviation from the user's normal working hour", "user_bytes_z": "deviation from the user's normal data volume",
    "events_last_hour": "burst of events by the user within an hour",
}
HOME = {u["user"]: u["country"] for u in USERS}


def build_features(logs):
    """logs: list[dict] -> DataFrame with FEATURES (+ passthrough columns)."""
    df = pd.DataFrame(logs).copy()
    df["ts"] = pd.to_datetime(df["timestamp"])
    df = df.sort_values("ts").reset_index(drop=True)
    df["hour"] = df["ts"].dt.hour
    df["is_night"] = (df["hour"] < 6).astype(int)
    df["is_weekend"] = (df["ts"].dt.dayofweek >= 5).astype(int)
    df["is_failed"] = (df["status"] == "failure").astype(int)
    mfa_bool = df["mfa_used"].apply(
        lambda v: str(v).strip().lower() in ("true", "1", "yes") if isinstance(v, str) else bool(v)
    )
    df["no_mfa"] = (~mfa_bool).astype(int)
    df["sensitive_action"] = df["action"].isin(SENSITIVE_ACTIONS).astype(int)
    df["is_login"] = (df["action"] == "ConsoleLogin").astype(int)
    df["bytes_out_log"] = np.log1p(df["bytes_out"])
    df["foreign_country"] = (df["user"].isin(HOME) & (df["country"] != df["user"].map(HOME))).astype(int)

    # IP novelty: first occurrences of an IP are "new" only after a user has a small history.
    ip_counts = df.groupby(["user", "source_ip"]).cumcount()
    ip_total = df.groupby(["user", "source_ip"])["source_ip"].transform("count")
    df["new_ip_for_user"] = ((ip_total <= 2)).astype(int)

    # failures in a rolling 5 minute window per user
    df = df.sort_values(["user", "ts"]).reset_index(drop=True)
    f5, ev1 = [], []
    for _, g in df.groupby("user", sort=False):
        s = g.set_index("ts")
        f5.append(s["is_failed"].rolling("5min").sum().values)
        ev1.append(s["is_failed"].rolling("1h").count().values)
    df["fails_last_5min"] = np.concatenate(f5)
    df["events_last_hour"] = np.concatenate(ev1)

    # per-user baselines (behaviour analysis)
    g = df.groupby("user")
    df["user_hour_z"] = ((df["hour"] - g["hour"].transform("median")).abs() / (g["hour"].transform("std").fillna(1) + 1e-6)).clip(0, 10)
    df["user_bytes_z"] = ((df["bytes_out_log"] - g["bytes_out_log"].transform("mean")).abs() / (g["bytes_out_log"].transform("std").fillna(1) + 1e-6)).clip(0, 10)
    return df.sort_values("ts").reset_index(drop=True)


def _level(score, cfg):
    if score >= cfg.RISK_CRITICAL:
        return "critical"
    if score >= cfg.RISK_HIGH:
        return "high"
    if score >= cfg.RISK_MEDIUM:
        return "medium"
    return "low"


class GuardianEngine:
    def __init__(self, cfg):
        self.cfg = cfg
        self.iso = None
        self.clf = None
        self.explainer = None
        self.metrics = {}

    # ---------------------------------------------------------------- training
    def train(self, logs):
        df = build_features(logs)
        X = df[FEATURES].values
        y = (df["label"] == "attack").astype(int).values
        idx = np.arange(len(df))
        tr, te = train_test_split(idx, test_size=0.3, random_state=self.cfg.RANDOM_STATE, stratify=y)

        # Unsupervised anomaly detector trained on mostly-normal traffic.
        self.iso = IsolationForest(n_estimators=200, contamination=0.06, random_state=self.cfg.RANDOM_STATE)
        self.iso.fit(X[tr])
        # Supervised threat classifier.
        self.clf = RandomForestClassifier(n_estimators=200, class_weight="balanced", min_samples_leaf=2,
                                          random_state=self.cfg.RANDOM_STATE, n_jobs=-1)
        self.clf.fit(X[tr], y[tr])
        self._build_explainer(X[tr])

        # Attack-type multi-class classifier for labelling the threat.
        self.type_clf = RandomForestClassifier(n_estimators=150, random_state=self.cfg.RANDOM_STATE, n_jobs=-1)
        types = df["attack_type"].values
        self.type_clf.fit(X[tr], types[tr])

        self.metrics = self._evaluate(X[te], y[te])
        try:
            os.makedirs(self.cfg.MODEL_DIR, exist_ok=True)
            joblib.dump({"iso": self.iso, "clf": self.clf, "type_clf": self.type_clf, "metrics": self.metrics},
                        os.path.join(self.cfg.MODEL_DIR, "guardian.joblib"))
        except OSError:
            pass
        return self.metrics

    def load(self):
        p = os.path.join(self.cfg.MODEL_DIR, "guardian.joblib")
        if not os.path.exists(p):
            return False
        try:
            d = joblib.load(p)
            self.iso, self.clf, self.type_clf, self.metrics = d["iso"], d["clf"], d["type_clf"], d["metrics"]
            self._build_explainer(None)
            return True
        except Exception:
            self.iso = self.clf = None
            return False

    def _build_explainer(self, background):
        try:
            import shap
            self.explainer = shap.TreeExplainer(self.clf)
        except Exception:
            self.explainer = None

    # ------------------------------------------------------------ evaluation
    def _evaluate(self, X, y):
        t0 = time.perf_counter()
        proba = self.clf.predict_proba(X)[:, 1]
        pred = (proba >= 0.5).astype(int)
        elapsed = time.perf_counter() - t0
        iso_pred = (self.iso.predict(X) == -1).astype(int)

        def block(p):
            tn, fp, fn, tp = confusion_matrix(y, p, labels=[0, 1]).ravel()
            return {"precision": round(precision_score(y, p, zero_division=0), 4),
                    "recall": round(recall_score(y, p, zero_division=0), 4),
                    "f1": round(f1_score(y, p, zero_division=0), 4),
                    "false_positive_rate": round(fp / (fp + tn), 4) if (fp + tn) else 0.0,
                    "tp": int(tp), "fp": int(fp), "tn": int(tn), "fn": int(fn)}

        return {"random_forest": block(pred), "isolation_forest": block(iso_pred),
                "test_events": int(len(y)), "processing_ms_per_1000_events": round(elapsed / len(y) * 1000 * 1000, 2)}

    def evaluate_dataset(self, logs):
        """Evaluate the loaded models on a labeled dataset (e.g. sample_logs_50.csv)."""
        df = build_features(logs)
        if "label" not in df.columns or not set(df["label"]).issubset({"normal", "attack"}):
            return self.metrics
        X = df[FEATURES].values
        y = (df["label"] == "attack").astype(int).values
        self.metrics = self._evaluate(X, y)
        return self.metrics

    # ------------------------------------------------------------- inference
    def analyze(self, logs):
        """Score every event. Returns list of enriched event dicts."""
        df = build_features(logs)
        X = df[FEATURES].values
        if self.clf is None:
            self.load()
        if self.clf is not None and self.iso is not None:
            proba = self.clf.predict_proba(X)[:, 1]
            iso_raw = -self.iso.score_samples(X)  # higher = more anomalous
            iso_norm = (iso_raw - iso_raw.min()) / (np.ptp(iso_raw) + 1e-9)
            attack_type = self.type_clf.predict(X)
        else:
            # Fast heuristic fallback when pre-trained joblib cannot be loaded
            raw = (
                df["is_failed"] * 0.25 + df["no_mfa"] * 0.15 + df["sensitive_action"] * 0.25
                + df["foreign_country"] * 0.2 + df["is_night"] * 0.15
                + (df["bytes_out_log"] > 14).astype(float) * 0.35
                + (df["fails_last_5min"] >= 3).astype(float) * 0.4
            ).clip(0.0, 0.99).values
            proba = raw
            iso_norm = raw
            attack_type = np.where(
                df["fails_last_5min"] >= 3, "brute_force",
                np.where(df["bytes_out_log"] > 14, "data_exfiltration",
                np.where(df["sensitive_action"] == 1, "privilege_escalation",
                np.where(raw >= 0.5, "anomalous_activity", "none")))
            )

        # Risk 0-100: classifier probability dominates, anomaly score and impact add context.
        impact = df["sensitive_action"] * 0.5 + (df["bytes_out_log"] > 14) * 0.5
        sev = pd.Series(attack_type).map(TYPE_SEVERITY).fillna(0.7).values
        risk = (0.65 * proba + 0.25 * iso_norm + 0.10 * np.clip(impact, 0, 1)) * 100 * np.where(proba >= 0.5, sev, 1.0)
        df["threat_probability"] = proba
        df["anomaly_score"] = iso_norm
        df["risk_score"] = np.round(risk, 1)
        df["risk_level"] = [_level(r, self.cfg) for r in df["risk_score"]]
        df["predicted_type"] = np.where(proba >= 0.5, np.where(attack_type == "none", "anomalous_activity", attack_type), "none")
        df["is_alert"] = (proba >= 0.5).astype(int)

        shap_vals = self._shap_values(X)
        reasons = []
        for i in range(len(df)):
            reasons.append(self._reasons(df.iloc[i], shap_vals[i] if shap_vals is not None else None) if df.at[i, "is_alert"] else [])
        df["reasons"] = reasons
        df["recommendation"] = [recommend(t) for t in df["predicted_type"]]
        keep = ["event_id", "timestamp", "user", "source_ip", "country", "service", "action", "status", "bytes_out",
                "mfa_used", "label", "attack_type", "threat_probability", "anomaly_score", "risk_score", "risk_level",
                "predicted_type", "is_alert", "reasons", "recommendation"]
        out = df[keep].copy()
        out["threat_probability"] = out["threat_probability"].round(3)
        out["anomaly_score"] = out["anomaly_score"].round(3)
        return out.to_dict("records")

    def _shap_values(self, X):
        if self.explainer is None:
            return None
        try:
            # Only explain flagged rows to keep it fast.
            proba = self.clf.predict_proba(X)[:, 1]
            sv = np.zeros((len(X), len(FEATURES)))
            mask = proba >= 0.5
            if mask.any():
                vals = self.explainer.shap_values(X[mask])
                vals = np.array(vals)
                if isinstance(self.explainer.shap_values(X[mask][:1]), list):
                    vals = np.array(self.explainer.shap_values(X[mask])[1])
                elif vals.ndim == 3:
                    vals = vals[:, :, 1]
                sv[mask] = vals
            return sv
        except Exception:
            return None

    def _reasons(self, row, sv):
        """Top contributing factors, as human readable sentences with SHAP weight."""
        out = []
        if sv is not None:
            for j in np.argsort(-sv)[:4]:
                if sv[j] <= 0:
                    continue
                out.append({"feature": FEATURES[j], "text": _describe(FEATURES[j], row), "impact": round(float(sv[j]), 3)})
        if not out:  # fallback heuristic explanation
            for f in FEATURES:
                if row[f] and f in ("no_mfa", "foreign_country", "is_night", "sensitive_action", "is_failed"):
                    out.append({"feature": f, "text": _describe(f, row), "impact": 0.0})
        return out


def _describe(feature, row):
    v = row[feature]
    return {
        "hour": f"Event at hour {int(v)}",
        "is_night": "Activity during night hours (00:00-05:59)",
        "is_weekend": "Activity on a weekend",
        "is_failed": "Operation failed",
        "no_mfa": "MFA was not used",
        "sensitive_action": f"Sensitive action performed ({row['action']})",
        "is_login": "Console login attempt",
        "bytes_out_log": f"Data transfer size atypical for this event ({int(row['bytes_out']):,} bytes)",
        "foreign_country": f"Login from unusual country ({row['country']})",
        "new_ip_for_user": f"Rarely/never seen source IP ({row['source_ip']})",
        "fails_last_5min": f"{int(v)} failures within 5 minutes",
        "user_hour_z": "Activity far from user's normal working hours",
        "user_bytes_z": "Data volume deviates from user's normal baseline",
        "events_last_hour": f"{int(v)} events in the past hour",
    }[feature]


# Business impact multiplier per attack type (used in risk scoring)
TYPE_SEVERITY = {"privilege_escalation": 1.0, "data_exfiltration": 0.95, "impossible_travel": 0.85,
                 "brute_force": 0.7, "odd_hours": 0.55, "none": 1.0}

RECOMMENDATIONS = {
    "brute_force": "Block the source IP, force a password reset and enable MFA for the targeted account.",
    "impossible_travel": "Revoke active sessions for the user, verify with the owner, and require MFA re-authentication.",
    "privilege_escalation": "Review and revert the new access key / policy attachment; temporarily suspend the identity.",
    "data_exfiltration": "Restrict the user's S3 permissions, review the accessed objects and enable DLP alerts.",
    "odd_hours": "Contact the user to verify the activity; consider time-of-day access conditions for sensitive actions.",
    "none": "No action required.",
}


def recommend(t):
    return RECOMMENDATIONS.get(t, "Investigate the event and verify with the account owner.")


def behaviour_profiles(scored):
    """Per-user behaviour summary for the User Behaviour Analysis module."""
    df = pd.DataFrame(scored)
    if df.empty:
        return []
    df["hour"] = pd.to_datetime(df["timestamp"]).dt.hour
    out = []
    for user, g in df.groupby("user"):
        out.append({
            "user": user, "events": int(len(g)), "typical_hour": int(g["hour"].median()),
            "failed_rate": round(float((g["status"] == "failure").mean()), 3),
            "alerts": int(g["is_alert"].sum()), "avg_risk": round(float(g["risk_score"].mean()), 1),
            "max_risk": round(float(g["risk_score"].max()), 1),
            "top_services": g["service"].value_counts().head(3).index.tolist(),
            "countries": sorted(g["country"].unique().tolist()),
            "hour_histogram": [int((g["hour"] == h).sum()) for h in range(24)],
        })
    return sorted(out, key=lambda x: -x["avg_risk"])
