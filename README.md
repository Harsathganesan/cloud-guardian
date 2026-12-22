# AI-Based Autonomous Cloud Security Guardian

Flask + MongoDB + scikit-learn/SHAP implementation of the project abstract.

## Run
    pip install -r requirements.txt
    python app.py          # http://127.0.0.1:5000
MongoDB is used if running at mongodb://localhost:27017 (set MONGO_URI to change).
If not reachable, the app automatically falls back to a JSON-file store so the demo still works.

Demo logins: admin/Admin@123, analyst/Analyst@123, viewer/Viewer@123

## Modules -> code
| Abstract module | Where |
|---|---|
| User Authentication & Access Control | app.py (session login, hashed passwords, admin/analyst/viewer roles, audit log) |
| Cloud Log Monitoring | log_generator.py (labeled CloudTrail-style logs), /api/ingest (upload your own JSON logs) |
| AI Threat Detection | ml/engine.py: IsolationForest (anomaly) + RandomForest (threat & attack-type classifier) |
| User Behaviour Analysis | ml/engine.py: per-user baselines (hour, volume, IP, country) + behaviour_profiles() |
| Cloud Misconfiguration Assessment | misconfig.py (S3, security groups, IAM, RDS, CloudTrail rules) |
| Risk Scoring & Explainable AI | risk 0-100 = classifier + anomaly + impact x attack-type severity; SHAP top factors per alert |
| Remediation w/ approval | analyst proposes -> admin approves -> fix applied (simulated config) |

## Evaluation
Dashboard > Model & Evaluation shows precision, recall, F1, false-positive rate and processing time
on a 30% hold-out set. Data is synthetic; for real use, ingest real CloudTrail-derived logs and retrain.


## Real-Time Login-Time Learning & 60-Second 6 PM Demo

### Rules (`behaviour.py`)
- `LEARN_DAYS = 7`, `TOLERANCE_MIN = 60`, working policy `09:00–17:00`.
- Each user stays in **learning** mode until **7 distinct calendar days** of successful `ConsoleLogin` events are observed (multiple logins on the same day count as 1 day; failed logins are never learned).
- Learned window = `[earliest_login - 60m, latest_login + 60m]` (clamped to `00:00–23:59`).
- Logins outside the window are flagged **unusual** (`medium` inside `09:00–17:00`, `high` outside `09:00–17:00` with `+20` / `+35` risk boost) and are **never** added to the baseline.

### 60-Second Demo
1. Open **Real-Time Log Monitor**, enter a new username (e.g. `demo_emp`), select `iam` / `ConsoleLogin`, and click **Simulate 7 days** (builds a `7/7` ~`09:00–09:30` baseline).
2. Change **Event time** to `18:05` (6:05 PM) and click **Analyse & Save** → red **UNUSUAL** banner + boosted risk score.
3. Change **Event time** back to next day `09:10` and click **Analyse & Save** → green **Normal - within learned window** banner.
4. Open **User Behaviour** to see the **Day 1..Day 7** baseline table and full login log.
