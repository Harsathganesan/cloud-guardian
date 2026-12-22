"""One-command automated test runner for Cloud Security Guardian.

Runs Pytest (UI, API, Business Logic, Integration, Security) against an isolated
test database, generates HTML/JUnit/Coverage reports, and optionally runs Locust.
"""
import argparse
import os
import subprocess
import sys

TESTING_DIR = os.path.dirname(os.path.abspath(__file__))
REPORTS_DIR = os.path.join(TESTING_DIR, "reports")
PROJECT_DIR = os.path.dirname(TESTING_DIR)


def main():
    parser = argparse.ArgumentParser(description="Run Cloud Guardian automated test suite.")
    parser.add_argument("--with-perf", action="store_true", help="Also run Locust performance test (10 users, 10s).")
    parser.add_argument("--with-zap", action="store_true", help="Check/run OWASP ZAP baseline scan if installed locally.")
    args = parser.parse_args()

    os.makedirs(REPORTS_DIR, exist_ok=True)
    os.makedirs(os.path.join(REPORTS_DIR, "screenshots"), exist_ok=True)

    print("=== Cloud Guardian Automated Test Runner ===")
    print(f"* Project dir : {PROJECT_DIR}")
    print(f"* Test DB     : cloud_guardian_test (isolated)")
    print(f"* Reports dir : {REPORTS_DIR}")

    cmd = [
        sys.executable, "-m", "pytest",
        f"--html={os.path.join(REPORTS_DIR, 'test-report.html')}",
        "--self-contained-html",
        f"--junitxml={os.path.join(REPORTS_DIR, 'junit-results.xml')}",
        f"--cov={PROJECT_DIR}",
        "--cov-config=" + os.path.join(TESTING_DIR, ".coveragerc"),
        f"--cov-report=html:{os.path.join(REPORTS_DIR, 'coverage')}",
        "--cov-report=term-missing",
    ]
    res = subprocess.run(cmd, cwd=TESTING_DIR)

    if args.with_perf:
        print("\n=== Running Locust Performance Benchmark (10 users, 10s) ===")
        env = os.environ.copy()
        env["MONGO_DB"] = "cloud_guardian_test"
        env["ALLOW_FALLBACK_DB"] = "true"
        srv = subprocess.Popen(
            [sys.executable, "-c",
             "import os, sys; sys.path.insert(0, '.'); "
             "import config; config.Config.MONGO_DB='cloud_guardian_test'; "
             "config.Config.FALLBACK_DB_FILE=os.path.join('testing','reports','test_fallback_db.json'); "
             "import app; app.bootstrap(); "
             "app.socketio.run(app.app, host='127.0.0.1', port=5056, debug=False, use_reloader=False, allow_unsafe_werkzeug=True)"],
            cwd=PROJECT_DIR, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        import time
        import urllib.request
        for _ in range(60):
            try:
                if urllib.request.urlopen("http://127.0.0.1:5056/login", timeout=1).status == 200:
                    break
            except Exception:
                time.sleep(0.5)
        try:
            subprocess.run([
                sys.executable, "-m", "locust",
                "-f", os.path.join(TESTING_DIR, "locustfile.py"),
                "--headless", "-u", "10", "-r", "5", "-t", "10s",
                "--host", "http://127.0.0.1:5056",
                "--html", os.path.join(REPORTS_DIR, "locust-report.html"),
            ], cwd=TESTING_DIR)
        finally:
            srv.terminate()
            srv.wait(timeout=5)

    if args.with_zap:
        print("\n=== OWASP ZAP Check ===")
        print("Note: OWASP ZAP CLI/Daemon is not bundled; use testing/tests/security/test_security_checks.py or run zap-baseline.py against http://127.0.0.1:5055.")

    print(f"\n=== FINAL STATUS: {'PASS' if res.returncode == 0 else 'FAIL'} ===")
    print(f"* HTML Report : {os.path.join(REPORTS_DIR, 'test-report.html')}")
    print(f"* JUnit XML   : {os.path.join(REPORTS_DIR, 'junit-results.xml')}")
    print(f"* Coverage    : {os.path.join(REPORTS_DIR, 'coverage', 'index.html')}")
    sys.exit(res.returncode)


if __name__ == "__main__":
    main()
