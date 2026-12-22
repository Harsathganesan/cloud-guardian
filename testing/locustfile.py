"""Locust performance test suite for Cloud Security Monitoring System."""
# pyrefly: ignore[missing-import]
from locust import HttpUser, between, task


class AdminLoadUser(HttpUser):
    wait_time = between(0.5, 1.5)

    def on_start(self):
        self.client.post("/admin/login", data={"username": "admin", "password": "Admin@123"})

    @task(3)
    def view_overview(self):
        self.client.get("/api/summary")

    @task(2)
    def view_cloud_logs(self):
        self.client.get("/api/cloud-logs?page=1&per_page=15")

    @task(2)
    def view_threat_alerts(self):
        self.client.get("/api/threat-alerts")

    @task(2)
    def view_risk_assessments(self):
        self.client.get("/api/risk-assessments")

    @task(1)
    def view_user_behaviour(self):
        self.client.get("/api/users")

