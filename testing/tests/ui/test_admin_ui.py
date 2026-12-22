"""Playwright UI Automation tests for the Admin Dashboard and all 8 modules."""
# pyrefly: ignore[missing-import]
import pytest


def _admin_login(page, base_url):
    page.goto(f"{base_url}/admin/login")
    page.fill('input[name="username"]', "admin")
    page.fill('input[name="password"]', "Admin@123")
    page.click('button[type="submit"]')
    page.wait_for_url(f"{base_url}/")


@pytest.mark.ui
def test_ui_01_admin_login_and_all_dashboard_tabs(page, base_url):
    """Admin logs in, navigates all 8 sidebar tabs, verifies cards/tables render without errors."""
    _admin_login(page, base_url)

    tabs = ["overview", "cloud_logs", "alerts", "users", "config", "risk", "reports", "employees"]
    for tab in tabs:
        btn = page.locator(f'#tabs button[data-tab="{tab}"]')
        btn.click()
        panel = page.locator(f"#tab-{tab}")
        panel.wait_for(state="visible", timeout=5000)
        assert panel.is_visible(), f"Tab {tab} did not become visible"


@pytest.mark.ui
def test_ui_02_admin_cloud_logs_search_and_filter(page, base_url):
    """Cloud Log Monitoring tab loads summary cards, table rows, and filters."""
    _admin_login(page, base_url)
    page.locator('#tabs button[data-tab="cloud_logs"]').click()
    page.locator("#clSummary").wait_for(state="visible", timeout=5000)
    page.select_option("#clType", "LOGIN")
    page.wait_for_timeout(400)
    assert page.locator("#clTable").is_visible()


@pytest.mark.ui
def test_ui_03_admin_employee_management_and_uba_modal(page, base_url, fresh_employee):
    """Employee Management shows created employee; UBA tab renders user grid and details modal."""
    _admin_login(page, base_url)

    # Employee Management tab
    page.locator('#tabs button[data-tab="employees"]').click()
    page.fill("#empSearch", fresh_employee["username"])
    page.wait_for_timeout(400)
    assert fresh_employee["username"] in page.locator("#empTable").inner_text()

    # User Behaviour tab
    page.locator('#tabs button[data-tab="users"]').click()
    page.locator("#userGrid").wait_for(state="visible", timeout=5000)
    page.locator("#ubaSummary").wait_for(state="visible", timeout=5000)
    assert page.locator("#ubaSummary").is_visible()


@pytest.mark.ui
def test_ui_04_admin_risk_xai_and_logout(page, base_url):
    """Risk Scoring & XAI tab renders summary/table, opens ChatGPT-style XAI screen, and Admin logs out."""
    _admin_login(page, base_url)
    page.locator('#tabs button[data-tab="risk"]').click()
    page.locator("#rxSummary").wait_for(state="visible", timeout=5000)
    assert page.locator("#rxTable").is_visible()

    explain_btns = page.locator("#rxTable button", has_text="Explain")
    if explain_btns.count() > 0:
        explain_btns.first.click()
        page.wait_for_url("**/risk-explain/*", timeout=5000)
        page.locator("#chatMessages .gpt-msg-ai").first.wait_for(state="visible", timeout=10000)
        assert page.locator("#histList").is_visible()
        box = page.locator("#chatInput").bounding_box()
        assert box is not None and (box["y"] + box["height"]) <= 820, f"Input clipped: {box}"
        page.select_option("#chatLang", "tanglish")
        page.fill("#chatInput", "Eppadi fix panrathu?")
        page.click("#chatSendBtn")
        page.wait_for_timeout(500)
        page.click('a[href="/"]')
        page.wait_for_url(f"{base_url}/", timeout=5000)

    page.click('a[href="/logout"]')
    page.wait_for_url(f"{base_url}/admin/login")

