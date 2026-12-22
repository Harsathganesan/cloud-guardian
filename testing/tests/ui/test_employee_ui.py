"""Playwright UI Automation tests for the Employee Portal & File Access Password Protection."""
# pyrefly: ignore[missing-import]
import pytest


@pytest.mark.ui
def test_ui_05_employee_login_welcome_banner_and_file_access_modal(page, base_url, fresh_employee):
    """Employee logs in, sees welcome banner + 12h timestamps, tests wrong & right Open File password."""
    page.goto(f"{base_url}/login")
    page.fill('input[name="username"]', fresh_employee["username"])
    page.fill('input[name="password"]', fresh_employee["password"])
    page.click('button[type="submit"]')
    page.wait_for_url(f"{base_url}/")

    body_text = page.locator("body").inner_text()
    assert f"Welcome, {fresh_employee['name']}" in body_text
    assert fresh_employee["employee_id"] in body_text
    assert page.locator("#empLoginTime").is_visible()
    assert page.locator("#empLogoutTime").is_visible()

    # Switch to File Access tab and click Open File -> password modal appears
    page.click('#empTabs button[data-etab="files"]')
    page.locator("#empFileTable").wait_for(state="visible", timeout=3000)
    page.click("#btnOpenFile")
    page.locator("#fileAuthModal").wait_for(state="visible", timeout=3000)

    # Wrong password -> shows error
    page.fill("#fileAuthPwd", "WrongFilePass!")
    page.click('#fileAuthForm button[type="submit"]')
    page.locator("#fileAuthErr").wait_for(state="visible", timeout=3000)
    assert "Incorrect Password" in page.locator("#fileAuthErr").inner_text()

    # Correct password -> modal closes / succeeds
    page.fill("#fileAuthPwd", fresh_employee["password"])
    page.click('#fileAuthForm button[type="submit"]')
    page.locator("#fileAuthModal").wait_for(state="hidden", timeout=5000)
    assert not page.locator("#fileAuthModal").is_visible()

    # Logout
    page.click('a[href="/logout"]')
    page.wait_for_url(f"{base_url}/login")

