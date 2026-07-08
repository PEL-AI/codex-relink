from __future__ import annotations

import time
from urllib.parse import parse_qs, urlparse

from playwright.sync_api import Page

from browser.phone_check import is_phone_challenge
from browser.constants import AUTH_BASE
from browser.constants import click_continue
from browser.constants import page_text
from browser.constants import settle_page
from browser.constants import submit_verification_code
from browser.constants import wait_for_one_of
from sources import OtpProvider


def _finish_choose_account(page: Page, email: str) -> str:
    body = page_text(page)
    if "Choose an account" not in body:
        return body
    try:
        page.get_by_text(email, exact=False).click(timeout=5000)
    except Exception:
        click_continue(page)
    settle_page(page)
    return page_text(page)


def _finish_codex_consent(page: Page) -> None:
    body = page_text(page)
    if "Sign in to Codex with ChatGPT" in body or "By continuing, ChatGPT will share" in body:
        try:
            click_continue(page)
        except Exception:
            current_url = str(page.url or "")
            if not current_url.startswith("http://localhost:"):
                raise
        settle_page(page)


def _is_email_otp_challenge(page: Page) -> bool:
    url = str(page.url or "").lower()
    text = page_text(page).lower()
    return "check your inbox" in text or "email verification" in text or "email-verification" in url


def _has_invalid_credentials(page: Page) -> bool:
    text = page_text(page).lower()
    return "incorrect email address or password" in text or "incorrect email or password" in text


def _is_login_page(page: Page) -> bool:
    url = str(page.url or "").lower()
    text = page_text(page).lower()
    return (
        "log-in" in url
        or "login" in url
        or "continue with google" in text
        or "continue with email" in text
        or "welcome back" in text
        or "log in" in text
    )


def _recover_login_page(page: Page, auth_url: str, email: str) -> bool:
    body = page_text(page)
    body_lower = body.lower()
    if "choose an account" in body_lower:
        _finish_choose_account(page, email)
        return True
    if "password" not in body_lower and "email address" in body_lower:
        return _submit_email_login_form(page, email)
    for label in ["Continue with email"]:
        try:
            page.get_by_text(label, exact=False).click(timeout=1500)
            settle_page(page)
            return True
        except Exception:
            pass
    try:
        page.get_by_text("Log in", exact=False).click(timeout=1500)
        settle_page(page)
        return True
    except Exception:
        pass
    return False


def _force_fill_input(page: Page, selectors: str, value: str) -> bool:
    try:
        return bool(
            page.evaluate(
                """
                ([selectors, value]) => {
                  const input = Array.from(document.querySelectorAll(selectors)).find((node) => {
                    if (!(node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement)) return false;
                    if (node.disabled || node.readOnly) return false;
                    if (node instanceof HTMLInputElement && node.type === 'hidden') return false;
                    const rects = node.getClientRects();
                    if (!rects.length) return false;
                    const style = window.getComputedStyle(node);
                    return style.visibility !== 'hidden' && style.display !== 'none';
                  });
                  if (!input) return false;
                  input.focus();
                  const prototype = input instanceof HTMLTextAreaElement ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
                  const descriptor = Object.getOwnPropertyDescriptor(prototype, 'value');
                  if (descriptor && typeof descriptor.set === 'function') {
                    descriptor.set.call(input, value);
                  } else {
                    input.value = value;
                  }
                  input.dispatchEvent(new Event('input', { bubbles: true }));
                  input.dispatchEvent(new Event('change', { bubbles: true }));
                  return true;
                }
                """,
                [selectors, value],
            )
        )
    except Exception:
        return False


def _has_visible_input_value(page: Page, selectors: str, value: str) -> bool:
    try:
        return bool(
            page.evaluate(
                """
                ([selectors, value]) => {
                  return Array.from(document.querySelectorAll(selectors)).some((node) => {
                    if (!(node instanceof HTMLInputElement || node instanceof HTMLTextAreaElement)) return false;
                    if (node.disabled || node.readOnly) return false;
                    if (node instanceof HTMLInputElement && node.type === 'hidden') return false;
                    const rects = node.getClientRects();
                    if (!rects.length) return false;
                    const style = window.getComputedStyle(node);
                    if (style.visibility === 'hidden' || style.display === 'none') return false;
                    return node.value === value;
                  });
                }
                """,
                [selectors, value],
            )
        )
    except Exception:
        return False


def _recover_from_password_page(page: Page) -> bool:
    url = str(page.url or "").lower()
    text = page_text(page).lower()
    if "password" not in text and "/password" not in url:
        return False
    for label in ["Edit", "Continue with email", "Try another way", "Use a different method"]:
        try:
            page.get_by_text(label, exact=False).click(timeout=1500)
            settle_page(page)
            return True
        except Exception:
            pass
    return False


def _submit_password_login_form(page: Page, password: str) -> bool:
    selectors = 'input[type="password"], input[autocomplete="current-password"]'
    if not password:
        return False
    baseline_url = str(page.url or "")
    baseline_text = page_text(page)
    try:
        locator = page.locator(selectors).first
        if not locator.is_visible(timeout=1500):
            return False
        locator.fill(password)
    except Exception:
        if not _force_fill_input(page, selectors, password):
            return False

    def progressed() -> bool:
        current_url = str(page.url or "")
        current_text = page_text(page)
        current_text_lower = current_text.lower()
        if current_url != baseline_url:
            return True
        if current_text and current_text != baseline_text:
            return True
        return (
            current_url.startswith("http://localhost:")
            or _is_email_otp_challenge(page)
            or is_phone_challenge(page)
            or _has_invalid_credentials(page)
            or "authentication error" in current_text_lower
            or "choose an account" in current_text_lower
            or "sign in to codex with chatgpt" in current_text_lower
            or "by continuing, chatgpt will share" in current_text_lower
            or ("password" not in current_text_lower and "/password" not in current_url.lower())
        )

    try:
        click_continue(page)
        settle_page(page, timeout_ms=3000)
        deadline = time.time() + 4
        while time.time() < deadline:
            if progressed():
                return True
            time.sleep(0.2)
    except Exception:
        pass

    if _submit_pending_form(page):
        settle_page(page, timeout_ms=3000)
        deadline = time.time() + 4
        while time.time() < deadline:
            if progressed():
                return True
            time.sleep(0.2)
    return False


def _submit_pending_form(page: Page) -> bool:
    try:
        return bool(
            page.evaluate(
                """
                () => {
                  if (typeof window.__submitPendingForm === 'function') {
                    window.__submitPendingForm();
                    return true;
                  }
                  const form = document.querySelector('form');
                  if (!form) return false;
                  if (typeof form.requestSubmit === 'function') {
                    form.requestSubmit();
                    return true;
                  }
                  form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
                  return true;
                }
                """
            )
        )
    except Exception:
        return False


def _submit_email_login_form(page: Page, email: str) -> bool:
    selectors = 'input[type="email"], input[name="email"], input[autocomplete="email"], input[placeholder="Email address"], input[name="username"], input[autocomplete="username"], input[inputmode="email"], input[type="text"]'
    filled = False
    try:
        locator = page.locator(selectors).first
        if locator.is_visible(timeout=2000):
            locator.click(timeout=1500)
            locator.fill(email)
            filled = _has_visible_input_value(page, selectors, email)
    except Exception:
        filled = False
    if not filled:
        filled = _force_fill_input(page, selectors, email) and _has_visible_input_value(page, selectors, email)
    if not filled:
        try:
            locator = page.locator(selectors).first
            if locator.is_visible(timeout=1000):
                locator.click(timeout=1500)
                page.keyboard.press("Control+A")
                page.keyboard.type(email)
                filled = _has_visible_input_value(page, selectors, email)
        except Exception:
            filled = False
    if not filled:
        return False
    try:
        page.locator('button[name="intent"][value="email"], button[type="submit"][value="email"]').first.click(timeout=2000)
        settle_page(page)
        return True
    except Exception:
        pass
    if _submit_pending_form(page):
        settle_page(page)
        return True
    try:
        click_continue(page)
        settle_page(page)
        return True
    except Exception:
        return False


def _handle_email_otp_challenge(page: Page, verification_provider: OtpProvider, email: str) -> None:
    settle_page(page)
    current_url = str(page.url or "").lower()
    current_text = page_text(page).lower()
    if "authentication error" in current_text:
        raise RuntimeError("invalid_auth_step: authentication_error")
    if "too many attempts" in current_text:
        raise RuntimeError("invalid_auth_step: too_many_attempts")
    if is_phone_challenge(page):
        raise RuntimeError("invalid_auth_step: phone_verification_required")
    if (
        current_url.startswith("http://localhost:")
        or "sign in to codex with chatgpt" in current_text
        or "by continuing, chatgpt will share" in current_text
        or "choose an account" in current_text
        or "/consent" in current_url
        or "add-phone" in current_url
        or "phone-verification" in current_url
        or "phone number required" in current_text
        or "check your phone" in current_text
    ):
        return
    code = str(verification_provider.get_email_otp(email) or "").strip()
    if not code:
        raise RuntimeError("当前账号需要邮箱 OTP，但 verification_provider 未返回验证码")
    settle_page(page)
    current_url = str(page.url or "").lower()
    current_text = page_text(page).lower()
    if "authentication error" in current_text:
        raise RuntimeError("invalid_auth_step: authentication_error")
    if "too many attempts" in current_text:
        raise RuntimeError("invalid_auth_step: too_many_attempts")
    if is_phone_challenge(page):
        raise RuntimeError("invalid_auth_step: phone_verification_required")
    if (
        current_url.startswith("http://localhost:")
        or "sign in to codex with chatgpt" in current_text
        or "by continuing, chatgpt will share" in current_text
        or "choose an account" in current_text
        or "/consent" in current_url
        or "add-phone" in current_url
        or "phone-verification" in current_url
        or "phone number required" in current_text
        or "check your phone" in current_text
    ):
        return
    try:
        wait_for_one_of(page, ["text=Check your inbox", 'input[name="code"]', 'input[inputmode="numeric"]'], timeout_ms=30000)
    except Exception:
        settle_page(page)
        current_url = str(page.url or "").lower()
        current_text = page_text(page).lower()
        if "authentication error" in current_text:
            raise RuntimeError("invalid_auth_step: authentication_error")
        if "too many attempts" in current_text:
            raise RuntimeError("invalid_auth_step: too_many_attempts")
        if is_phone_challenge(page):
            raise RuntimeError("invalid_auth_step: phone_verification_required")
        if (
            current_url.startswith("http://localhost:")
            or "sign in to codex with chatgpt" in current_text
            or "by continuing, chatgpt will share" in current_text
            or "choose an account" in current_text
            or "/consent" in current_url
            or "add-phone" in current_url
            or "phone-verification" in current_url
            or "phone number required" in current_text
            or "check your phone" in current_text
        ):
            return
        raise
    submit_verification_code(page, code)
    settle_page(page)


def complete_codex_oauth_authorization(
    page: Page,
    auth_url: str,
    email: str,
    password: str | None = None,
    verification_provider: OtpProvider | None = None,
) -> dict:
    page.goto(auth_url, wait_until="load")
    settle_page(page)

    for _ in range(60):
        current_url = str(page.url or "")
        body = page_text(page)
        if current_url.startswith("http://localhost:"):
            params = parse_qs(urlparse(current_url).query)
            code = str((params.get("code") or [""])[0]).strip()
            state = str((params.get("state") or [""])[0]).strip()
            if not code:
                raise RuntimeError(f"localhost 回调中缺少 code，当前 URL: {current_url}")
            return {"callback_url": current_url, "code": code, "state": state}

        current_url_lower = current_url.lower()
        body_lower = body.lower()
        if _has_invalid_credentials(page):
            raise RuntimeError("invalid_auth_step: invalid_credentials")
        if "authentication error" in body_lower:
            raise RuntimeError("invalid_auth_step: authentication_error")
        if "email-verification" in current_url_lower or "check your inbox" in body_lower:
            _handle_email_otp_challenge(page, verification_provider, email)
            continue

        if _is_login_page(page):
            if _recover_login_page(page, auth_url, email):
                continue

        lowered = body_lower
        if "password" in lowered and password and _submit_password_login_form(page, password):
            continue
        if "password" in lowered and _recover_from_password_page(page):
            continue

        if _is_login_page(page) and ("email is required" in lowered or "e-mail-adresse" in lowered or "email address" in lowered or "welcome back" in lowered):
            if _submit_email_login_form(page, email):
                continue

        if _is_email_otp_challenge(page):
            _handle_email_otp_challenge(page, verification_provider, email)
            continue

        if is_phone_challenge(page):
            raise RuntimeError("invalid_auth_step: phone_verification_required")

        body = _finish_choose_account(page, email)
        if current_url != str(page.url or ""):
            continue
        _finish_codex_consent(page)
        if current_url != str(page.url or ""):
            continue
        if body and ("sign in to codex with chatgpt" in body.lower() or "by continuing, chatgpt will share" in body.lower()):
            continue
        settle_page(page, timeout_ms=5000)

        # 某些场景页面停在中间态但 URL 未变，主动刷新授权入口一次。
        if str(page.url or "") == current_url and not current_url.startswith("http://localhost:"):
            try:
                page.goto(auth_url, wait_until="load")
                settle_page(page)
            except Exception:
                pass

    current_url = str(page.url or "")
    body = page_text(page)
    raise RuntimeError(f"授权后未跳转到 localhost 回调，当前 URL: {current_url}; body={body[:500]}")
