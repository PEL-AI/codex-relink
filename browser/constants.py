from __future__ import annotations

import time

from typing import TYPE_CHECKING
if TYPE_CHECKING:  # 仅类型标注; 协议路径无需装 playwright
    from playwright.sync_api import Page

AUTH_BASE = "https://auth.openai.com"
CODEX_CLIENT_ID = "app_EMoamEEZ73f0CkXaXp7hrann"


def page_text(page: Page) -> str:
    try:
        return page.locator("body").inner_text(timeout=5000)
    except Exception:
        return ""


def settle_page(page: Page, timeout_ms: int = 10000) -> None:
    try:
        page.wait_for_load_state("domcontentloaded", timeout=timeout_ms)
    except Exception:
        pass
    try:
        page.wait_for_load_state("load", timeout=timeout_ms)
    except Exception:
        pass
    time.sleep(1)


def wait_for_one_of(page: Page, selectors: list[str], timeout_ms: int = 30000) -> str:
    deadline = time.time() + timeout_ms / 1000
    while time.time() < deadline:
        for selector in selectors:
            try:
                if page.locator(selector).first.is_visible(timeout=250):
                    return selector
            except Exception:
                pass
        time.sleep(0.2)
    raise RuntimeError(f"未等到任何目标元素: {selectors}")


def click_continue(page: Page) -> None:
    last_error = None
    for label in ["Continue", "Weiter", "Continuer", "Continuar", "Avanti", "Continua", "Prosegui"]:
        try:
            page.get_by_text(label, exact=True).click(timeout=1500)
            return
        except Exception as exc:
            last_error = exc
    for selector in [
        'button[type="submit"]',
        'input[type="submit"]',
        'button',
        '[role="button"]',
    ]:
        try:
            locator = page.locator(selector)
            count = locator.count()
        except Exception:
            continue
        for idx in range(count):
            try:
                target = locator.nth(idx)
                if not target.is_visible(timeout=500):
                    continue
                if not target.is_enabled(timeout=500):
                    continue
                target.click(timeout=1500)
                return
            except Exception:
                continue
    raise last_error if last_error is not None else RuntimeError("未找到继续按钮")


def submit_visible_input(page: Page, selector: str, value: str) -> bool:
    try:
        locator = page.locator(selector).first
        if not locator.is_visible(timeout=2000):
            return False
        locator.fill(value)
        click_continue(page)
        settle_page(page)
        return True
    except Exception:
        return False


def fill_verification_code(page: Page, code: str) -> None:
    single = page.locator(
        'input[name="code"], input[autocomplete="one-time-code"], input[inputmode="numeric"], input[type="tel"], input[type="text"]'
    )
    try:
        if single.first.is_visible(timeout=1500):
            try:
                single.first.fill(code)
                return
            except Exception:
                pass
    except Exception:
        pass

    multi = page.locator('input[name^="character_"], input[maxlength="1"], input[data-testid*="code"], input[aria-label*="digit"]')
    try:
        count = multi.count()
    except Exception:
        count = 0
    if count >= len(code):
        for idx, ch in enumerate(code):
            box = multi.nth(idx)
            try:
                box.fill(ch)
            except Exception:
                box.click()
                page.keyboard.type(ch)
        return

    target = single.first
    try:
        if target.is_visible(timeout=1000) and target.is_enabled(timeout=1000):
            target.click(timeout=1500)
            page.keyboard.type(code)
            return
    except Exception:
        pass

    page.evaluate(
        """
        ([selector, value]) => {
          const input = document.querySelector(selector);
          if (!input) return false;
          input.focus();
          input.value = value;
          input.dispatchEvent(new Event('input', { bubbles: true }));
          input.dispatchEvent(new Event('change', { bubbles: true }));
          return true;
        }
        """,
        ['input[name="code"], input[autocomplete="one-time-code"], input[inputmode="numeric"], input[type="tel"], input[type="text"]', code],
    )


def submit_current_form(page: Page, input_selector: str | None = None) -> bool:
    if input_selector:
        try:
            locator = page.locator(input_selector).first
            if locator.is_visible(timeout=1000):
                locator.press("Enter", timeout=1000)
                return True
        except Exception:
            pass
    try:
        submitted = page.evaluate(
            """
            (selector) => {
              const input = selector ? document.querySelector(selector) : null;
              const form = input?.form || document.querySelector('form');
              if (!form) return false;
              if (typeof window.__submitPendingForm === 'function') {
                window.__submitPendingForm();
                return true;
              }
              if (typeof form.requestSubmit === 'function') {
                form.requestSubmit();
                return true;
              }
              form.submit();
              return true;
            }
            """,
            input_selector,
        )
        return bool(submitted)
    except Exception:
        return False


def submit_verification_code(page: Page, code: str) -> None:
    fill_verification_code(page, code)
    if not submit_current_form(page, 'input[name="code"], input[autocomplete="one-time-code"], input[inputmode="numeric"]'):
        click_continue(page)
