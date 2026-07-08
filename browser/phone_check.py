from __future__ import annotations

from playwright.sync_api import Page

from browser.constants import page_text


def _is_phone_challenge_state(url: str, text: str) -> bool:
    url = str(url or "").lower()
    text = str(text or "").lower()
    return (
        "phone number required" in text
        or "add-phone" in url
        or "phone-otp" in url
        or "select-channel" in url
        or "phone-verification" in url
        or "check your phone" in text
        or "enter verification code" in text
        or "verify your phone number" in text
        or "send code via" in text
    )


def is_phone_challenge(page: Page) -> bool:
    return _is_phone_challenge_state(str(page.url or ""), page_text(page))
