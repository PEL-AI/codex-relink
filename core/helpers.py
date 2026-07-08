from __future__ import annotations

"""Low-level OAuth helpers: JWT decode, cookie access, trace headers, pacing."""

import base64
import hashlib
import json
import random
import secrets
import time
from dataclasses import dataclass

from curl_cffi import requests

from browser.constants import AUTH_BASE
from browser.constants import CODEX_CLIENT_ID
from fingerprint import FIREFOX_FINGERPRINT

CODEX_OAUTH_REDIRECT_URI = "http://localhost:1455/auth/callback"
CHATGPT_USER_SETTINGS_API = "https://chatgpt.com/backend-api/settings/user"
HUMAN_DELAY_RANGES = {
    "before_signin_openai": (1.2, 2.8),
    "before_authorize_follow": (1.5, 3.2),
    "before_email_verification_page": (1.0, 2.2),
    "before_password_page": (1.1, 2.6),
    "before_password_verify": (2.0, 4.5),
    "before_email_otp_validate": (2.2, 4.8),
    "before_chatgpt_callback": (1.0, 2.5),
    "before_auth_session": (0.8, 1.8),
    "before_codex_authorize": (1.5, 3.0),
    "before_session_select": (1.2, 2.6),
    "before_workspace_select": (1.2, 2.8),
    "before_codex_token_exchange": (0.8, 1.8),
}


@dataclass
class OAuthRequest:
    auth_url: str
    state: str
    code_verifier: str


def _base64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode_jwt_like_payload(value: str) -> dict:
    token = str(value or "").strip()
    if not token:
        return {}
    payload = token.split(".", 1)[0]
    padding = "=" * (-len(payload) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(payload + padding).decode("utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _decode_jwt_segment_payload(value: str, segment_index: int) -> dict:
    token = str(value or "").strip()
    if not token:
        return {}
    parts = token.split(".")
    if len(parts) <= segment_index:
        return {}
    payload = parts[segment_index]
    padding = "=" * (-len(payload) % 4)
    try:
        data = json.loads(base64.urlsafe_b64decode(payload + padding).decode("utf-8"))
    except Exception:
        return {}
    return data if isinstance(data, dict) else {}


def _get_cookie_value(session: requests.Session, name: str, domain_contains: str = "") -> str:
    candidates: list[tuple[int, str]] = []
    for cookie in session.cookies.jar:
        if cookie.name != name:
            continue
        domain = str(cookie.domain or "")
        if domain_contains and domain_contains not in domain:
            continue
        score = 1 if domain.startswith(".") else 2
        candidates.append((score, str(cookie.value or "")))
    if not candidates:
        return ""
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def _make_trace_headers() -> dict[str, str]:
    trace_id = secrets.token_hex(8)
    parent_id = secrets.token_hex(8)
    return {
        "traceparent": f"00-{secrets.token_hex(16)}-{parent_id}-01",
        "tracestate": "dd=s:1;o:rum",
        "x-datadog-origin": "rum",
        "x-datadog-parent-id": str(int(parent_id, 16)),
        "x-datadog-sampling-priority": "1",
        "x-datadog-trace-id": str(int(trace_id, 16)),
    }


def _extract_json_response_body(resp) -> dict:
    try:
        data = resp.json()
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def sleep_human_delay(stage: str) -> None:
    delay_range = HUMAN_DELAY_RANGES.get(stage)
    if not delay_range:
        return
    time.sleep(random.uniform(*delay_range))


def read_session_context(cookie_value: str) -> dict:
    payload = _decode_jwt_like_payload(cookie_value)
    unified_sessions = payload.get("unified_sessions") or []
    workspaces = payload.get("workspaces") or []
    return {
        "session_id": str(payload.get("session_id") or "").strip(),
        "email": str(payload.get("email") or "").strip(),
        "name": str(payload.get("name") or "").strip(),
        "unified_sessions": unified_sessions if isinstance(unified_sessions, list) else [],
        "workspaces": workspaces if isinstance(workspaces, list) else [],
    }


def collect_session_ids(session: requests.Session) -> list[str]:
    manifest_cookie = _get_cookie_value(session, "unified_session_manifest", "auth.openai.com")
    manifest_payload = _decode_jwt_segment_payload(manifest_cookie, 1)
    names = manifest_payload.get("names") or []
    if not isinstance(names, list):
        return []

    results: list[str] = []
    seen: set[str] = set()
    for name in names:
        cookie_name = str(name or "").strip()
        if not cookie_name:
            continue
        usc_cookie = _get_cookie_value(session, cookie_name, "auth.openai.com")
        usc_payload = _decode_jwt_segment_payload(usc_cookie, 1)
        unified_session_id = str(usc_payload.get("encrypted_authenticated_data") or "").strip()
        if unified_session_id and unified_session_id not in seen:
            seen.add(unified_session_id)
            results.append(unified_session_id)
    return results
