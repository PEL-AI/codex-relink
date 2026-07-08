from __future__ import annotations

"""Protocol-only Codex OAuth renewal: passwordless flow with PoW + email OTP."""

import hashlib
import json
import logging
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Any
from urllib.parse import parse_qs, urlparse

from curl_cffi import requests

from core.challenge import solve_pow
from core.helpers import (
    AUTH_BASE,
    CODEX_CLIENT_ID,
    CODEX_OAUTH_REDIRECT_URI,
    FIREFOX_FINGERPRINT,
    _base64url,
    _get_cookie_value,
    _make_trace_headers,
    read_session_context,
    sleep_human_delay,
)

log = logging.getLogger(__name__)


@dataclass
class RenewOutcome:
    callback_url: str
    code: str
    state: str
    tokens: dict
    email: str
    workspace_id: str


def make_oauth_request() -> tuple[str, str, str]:
    state = secrets.token_hex(32)
    code_verifier = secrets.token_hex(64)
    code_challenge = _base64url(hashlib.sha256(code_verifier.encode("utf-8")).digest())
    from urllib.parse import urlencode
    params = {
        "response_type": "code",
        "client_id": CODEX_CLIENT_ID,
        "redirect_uri": CODEX_OAUTH_REDIRECT_URI,
        "scope": "openid profile email offline_access",
        "state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": "S256",
        "id_token_add_organizations": "true",
        "codex_cli_simplified_flow": "true",
    }
    auth_url = f"{AUTH_BASE}/oauth/authorize?{urlencode(params)}"
    return auth_url, state, code_verifier


def _make_session(proxy: str = "") -> requests.Session:
    session = requests.Session(impersonate="firefox135")
    if proxy:
        session.proxies = {"http": proxy, "https": proxy}
    session.headers.update({
        "user-agent": FIREFOX_FINGERPRINT.user_agent,
        "accept-language": FIREFOX_FINGERPRINT.accept_language,
    })
    session.verify = False
    return session


def _inject_pow_cookie(session: requests.Session, user_agent: str = "") -> str:
    user_agent = user_agent or FIREFOX_FINGERPRINT.user_agent
    pow_token = solve_pow(user_agent)
    session.cookies.set("oai-sc", pow_token, domain=".openai.com", path="/")
    log.info("oai-sc PoW cookie injected (%d chars)", len(pow_token))
    return pow_token


def _init_oauth(session: requests.Session, auth_url: str, pow_token: str = "") -> str:
    headers = {
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "accept-language": FIREFOX_FINGERPRINT.accept_language,
        "user-agent": FIREFOX_FINGERPRINT.user_agent,
        "upgrade-insecure-requests": "1",
    }
    if pow_token:
        headers["openai-sentinel-token"] = pow_token
    sleep_human_delay("before_codex_authorize")
    resp = session.get(auth_url, headers=headers, allow_redirects=True, timeout=60, verify=False)
    if resp.status_code != 200:
        raise RuntimeError(f"init_oauth failed: {resp.status_code} {resp.text[:500]}")
    cookie_value = _get_cookie_value(session, "oai-client-auth-session", "auth.openai.com") or _get_cookie_value(
        session, "oai-client-auth-session"
    )
    if not cookie_value:
        raise RuntimeError("init_oauth: no oai-client-auth-session cookie")
    return str(cookie_value)


def _submit_email(session: requests.Session, email: str, pow_token: str = "") -> dict:
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "origin": AUTH_BASE,
        "referer": f"{AUTH_BASE}/log-in",
        "user-agent": FIREFOX_FINGERPRINT.user_agent,
        **_make_trace_headers(),
    }
    if pow_token:
        headers["openai-sentinel-token"] = pow_token
    sleep_human_delay("before_auth_session")
    resp = session.post(
        f"{AUTH_BASE}/api/accounts/authorize/continue",
        headers=headers,
        json={"username": {"kind": "email", "value": email}},
        timeout=60,
        verify=False,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"submit_email failed: {resp.status_code} {resp.text[:500]}")
    new_cookie = _get_cookie_value(session, "oai-client-auth-session", "auth.openai.com") or _get_cookie_value(
        session, "oai-client-auth-session"
    )
    if new_cookie:
        _update_session_cookie(session, new_cookie)
    return resp.json()


def _send_passwordless_otp(session: requests.Session, pow_token: str = "") -> dict:
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "origin": AUTH_BASE,
        "referer": f"{AUTH_BASE}/log-in/password",
        "user-agent": FIREFOX_FINGERPRINT.user_agent,
        **_make_trace_headers(),
    }
    if pow_token:
        headers["openai-sentinel-token"] = pow_token
    sleep_human_delay("before_email_verification_page")
    resp = session.post(
        f"{AUTH_BASE}/api/accounts/passwordless/send-otp",
        headers=headers,
        json=None,
        timeout=60,
        verify=False,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"send_otp failed: {resp.status_code} {resp.text[:500]}")
    new_cookie = _get_cookie_value(session, "oai-client-auth-session", "auth.openai.com") or _get_cookie_value(
        session, "oai-client-auth-session"
    )
    if new_cookie:
        _update_session_cookie(session, new_cookie)
    return resp.json()


def _validate_email_otp(session: requests.Session, code: str) -> dict:
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "origin": AUTH_BASE,
        "referer": f"{AUTH_BASE}/email-verification",
        "user-agent": FIREFOX_FINGERPRINT.user_agent,
        **_make_trace_headers(),
    }
    sleep_human_delay("before_email_otp_validate")
    resp = session.post(
        f"{AUTH_BASE}/api/accounts/email-otp/validate",
        headers=headers,
        json={"code": code},
        timeout=60,
        verify=False,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"validate_otp failed: {resp.status_code} {resp.text[:500]}")
    new_cookie = _get_cookie_value(session, "oai-client-auth-session", "auth.openai.com") or _get_cookie_value(
        session, "oai-client-auth-session"
    )
    if new_cookie:
        _update_session_cookie(session, new_cookie)
    return resp.json()


def _select_workspace(session: requests.Session, workspace_id: str) -> dict:
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "origin": AUTH_BASE,
        "referer": f"{AUTH_BASE}/sign-in-with-chatgpt/codex/consent",
        "user-agent": FIREFOX_FINGERPRINT.user_agent,
        **_make_trace_headers(),
    }
    sleep_human_delay("before_workspace_select")
    resp = session.post(
        f"{AUTH_BASE}/api/accounts/workspace/select",
        headers=headers,
        json={"workspace_id": workspace_id},
        timeout=60,
        verify=False,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"select_workspace failed: {resp.status_code} {resp.text[:500]}")
    new_cookie = _get_cookie_value(session, "oai-client-auth-session", "auth.openai.com") or _get_cookie_value(
        session, "oai-client-auth-session"
    )
    if new_cookie:
        _update_session_cookie(session, new_cookie)
    return resp.json()


def _follow_consent_redirect(session: requests.Session, continue_url_or_login_verifier: str) -> str:
    headers = {
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "user-agent": FIREFOX_FINGERPRINT.user_agent,
        "upgrade-insecure-requests": "1",
    }

    sleep_human_delay("before_authorize_follow")
    resp = session.get(continue_url_or_login_verifier, headers=headers, allow_redirects=False, timeout=60, verify=False)

    for _ in range(5):
        if resp.status_code not in (301, 302, 303, 307, 308):
            break
        location = resp.headers.get("location", "")
        if not location:
            break
        if location.startswith("http://localhost:"):
            return location
        resp = session.get(location, headers=headers, allow_redirects=False, timeout=60, verify=False)

    final_url = str(resp.url) if hasattr(resp, "url") else ""
    if not final_url.startswith("http://localhost:"):
        resp = session.get(continue_url_or_login_verifier, headers=headers, allow_redirects=True, timeout=60, verify=False)
        final_url = str(resp.url)

    if not final_url.startswith("http://localhost:"):
        raise RuntimeError(f"consent redirect did not reach localhost callback, final_url={final_url}, status={resp.status_code}")
    return final_url


def _poll_email_otp(
    otp_fetcher: Callable[[], tuple[str | None, str | None]],
    *,
    attempts: int,
    interval_seconds: int,
    phase: str,
) -> str:
    for attempt in range(attempts):
        otp_candidate, otp_timestamp = otp_fetcher()
        if otp_candidate:
            log.info("OTP fetched during %s on attempt %d: %s (%s)", phase, attempt + 1, otp_candidate, otp_timestamp or "")
            return otp_candidate
        log.info("OTP not yet available during %s, retrying in %ss (attempt %d/%d)", phase, interval_seconds, attempt + 1, attempts)
        time.sleep(interval_seconds)
    return ""


def _reset_otp_fetcher_baseline(otp_fetcher: Callable[[], tuple[str | None, str | None]]) -> None:
    resetter = getattr(otp_fetcher, "reset_baseline", None)
    if callable(resetter):
        resetter(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"))


def _update_session_cookie(session: requests.Session, cookie_value: str) -> None:
    for cookie in session.cookies.jar:
        if cookie.name == "oai-client-auth-session":
            session.cookies.jar.clear(cookie.domain, cookie.path, cookie.name)
    session.cookies.set("oai-client-auth-session", cookie_value, domain="auth.openai.com")


def _extract_context(cookie_value: str) -> dict:
    return read_session_context(cookie_value)


def _pick_workspace(context: dict, preferred_workspace_id: str = "") -> str:
    workspaces = context.get("workspaces") or []
    if not workspaces:
        raise RuntimeError(f"no workspaces in context: {json.dumps(context, ensure_ascii=False)[:500]}")
    available_ids = [str((w or {}).get("id") or "").strip() for w in workspaces if (w or {}).get("id")]
    workspace_id = preferred_workspace_id.strip()
    if workspace_id and workspace_id not in available_ids:
        workspace_id = ""
    if not workspace_id:
        personal = next((w for w in workspaces if str((w or {}).get("kind") or "").strip() == "personal"), None)
        if personal is not None:
            workspace_id = str(personal.get("id") or "").strip()
    if not workspace_id and available_ids:
        workspace_id = available_ids[0]
    if not workspace_id:
        raise RuntimeError(f"no workspace_id available: {json.dumps(workspaces, ensure_ascii=False)[:500]}")
    return workspace_id


def renew_codex_session(
    email: str,
    otp_code: str = "",
    proxy: str = "",
    preferred_workspace_id: str = "",
    otp_fetcher: Callable[[], tuple[str | None, str | None]] | None = None,
) -> RenewOutcome:
    auth_url, state, code_verifier = make_oauth_request()
    session = _make_session(proxy)

    pow_token = _inject_pow_cookie(session)

    auth_session_cookie = _init_oauth(session, auth_url, pow_token)
    context = _extract_context(auth_session_cookie)

    email_result = _submit_email(session, email, pow_token)
    page_type = (email_result.get("page") or {}).get("type", "")
    log.info("submit_email page_type=%s", page_type)

    response_session = email_result.get("oai-client-auth-session") or {}
    if response_session:
        context = response_session
    else:
        new_cookie = _get_cookie_value(session, "oai-client-auth-session", "auth.openai.com") or _get_cookie_value(
            session, "oai-client-auth-session"
        )
        if new_cookie:
            context = _extract_context(new_cookie)

    if page_type == "login_password":
        otp_result = _send_passwordless_otp(session, pow_token)
        page_type = (otp_result.get("page") or {}).get("type", "")
        log.info("send_otp page_type=%s", page_type)

        if otp_fetcher is not None:
            sleep_human_delay("before_email_otp_validate")
            otp_code = _poll_email_otp(otp_fetcher, attempts=36, interval_seconds=5, phase="initial_wait")
            if not otp_code:
                log.info("OTP not received within initial wait window, resending once")
                resend_result = _send_passwordless_otp(session, pow_token)
                _reset_otp_fetcher_baseline(otp_fetcher)
                resend_page_type = (resend_result.get("page") or {}).get("type", "")
                if resend_page_type:
                    page_type = resend_page_type
                otp_code = _poll_email_otp(otp_fetcher, attempts=12, interval_seconds=5, phase="resend_wait")
            if not otp_code:
                raise RuntimeError("OTP fetcher did not return a code within timeout (240s, resend=1)")

    if page_type == "email_otp_verification":
        if not otp_code:
            raise RuntimeError("passwordless flow requires otp_code or otp_fetcher, but neither provided")
        validate_result = _validate_email_otp(session, otp_code)
        page_type = (validate_result.get("page") or {}).get("type", "")
        log.info("validate_otp page_type=%s", page_type)
        if page_type == "phone_otp_select_channel":
            raise RuntimeError("phone_verification_required")
        response_session = validate_result.get("oai-client-auth-session") or {}
        if response_session.get("workspaces"):
            context = response_session
            log.info("context from response body: workspaces=%d", len(context.get("workspaces") or []))
        else:
            new_cookie = _get_cookie_value(session, "oai-client-auth-session", "auth.openai.com") or _get_cookie_value(
                session, "oai-client-auth-session"
            )
            if new_cookie:
                context = _extract_context(new_cookie)
    elif page_type not in ("sign_in_with_chatgpt_codex_consent",):
        if page_type != "login_password":
            raise RuntimeError(f"unexpected page type: {page_type}, result={json.dumps(email_result, ensure_ascii=False)[:500]}")

    unified_sessions = context.get("unified_sessions") or []
    if not unified_sessions:
        from core.helpers import collect_session_ids
        fallback_ids = collect_session_ids(session)
        if fallback_ids:
            unified_sessions = [{"id": sid, "username": {"value": email.strip(), "kind": "email"}} for sid in fallback_ids]

    if unified_sessions:
        from core.oauth_steps import pick_session
        selected = unified_sessions[0]
        log.info("selecting unified_session: %s", selected.get("id", ""))
        pick_session(session, str(selected.get("id") or "").strip())
        refreshed_cookie = _get_cookie_value(session, "oai-client-auth-session", "auth.openai.com") or _get_cookie_value(
            session, "oai-client-auth-session"
        )
        if refreshed_cookie:
            context = _extract_context(refreshed_cookie)
            log.info("context after session select: workspaces=%d", len(context.get("workspaces") or []))

    workspace_id = _pick_workspace(context, preferred_workspace_id)
    workspace_result = _select_workspace(session, workspace_id)
    continue_url = str(workspace_result.get("continue_url") or "").strip()
    if not continue_url:
        raise RuntimeError(f"workspace/select did not return continue_url: {json.dumps(workspace_result, ensure_ascii=False)[:500]}")

    callback_url = _follow_consent_redirect(session, continue_url)
    parsed_result = _parse_callback_url(callback_url, state)
    code = parsed_result["code"]

    from core.oauth_steps import redeem_oauth_code
    token_result = redeem_oauth_code(code, code_verifier, proxy=proxy)
    tokens = {
        "access_token": token_result.get("access_token", ""),
        "refresh_token": token_result.get("refresh_token", ""),
        "id_token": token_result.get("id_token", ""),
    }

    return RenewOutcome(
        callback_url=callback_url,
        code=code,
        state=parsed_result.get("state", ""),
        tokens=tokens,
        email=email,
        workspace_id=workspace_id,
    )


def _parse_callback_url(callback_url: str, expected_state: str) -> dict:
    params = parse_qs(urlparse(callback_url).query)
    code = str((params.get("code") or [""])[0]).strip()
    state = str((params.get("state") or [""])[0]).strip()
    if not code:
        raise RuntimeError(f"callback URL missing code: {callback_url}")
    if state != expected_state:
        raise RuntimeError(f"state mismatch: expected={expected_state}, got={state}")
    return {"callback_url": callback_url, "code": code, "state": state}
