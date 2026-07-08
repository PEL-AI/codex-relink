from __future__ import annotations

"""Discrete Codex OAuth steps: authorize, session/workspace select, code exchange."""

import hashlib
import json
import secrets
from urllib.parse import parse_qs, urlencode, urlparse

import httpx
from curl_cffi import requests

from core.helpers import AUTH_BASE
from core.helpers import CODEX_CLIENT_ID
from core.helpers import CODEX_OAUTH_REDIRECT_URI
from core.helpers import OAuthRequest
from core.helpers import FIREFOX_FINGERPRINT
from core.helpers import _base64url
from core.helpers import _get_cookie_value
from core.helpers import _make_trace_headers
from core.helpers import read_session_context
from core.helpers import collect_session_ids
from core.helpers import sleep_human_delay


def make_oauth_request() -> OAuthRequest:
    state = secrets.token_hex(32)
    code_verifier = secrets.token_hex(64)
    code_challenge = _base64url(hashlib.sha256(code_verifier.encode("utf-8")).digest())
    query = urlencode(
        {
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
    )
    return OAuthRequest(auth_url=f"{AUTH_BASE}/oauth/authorize?{query}", state=state, code_verifier=code_verifier)


def begin_authorize(session: requests.Session, auth_url: str) -> str:
    headers = {
        "accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
        "accept-language": FIREFOX_FINGERPRINT.accept_language,
        "user-agent": FIREFOX_FINGERPRINT.user_agent,
        "upgrade-insecure-requests": "1",
    }
    sleep_human_delay("before_codex_authorize")
    resp = session.get(auth_url, headers=headers, allow_redirects=True, timeout=60, verify=False)
    if resp.status_code != 200:
        raise RuntimeError(f"初始化 oauth/authorize 失败: {resp.status_code} {resp.text[:1000]}")
    cookie_value = _get_cookie_value(session, "oai-client-auth-session", "auth.openai.com") or _get_cookie_value(
        session, "oai-client-auth-session"
    )
    if not cookie_value:
        raise RuntimeError("初始化 oauth/authorize 后未拿到 oai-client-auth-session cookie")
    return str(cookie_value)


def pick_session(session: requests.Session, unified_session_id: str) -> dict:
    headers = {
        "accept": "application/json",
        "content-type": "application/json",
        "origin": AUTH_BASE,
        "referer": f"{AUTH_BASE}/choose-an-account",
        "user-agent": FIREFOX_FINGERPRINT.user_agent,
        **_make_trace_headers(),
    }
    sleep_human_delay("before_session_select")
    resp = session.post(
        f"{AUTH_BASE}/api/accounts/session/select",
        headers=headers,
        json={"session_id": unified_session_id},
        timeout=60,
        verify=False,
    )
    if resp.status_code != 200:
        raise RuntimeError(f"session/select 失败: {resp.status_code} {resp.text[:1000]}")
    return resp.json()


def pick_workspace(session: requests.Session, workspace_id: str) -> dict:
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
        raise RuntimeError(f"workspace/select 失败: {resp.status_code} {resp.text[:1000]}")
    return resp.json()


def _resolve_unified_sessions(session: requests.Session, context: dict, preferred_email: str) -> list[dict]:
    unified_sessions = context["unified_sessions"]
    if unified_sessions:
        return unified_sessions

    fallback_ids = collect_session_ids(session)
    if not fallback_ids:
        return []
    return [{"id": session_id, "username": {"value": preferred_email.strip(), "kind": "email"}} for session_id in fallback_ids]


def _pick_unified_session(unified_sessions: list[dict], preferred_email: str) -> dict | None:
    if preferred_email:
        normalized_email = preferred_email.strip().lower()
        for item in unified_sessions:
            username = ((item.get("username") or {}).get("value") or "").strip().lower()
            if username == normalized_email:
                return item
    return unified_sessions[0] if unified_sessions else None


def _refresh_context_after_session_select(session: requests.Session, context: dict) -> tuple[dict, list[dict]]:
    new_cookie = _get_cookie_value(session, "oai-client-auth-session", "auth.openai.com") or _get_cookie_value(
        session, "oai-client-auth-session"
    )
    if not new_cookie:
        return context, context["workspaces"]
    new_context = read_session_context(new_cookie)
    return new_context, new_context["workspaces"]


def _choose_workspace_id(workspaces: list[dict], preferred_workspace_id: str, context: dict) -> str:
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
        raise RuntimeError(f"未找到可用于 Codex 授权的 workspace_id; session_context={json.dumps(context, ensure_ascii=False)}")
    return workspace_id


def resume_with_session(
    session: requests.Session,
    auth_session_cookie_value: str,
    *,
    auth_url: str = "",
    preferred_email: str = "",
    preferred_workspace_id: str = "",
) -> dict:
    cookie_value = auth_session_cookie_value
    if auth_url:
        cookie_value = begin_authorize(session, auth_url)

    context = read_session_context(cookie_value)
    unified_sessions = _resolve_unified_sessions(session, context, preferred_email)
    workspaces = context["workspaces"]

    selected_session = _pick_unified_session(unified_sessions, preferred_email)
    if selected_session is not None:
        pick_session(session, str(selected_session.get("id") or "").strip())
        context, workspaces = _refresh_context_after_session_select(session, context)

    workspace_id = _choose_workspace_id(workspaces, preferred_workspace_id, context)
    result = pick_workspace(session, workspace_id)
    continue_url = str(result.get("continue_url") or "").strip()
    if not continue_url:
        raise RuntimeError(f"workspace/select 未返回 continue_url: {result}")
    return {"workspace_id": workspace_id, "continue_url": continue_url, "payload": result}


def redeem_oauth_code(code: str, code_verifier: str, redirect_uri: str = CODEX_OAUTH_REDIRECT_URI, proxy: str = "") -> dict:
    with httpx.Client(timeout=30.0, follow_redirects=True, proxy=proxy or None, verify=False) as client:
        sleep_human_delay("before_codex_token_exchange")
        response = client.post(
            f"{AUTH_BASE}/oauth/token",
            headers={"content-type": "application/x-www-form-urlencoded", "user-agent": "codex-cli/0.91.0"},
            data={
                "grant_type": "authorization_code",
                "client_id": CODEX_CLIENT_ID,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": code_verifier,
            },
        )
        if not response.is_success:
            raise RuntimeError(f"codex oauth/token 交换失败: {response.status_code} {response.text}")
        return response.json()


def parse_callback(value: str) -> dict:
    raw = str(value or "").strip()
    if not raw:
        raise RuntimeError("缺少回调链接或授权码")
    if raw.startswith("http://") or raw.startswith("https://"):
        parsed = urlparse(raw)
        params = parse_qs(parsed.query)
        code = str((params.get("code") or [""])[0]).strip()
        state = str((params.get("state") or [""])[0]).strip()
        if not code:
            raise RuntimeError(f"回调链接中缺少 code: {raw}")
        return {"callback_url": raw, "code": code, "state": state}
    return {"callback_url": "", "code": raw, "state": ""}
