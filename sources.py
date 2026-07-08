from __future__ import annotations

"""Account + OTP data sources (DB rows, Outlook Graph / IMAP verification-code reading)."""

from email import message_from_bytes
import imaplib
import json
import socket
import threading
import time
from datetime import datetime
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse
import uuid

import httpx

try:
    import socks as _socks

    _HAS_SOCKS = True
except ImportError:
    _HAS_SOCKS = False

from accounts import AccountRegistry
from accounts import AccountRecord


class OtpProvider:
    def get_email_otp(self, email: str) -> str:
        raise NotImplementedError


def extract_code_from_text(content: str) -> str | None:
    import re

    if not content:
        return None
    match = re.search(r"(?:Verification code|code is|代码为|验证码)[:\s]*(\d{6})", content, re.I)
    if match and match.group(1) != "177010":
        return match.group(1)
    for code in re.findall(r">\s*(\d{6})\s*<|(?<![#&])\b(\d{6})\b", content):
        value = code[0] or code[1]
        if value and value != "177010":
            return value
    return None


IMAP_ONLY_CLIENT_IDS = {
    "9e5f94bc-e8a4-4e73-b8be-63364c29d753",
}

MS_TOKEN_URL = "https://login.microsoftonline.com/common/oauth2/v2.0/token"
GRAPH_SCOPE = "https://graph.microsoft.com/Mail.Read offline_access"
IMAP_SCOPE = "https://outlook.office.com/IMAP.AccessAsUser.All offline_access"
MS_TOKEN_NON_RETRYABLE_MARKERS = (
    "invalid_grant",
    "aadsts",
)

IMAP_HOST = "outlook.office365.com"
IMAP_PORT = 993
IMAP_DEAD_MARKERS = (
    "authenticated but not connected",
)

OPENAI_MESSAGE_MARKERS = (
    "noreply@openai.com",
    "noreply@chatgpt.com",
    "openai.com",
    "chatgpt.com",
    "verify your email",
    "email verification",
    "verify your account",
    "your verification code",
    "your login code",
    "openai 验证码",
    "chatgpt 验证码",
)


def _is_openai_message(sender: str, subject: str) -> bool:
    text = f"{sender}\n{subject}".lower()
    return any(marker in text for marker in OPENAI_MESSAGE_MARKERS)


class _ProxyIMAP4SSL(imaplib.IMAP4_SSL):
    def __init__(self, host: str, port: int = IMAP_PORT, proxy=None, timeout: int = 30):
        self._proxy_cfg = proxy
        self._timeout = timeout
        super().__init__(host, port, timeout=timeout)

    def _create_socket(self, timeout=None):
        if self._proxy_cfg:
            ptype, phost, pport, puser, ppwd = self._proxy_cfg
            sock = _socks.socksocket()
            sock.set_proxy(ptype, phost, pport, True, puser, ppwd)
            sock.settimeout(timeout or self._timeout)
            sock.connect((self.host, self.port))
            return self.ssl_context.wrap_socket(sock, server_hostname=self.host)
        return super()._create_socket(timeout)


class MailOtpReader:
    def __init__(self, persist_refresh_token: Callable[[AccountRecord, str], None] | None = None, proxy_url: str = "") -> None:
        self._persist_refresh_token = persist_refresh_token
        self._proxy_url = str(proxy_url or "").strip()
        self._token_cache: dict[tuple[int, str], tuple[float, str]] = {}

    def _make_http_client(self, *, timeout: float = 30.0, follow_redirects: bool = True) -> httpx.Client:
        return httpx.Client(timeout=timeout, follow_redirects=follow_redirects, proxy=self._proxy_url or None)

    def _is_mailbox_dead_error(self, exc: BaseException) -> bool:
        lowered = str(exc).lower()
        return any(marker in lowered for marker in IMAP_DEAD_MARKERS)

    def _parse_proxy_url(self):
        if not self._proxy_url:
            return None
        if not _HAS_SOCKS:
            raise RuntimeError("IMAP 走代理需要 PySocks")
        parsed = urlparse(self._proxy_url)
        scheme = (parsed.scheme or "http").lower()
        if "socks5" in scheme:
            ptype = _socks.SOCKS5
            default_port = 1080
        elif "socks4" in scheme:
            ptype = _socks.SOCKS4
            default_port = 1080
        else:
            ptype = _socks.HTTP
            default_port = 8080
        if not parsed.hostname:
            raise RuntimeError(f"无法解析代理 URL: {self._proxy_url[:60]}")
        return (ptype, parsed.hostname, parsed.port or default_port, parsed.username, parsed.password)

    def _open_imap_session(self, email_addr: str, access_token: str, *, timeout: int = 30):
        last_dead_error: Exception | None = None
        for attempt in range(3):
            client = _ProxyIMAP4SSL(IMAP_HOST, IMAP_PORT, proxy=self._parse_proxy_url(), timeout=timeout) if self._proxy_url else imaplib.IMAP4_SSL(IMAP_HOST, IMAP_PORT)
            auth_string = f"user={email_addr}\x01auth=Bearer {access_token}\x01\x01"
            try:
                status, _ = client.authenticate("XOAUTH2", lambda _: auth_string.encode("utf-8"))
            except Exception as exc:
                try:
                    client.logout()
                except Exception:
                    pass
                if self._is_mailbox_dead_error(exc):
                    last_dead_error = exc
                    if attempt < 2:
                        time.sleep(15)
                        continue
                    raise RuntimeError(f"imap dead during auth: {exc}") from exc
                raise
            if status != "OK":
                try:
                    client.logout()
                except Exception:
                    pass
                raise RuntimeError("XOAUTH2 认证失败")
            return client
        if last_dead_error is not None:
            raise RuntimeError(f"imap dead during auth: {last_dead_error}")
        raise RuntimeError("open_imap_session exhausted")

    def _cache_key(self, record: AccountRecord, scope_name: str) -> tuple[int, str]:
        return (int(record.source_row), scope_name)

    def _get_cached_access_token(self, record: AccountRecord, scope_name: str) -> str:
        cached = self._token_cache.get(self._cache_key(record, scope_name))
        if not cached:
            return ""
        expires_at, access_token = cached
        if expires_at <= time.time() or not access_token:
            self._token_cache.pop(self._cache_key(record, scope_name), None)
            return ""
        return access_token

    def _cache_access_token(self, record: AccountRecord, scope_name: str, access_token: str, expires_in: int) -> None:
        ttl = max(60, int(expires_in or 1800) - 60)
        self._token_cache[self._cache_key(record, scope_name)] = (time.time() + ttl, access_token)

    def _persist_rotated_refresh_token(self, record: AccountRecord, payload: dict) -> None:
        refresh_token = str(payload.get("refresh_token") or "").strip()
        if not refresh_token or refresh_token == record.refresh_token:
            return
        record.refresh_token = refresh_token
        if self._persist_refresh_token is not None:
            self._persist_refresh_token(record, refresh_token)

    def _exchange_access_token(self, record: AccountRecord, *, scope_name: str, scope_value: str) -> str:
        cached = self._get_cached_access_token(record, scope_name)
        if cached:
            return cached
        started_at = time.monotonic()
        attempt = 0
        while True:
            attempt += 1
            try:
                with self._make_http_client() as client:
                    response = client.post(
                        MS_TOKEN_URL,
                        data={
                            "client_id": record.client_id,
                            "grant_type": "refresh_token",
                            "refresh_token": record.refresh_token,
                            "scope": scope_value,
                        },
                    )
            except (httpx.TimeoutException, httpx.NetworkError, httpx.ProtocolError) as exc:
                elapsed = time.monotonic() - started_at
                if elapsed >= 18.0:
                    raise RuntimeError(f"{scope_name} token refresh network retry budget exhausted after {elapsed:.1f}s: {exc}") from exc
                time.sleep(min(3.0, float(attempt)))
                continue

            if response.status_code == 200:
                payload = response.json()
                break

            body_text = response.text[:200]
            lowered = body_text.lower()
            if response.status_code in (400, 401) and any(marker in lowered for marker in MS_TOKEN_NON_RETRYABLE_MARKERS):
                raise RuntimeError(f"{scope_name} token refresh failed: {response.status_code} {body_text}")

            elapsed = time.monotonic() - started_at
            if elapsed >= 18.0:
                raise RuntimeError(
                    f"{scope_name} token refresh retry budget exhausted after {elapsed:.1f}s: "
                    f"HTTP {response.status_code} {body_text}"
                )
            time.sleep(min(3.0, float(attempt)))

        access_token = str(payload.get("access_token") or "").strip()
        if not access_token:
            raise RuntimeError(f"未返回 {scope_name} access_token: {payload}")
        self._persist_rotated_refresh_token(record, payload)
        self._cache_access_token(record, scope_name, access_token, int(payload.get("expires_in") or 1800))
        return access_token

    def detect_channel(self, record: AccountRecord) -> tuple[str, str]:
        if str(record.client_id or "").strip() in IMAP_ONLY_CLIENT_IDS:
            try:
                self.verify_imap_access(record)
                return "imap", "graph_skipped=imap_only_client_id"
            except Exception as imap_exc:
                raise RuntimeError(f"graph=skipped_for_imap_only_client_id; imap={imap_exc}") from imap_exc
        try:
            self.verify_graph_access(record)
            return "graph", "graph"
        except Exception as graph_exc:
            try:
                self.verify_imap_access(record)
                return "imap", f"graph_failed={graph_exc}"
            except Exception as imap_exc:
                raise RuntimeError(f"graph={graph_exc}; imap={imap_exc}") from imap_exc

    def _exchange_imap_access_token(self, record: AccountRecord) -> str:
        return self._exchange_access_token(
            record,
            scope_name="imap",
            scope_value=IMAP_SCOPE,
        )

    def _exchange_graph_access_token(self, record: AccountRecord) -> str:
        return self._exchange_access_token(
            record,
            scope_name="graph",
            scope_value=GRAPH_SCOPE,
        )

    def verify_graph_access(self, record: AccountRecord) -> None:
        access_token = self._exchange_graph_access_token(record)
        with self._make_http_client() as client:
            response = client.get(
                "https://graph.microsoft.com/v1.0/me/messages?$top=1&$select=subject,receivedDateTime",
                headers={"Authorization": f"Bearer {access_token}"},
            )
        response.raise_for_status()
        payload = response.json()
        if "value" not in payload:
            raise RuntimeError(f"Graph me/messages 返回异常: {payload}")

    def fetch_email_otp(self, record: AccountRecord) -> str | None:
        result = self.fetch_email_otp_graph(record)
        return result[0] if result else None

    def fetch_email_otp_graph(self, record: AccountRecord, after_time: str = "") -> tuple[str, str] | None:
        access_token = self._exchange_graph_access_token(record)
        best_code = None
        best_time = ""
        for url in (
            "https://graph.microsoft.com/v1.0/me/mailFolders/inbox/messages?$top=20&$select=subject,body,receivedDateTime,from&$orderby=receivedDateTime desc",
            "https://graph.microsoft.com/v1.0/me/mailFolders/junkemail/messages?$top=20&$select=subject,body,receivedDateTime,from&$orderby=receivedDateTime desc",
        ):
            with self._make_http_client() as client:
                response = client.get(
                    url,
                    headers={
                        "Authorization": f"Bearer {access_token}",
                        "Prefer": 'outlook.body-content-type="text"',
                    },
                )
            response.raise_for_status()
            items = response.json().get("value", [])
            for item in items:
                sender = (((item.get("from") or {}).get("emailAddress") or {}).get("address") or "").lower()
                subject = str(item.get("subject") or "")
                body = ((item.get("body") or {}).get("content") or "")
                received = str(item.get("receivedDateTime") or "")
                if not _is_openai_message(sender, subject):
                    continue
                if after_time and received and received <= after_time:
                    continue
                code = extract_code_from_text(f"{subject}\n{body}")
                if code and received > best_time:
                    best_code, best_time = code, received
        if best_code:
            return best_code, best_time
        return None

    def fetch_email_otp_imap(self, record: AccountRecord, after_time: str = "") -> str | None:
        from email.utils import parsedate_to_datetime
        access_token = self._exchange_imap_access_token(record)
        client = self._open_imap_session(record.account, access_token)
        try:
            best_code = None
            best_time = ""
            for folder in ("INBOX", "Junk", "Junk Email", "Spam"):
                folder_name = f'"{folder}"' if " " in folder else folder
                status, _ = client.select(folder_name, readonly=True)
                if status != "OK":
                    continue
                status, data = client.search(None, "ALL")
                if status != "OK":
                    continue
                message_ids = [item for item in (data[0] or b"").split() if item][-10:]
                for message_id in reversed(message_ids):
                    status, fetched = client.fetch(message_id, "(BODY.PEEK[])")
                    if status != "OK":
                        raise RuntimeError(f"IMAP fetch failed: {status}")
                    raw_message = b""
                    for part in fetched or []:
                        if isinstance(part, tuple) and len(part) >= 2 and isinstance(part[1], (bytes, bytearray)):
                            raw_message = bytes(part[1])
                            break
                    if not raw_message:
                        continue
                    message = message_from_bytes(raw_message)
                    subject = str(message.get("Subject") or "")
                    sender = str(message.get("From") or "").lower()
                    if not _is_openai_message(sender, subject):
                        continue
                    date_str = str(message.get("Date") or "")
                    received_utc = ""
                    if date_str:
                        try:
                            msg_dt = parsedate_to_datetime(date_str)
                            if msg_dt:
                                received_utc = msg_dt.astimezone().strftime("%Y-%m-%dT%H:%M:%S.000Z")
                        except Exception:
                            pass
                    if after_time and received_utc and received_utc <= after_time:
                        continue
                    body = self._extract_imap_body(message)
                    code = extract_code_from_text(f"{subject}\n{body}")
                    if code and received_utc > best_time:
                        best_code, best_time = code, received_utc
            if best_code:
                return best_code
            return None
        finally:
            try:
                client.logout()
            except Exception:
                pass

    def _extract_imap_body(self, message) -> str:
        if message.is_multipart():
            parts: list[str] = []
            for part in message.walk():
                if part.get_content_maintype() == "multipart":
                    continue
                if str(part.get("Content-Disposition") or "").lower().startswith("attachment"):
                    continue
                payload = part.get_payload(decode=True)
                if payload is None:
                    payload = str(part.get_payload() or "").encode("utf-8", errors="ignore")
                charset = part.get_content_charset() or "utf-8"
                parts.append(payload.decode(charset, errors="ignore"))
            return "\n".join(parts)
        payload = message.get_payload(decode=True)
        if payload is None:
            return str(message.get_payload() or "")
        charset = message.get_content_charset() or "utf-8"
        return payload.decode(charset, errors="ignore")

    def verify_imap_access(self, record: AccountRecord) -> None:
        access_token = self._exchange_imap_access_token(record)
        client = self._open_imap_session(record.account, access_token)
        try:
            status, _mailboxes = client.list()
            if status != "OK":
                raise RuntimeError(f"IMAP list failed: {status}")
        finally:
            try:
                client.logout()
            except Exception:
                pass


class DbAccountSource(OtpProvider):
    def __init__(
        self,
        db_path: str | Path,
        row_index: int = 0,
        fixed_source_row: int | None = None,
        log_name_prefix: str = "account_provider",
        proxy_url: str = "",
    ) -> None:
        self._db_path = Path(db_path)
        self._row_index = row_index
        self._fixed_source_row = fixed_source_row
        self._selected_valid_record: AccountRecord | None = None
        self._log_dir = self._db_path.parent
        self._log_dir.mkdir(parents=True, exist_ok=True)
        self._log_file = self._log_dir / f"{log_name_prefix}_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}.log"
        self._pool = AccountRegistry(self._db_path)
        self._owner_id = f"{socket.gethostname()}:{threading.get_ident()}:{uuid.uuid4().hex[:8]}"
        self._email_client = MailOtpReader(self._persist_refresh_token, proxy_url=proxy_url)
        self._email_channel: str | None = None

    def _persist_refresh_token(self, record: AccountRecord, refresh_token: str) -> None:
        self._pool.update_refresh_token(record.source_row, refresh_token)
        self._write_log("mailbox_refresh_token_rotated", record.source_row, record.account, "rotated")

    def _write_log(self, event: str, row: int, email: str, detail: str) -> None:
        line = json.dumps(
            {
                "ts": datetime.now().isoformat(timespec="seconds"),
                "event": event,
                "row": row,
                "email": email,
                "owner_id": self._owner_id,
                "detail": detail,
            },
            ensure_ascii=False,
        )
        with self._log_file.open("a", encoding="utf-8") as fp:
            fp.write(line + "\n")

    def _resolve_valid_record(self) -> AccountRecord:
        if self._selected_valid_record is not None:
            return self._selected_valid_record

        if self._fixed_source_row is not None:
            record = self._pool.get_account_by_source_row(self._fixed_source_row)
            if record is None:
                raise RuntimeError(f"source_row={self._fixed_source_row} 不存在")
            channel, detail = self._email_client.detect_channel(record)
            self._selected_valid_record = record
            self._email_channel = channel
            self._write_log("selected_fixed", record.source_row, record.account, f"fixed_source_row channel={channel} {detail}")
            return record

        last_error = None
        while True:
            record = self._pool.acquire_account_by_db(self._owner_id, self._row_index)
            if record is None:
                raise RuntimeError(f"未找到可用邮箱，最后错误: {last_error}")
            try:
                channel, detail = self._email_client.detect_channel(record)
                self._selected_valid_record = record
                self._email_channel = channel
                self._write_log("selected", record.source_row, record.account, f"verified_available channel={channel} {detail}")
                return self._selected_valid_record
            except Exception as exc:
                last_error = f"row={record.source_row}, email={record.account}, error={exc}"
                self._pool.mark_bad(record.id, self._owner_id, str(exc))
                self._write_log("skipped", record.source_row, record.account, str(exc))
                self._row_index = record.source_row + 1

    def get_email_otp(self, email: str) -> str:
        record = self._resolve_valid_record()
        last_error = None
        try:
            deadline = time.time() + 300
            while time.time() < deadline:
                code = None
                channel = self._email_channel or "graph"
                if channel == "graph":
                    try:
                        code = self._email_client.fetch_email_otp(record)
                    except Exception as exc:
                        last_error = exc
                        self._write_log("email_channel_fallback", record.source_row, record.account, f"graph_to_imap: {exc}")
                        self._email_client.verify_imap_access(record)
                        self._email_channel = "imap"
                        channel = "imap"
                if code is None and channel == "imap":
                    code = self._email_client.fetch_email_otp_imap(record)
                if code:
                    self._write_log("email_otp_auto", record.source_row, record.account, code)
                    return code
                time.sleep(3)
        except Exception as exc:
            last_error = exc
            self._write_log("email_otp_auto_failed", record.source_row, record.account, str(exc))
        if last_error is not None:
            raise RuntimeError(f"邮箱不可收件: {last_error}")
        raise RuntimeError(f"邮箱未收到验证码: {email}")
