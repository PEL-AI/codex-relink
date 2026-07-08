from __future__ import annotations

"""Batch orchestration: worker pool, per-account renew jobs, live logs and sub2 export."""

import base64
import json
from queue import Empty
from queue import Queue
import secrets
import sqlite3
import threading
import time
import traceback
from dataclasses import dataclass
from datetime import datetime
from datetime import timedelta
from pathlib import Path

import httpx
import yaml

PROJECT_ROOT = Path(__file__).resolve().parent

from accounts import AccountRegistry
from accounts import AccountRecord
from sources import DbAccountSource
from sources import MailOtpReader
from proxy import load_group_display_entries
from proxy import ProxyPool
from proxy import RUNTIME_MIHOmo_BIN
from proxy import ensure_runtime_mihomo
from proxy import resolve_mihomo_binary
from core.session_renew import renew_codex_session
from core.helpers import CHATGPT_USER_SETTINGS_API
from fingerprint import CHROME_FINGERPRINT



DEFAULT_PROXY_CONFIG = str(PROJECT_ROOT / "runtime" / "proxy_config.yaml")
DEFAULT_PROXY_GROUP = "US"
DEFAULT_BASE_PORT = 27920
DEFAULT_WORKERS = 2
NOW_FMT = "%Y-%m-%d %H:%M:%S"


def _now() -> str:
    return datetime.now().strftime(NOW_FMT)


def _sub2_exported_at() -> str:
    now_ns = time.time_ns()
    seconds, nanos = divmod(now_ns, 1_000_000_000)
    dt = datetime.utcfromtimestamp(seconds)
    return f"{dt.strftime('%Y-%m-%dT%H:%M:%S')}.{nanos:09d}Z"


def _decode_jwt_payload(token: str) -> dict:
    raw = str(token or "").strip()
    if not raw:
        return {}
    parts = raw.split(".")
    if len(parts) < 2:
        return {}
    payload = parts[1]
    payload += "=" * (-len(payload) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(payload.encode("utf-8")).decode("utf-8"))
    except Exception:
        return {}


def _extract_auth_claims(access_token: str, id_token: str) -> dict:
    access_payload = _decode_jwt_payload(access_token)
    id_payload = _decode_jwt_payload(id_token)
    auth = access_payload.get("https://api.openai.com/auth") or id_payload.get("https://api.openai.com/auth") or {}
    profile = access_payload.get("https://api.openai.com/profile") or id_payload.get("https://api.openai.com/profile") or {}
    return {
        "email": profile.get("email") or id_payload.get("email") or "",
        "expires_at": int(access_payload.get("exp") or 0) or None,
        "chatgpt_user_id": str(auth.get("chatgpt_user_id") or "").strip() or None,
        "chatgpt_account_id": str(auth.get("chatgpt_account_id") or "").strip() or None,
        "organization_id": str(auth.get("organization_id") or "").strip() or None,
        "plan_type": str(auth.get("chatgpt_plan_type") or "").strip() or None,
    }


@dataclass
class PathLayout:
    root: Path
    db_path: Path
    log_dir: Path
    export_dir: Path


class RenewStore:
    def __init__(self, runtime_dir: Path) -> None:
        self._paths = PathLayout(
            root=runtime_dir,
            db_path=runtime_dir / "renew.db",
            log_dir=runtime_dir / "logs",
            export_dir=runtime_dir / "exports",
        )
        self._paths.root.mkdir(parents=True, exist_ok=True)
        self._paths.log_dir.mkdir(parents=True, exist_ok=True)
        self._paths.export_dir.mkdir(parents=True, exist_ok=True)
        AccountRegistry(self._paths.db_path)
        self._init_extra_columns()

    @property
    def db_path(self) -> Path:
        return self._paths.db_path

    @property
    def log_dir(self) -> Path:
        return self._paths.log_dir

    @property
    def export_dir(self) -> Path:
        return self._paths.export_dir

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._paths.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_extra_columns(self) -> None:
        with self._connect() as conn:
            columns = {row[1] for row in conn.execute("PRAGMA table_info(accounts)").fetchall()}
            extra = {
                "mailbox_email_password": "TEXT",
                "oauth_client_id": "TEXT",
                "plan_type": "TEXT",
                "organization_id": "TEXT",
                "chatgpt_user_id": "TEXT",
                "chatgpt_account_id": "TEXT",
                "oauth_expires_at": "INTEGER",
                "imported_at": "TEXT",
                "codex_5h_used_percent": "REAL",
                "codex_5h_reset_at": "TEXT",
                "codex_7d_used_percent": "REAL",
                "codex_7d_reset_at": "TEXT",
                "codex_usage_updated_at": "TEXT",
                "subscription_plan": "TEXT",
                "subscription_expires_at": "TEXT",
            }
            for name, definition in extra.items():
                if name not in columns:
                    conn.execute(f"ALTER TABLE accounts ADD COLUMN {name} {definition}")

    def append_import(self, file_path: Path) -> dict:
        lines = file_path.read_text(encoding="utf-8").splitlines()
        with self._connect() as conn:
            next_source_row = int(conn.execute("SELECT COALESCE(MAX(source_row), -1) + 1 FROM accounts").fetchone()[0])
            imported = 0
            for line in lines:
                raw = line.strip()
                if not raw:
                    continue
                parts = [part.strip() for part in raw.split("----", 4)]
                # 必需 4 段(邮箱四件套); 第 5 段 GPT 密码可选(续期走 passwordless 不用它)
                if len(parts) < 4 or not all(parts[:4]):
                    continue
                email, mailbox_password, mailbox_client_id, graph_refresh_token = parts[:4]
                gpt_password = parts[4] if len(parts) >= 5 else ""
                existing = conn.execute(
                    """
                    SELECT id, status
                    FROM accounts
                    WHERE LOWER(COALESCE(NULLIF(openai_email, ''), account)) = LOWER(?)
                    ORDER BY id DESC
                    LIMIT 1
                    """,
                    (email,),
                ).fetchone()
                if existing is not None:
                    conn.execute(
                        """
                        UPDATE accounts
                        SET source_file = ?,
                            account = ?,
                            password = ?,
                            client_id = ?,
                            refresh_token = ?,
                            openai_email = ?,
                            openai_password = ?,
                            mailbox_email_password = ?,
                            oauth_client_id = ?,
                            imported_at = ?
                        WHERE id = ?
                        """,
                        (
                            str(file_path.resolve()),
                            email,
                            mailbox_password,
                            mailbox_client_id,
                            graph_refresh_token,
                            email,
                            gpt_password,
                            mailbox_password,
                            "app_EMoamEEZ73f0CkXaXp7hrann",
                            _now(),
                            existing["id"],
                        ),
                    )
                    continue
                conn.execute(
                    """
                    INSERT INTO accounts (
                      source_file, source_row, account, password, client_id, refresh_token, status,
                      openai_email, openai_password, mailbox_email_password, oauth_client_id,
                      codex_access_token, codex_refresh_token, codex_id_token,
                      plan_type, organization_id, chatgpt_user_id, chatgpt_account_id,
                      oauth_expires_at, imported_at, checked_at, attempt_count
                    ) VALUES (?, ?, ?, ?, ?, ?, 'available', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                    """,
                    (
                        str(file_path.resolve()),
                        next_source_row + imported,
                        email,
                        mailbox_password,
                        mailbox_client_id,
                        graph_refresh_token,
                        email,
                        gpt_password,
                        mailbox_password,
                        "app_EMoamEEZ73f0CkXaXp7hrann",
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        None,
                        _now(),
                        _now(),
                    ),
                )
                imported += 1
        return self.summary()

    def clear_accounts(self) -> dict:
        with self._connect() as conn:
            conn.execute("DELETE FROM accounts")
        return self.summary()

    def list_accounts(self, *, page: int = 1, page_size: int = 20) -> dict:
        page = max(1, int(page))
        page_size = max(1, min(int(page_size), 200))
        offset = (page - 1) * page_size
        with self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]
            rows = conn.execute(
                """
                SELECT id, source_row, account, status, openai_email, plan_type,
                       chatgpt_account_id, chatgpt_user_id, organization_id, oauth_expires_at,
                       codex_refresh_token, last_error, imported_at, checked_at,
                       codex_5h_used_percent, codex_5h_reset_at,
                       codex_7d_used_percent, codex_7d_reset_at,
                       codex_usage_updated_at,
                       subscription_plan, subscription_expires_at
                FROM accounts
                ORDER BY
                    CASE WHEN status = 'in_use' THEN 0 ELSE 1 END,
                    CASE WHEN checked_at IS NULL OR checked_at = '' THEN 1 ELSE 0 END,
                    checked_at DESC,
                    source_row ASC
                LIMIT ? OFFSET ?
                """
            , (page_size, offset)).fetchall()
        return {
            "items": [dict(row) for row in rows],
            "pagination": {
                "page": page,
                "page_size": page_size,
                "total": total,
                "pages": (total + page_size - 1) // page_size,
            },
        }

    def list_all_accounts(self) -> list[dict]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT id, source_row, account, status, openai_email, plan_type,
                       chatgpt_account_id, chatgpt_user_id, organization_id, oauth_expires_at,
                       codex_refresh_token, last_error, imported_at, checked_at
                FROM accounts
                ORDER BY
                    CASE WHEN status = 'in_use' THEN 0 ELSE 1 END,
                    CASE WHEN checked_at IS NULL OR checked_at = '' THEN 1 ELSE 0 END,
                    checked_at DESC,
                    source_row ASC
                """
            ).fetchall()
        return [dict(row) for row in rows]

    def summary(self) -> dict:
        with self._connect() as conn:
            cur = conn.cursor()
            return {
                "total": cur.execute("SELECT COUNT(*) FROM accounts").fetchone()[0],
                "ok": cur.execute("SELECT COUNT(*) FROM accounts WHERE codex_refresh_token IS NOT NULL AND codex_refresh_token != ''").fetchone()[0],
                "pending": cur.execute("SELECT COUNT(*) FROM accounts WHERE status != 'bad' AND (codex_refresh_token IS NULL OR codex_refresh_token = '')").fetchone()[0],
                "bad": cur.execute("SELECT COUNT(*) FROM accounts WHERE status = 'bad'").fetchone()[0],
            }

    def mark_running(self, source_row: int, owner_id: str) -> None:
        lease_until = (datetime.now() + timedelta(minutes=10)).strftime(NOW_FMT)
        with self._connect() as conn:
            conn.execute(
                "UPDATE accounts SET status='in_use', lease_owner=?, lease_until=?, checked_at=?, attempt_count=attempt_count+1 WHERE source_row=?",
                (owner_id, lease_until, _now(), source_row),
            )

    def mark_available(self, source_row: int, error: str | None = None) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE accounts SET status='available', lease_owner=NULL, lease_until=NULL, last_error=?, checked_at=? WHERE source_row=?",
                (error, _now(), source_row),
            )

    def mark_bad(self, source_row: int, error: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE accounts SET status='bad', lease_owner=NULL, lease_until=NULL, last_error=?, checked_at=? WHERE source_row=?",
                (error, _now(), source_row),
            )

    def update_mailbox_refresh_token(self, source_row: int, refresh_token: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE accounts SET refresh_token=?, checked_at=? WHERE source_row=?",
                (refresh_token, _now(), source_row),
            )

    def save_tokens(self, source_row: int, result: dict) -> None:
        tokens = result.get("tokens") or {}
        claims = _extract_auth_claims(tokens.get("access_token") or "", tokens.get("id_token") or "")
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE accounts
                SET codex_access_token=?, codex_refresh_token=?, codex_id_token=?,
                    chatgpt_user_id=?, chatgpt_account_id=?, organization_id=?, plan_type=?, oauth_expires_at=?,
                    last_error=NULL, checked_at=?, status='available', lease_owner=NULL, lease_until=NULL
                WHERE source_row=?
                """,
                (
                    str(tokens.get("access_token") or ""),
                    str(tokens.get("refresh_token") or ""),
                    str(tokens.get("id_token") or ""),
                    claims.get("chatgpt_user_id"),
                    claims.get("chatgpt_account_id"),
                    claims.get("organization_id"),
                    claims.get("plan_type"),
                    claims.get("expires_at"),
                    _now(),
                    source_row,
                ),
            )

    def refresh_claims(self, source_rows: list[int]) -> tuple[int, int]:
        ok = 0
        fail = 0
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT source_row, codex_access_token, codex_id_token FROM accounts WHERE source_row IN ({','.join('?' for _ in source_rows)})",
                source_rows,
            ).fetchall()
            for row in rows:
                access_token = str(row["codex_access_token"] or "")
                id_token = str(row["codex_id_token"] or "")
                if not access_token or not id_token:
                    fail += 1
                    conn.execute(
                        "UPDATE accounts SET last_error=?, checked_at=? WHERE source_row=?",
                        ("缺少 OAuth 凭据", _now(), row["source_row"]),
                    )
                    continue
                claims = _extract_auth_claims(access_token, id_token)
                conn.execute(
                    "UPDATE accounts SET chatgpt_user_id=?, chatgpt_account_id=?, organization_id=?, plan_type=?, oauth_expires_at=?, last_error=NULL, checked_at=? WHERE source_row=?",
                    (
                        claims.get("chatgpt_user_id"),
                        claims.get("chatgpt_account_id"),
                        claims.get("organization_id"),
                        claims.get("plan_type"),
                        claims.get("expires_at"),
                        _now(),
                        row["source_row"],
                    ),
                )
                ok += 1
        return ok, fail

    def save_quota(self, source_row: int, quota: dict) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE accounts SET
                    codex_5h_used_percent=?, codex_5h_reset_at=?,
                    codex_7d_used_percent=?, codex_7d_reset_at=?,
                    codex_usage_updated_at=?,
                    subscription_plan=?, subscription_expires_at=?,
                    plan_type=COALESCE(NULLIF(?, ''), plan_type)
                WHERE source_row=?
                """,
                (
                    quota.get("codex_5h_used_percent"),
                    quota.get("codex_5h_reset_at"),
                    quota.get("codex_7d_used_percent"),
                    quota.get("codex_7d_reset_at"),
                    quota.get("codex_usage_updated_at"),
                    quota.get("subscription_plan"),
                    quota.get("subscription_expires_at"),
                    quota.get("plan_type"),
                    source_row,
                ),
            )

    def export_sub2(self, source_rows: list[int]) -> Path:
        with self._connect() as conn:
            rows = conn.execute(
                f"SELECT * FROM accounts WHERE source_row IN ({','.join('?' for _ in source_rows)}) AND codex_refresh_token IS NOT NULL AND codex_refresh_token != '' ORDER BY source_row ASC",
                source_rows,
            ).fetchall()
        payload = self.build_sub2_payload([self._row_to_sub2(dict(row)) for row in rows])
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        target = self.export_dir / f"accountflow-redeem-sub2-{ts}.json"
        target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        return target

    def build_sub2_payload(self, accounts: list[dict]) -> dict:
        return {
            "accounts": accounts,
            "exported_at": _sub2_exported_at(),
            "proxies": [],
        }

    def _row_to_sub2(self, row: dict) -> dict:
        return {
            "name": row["openai_email"] or row["account"],
            "platform": "openai",
            "type": "oauth",
            "priority": 1,
            "rate_multiplier": 1,
            "concurrency": 10,
            "auto_pause_on_expired": True,
            "confirm_mixed_channel_risk": True,
            "credentials": {
                "access_token": row.get("codex_access_token") or "",
                "refresh_token": row.get("codex_refresh_token") or "",
                "id_token": row.get("codex_id_token") or "",
                "email": row.get("openai_email") or row.get("account") or "",
                "client_id": row.get("oauth_client_id") or "app_EMoamEEZ73f0CkXaXp7hrann",
                "expires_at": row.get("oauth_expires_at"),
                "organization_id": row.get("organization_id") or None,
                "plan_type": row.get("plan_type") or None,
                "chatgpt_user_id": row.get("chatgpt_user_id") or None,
            },
        }


class JobState:
    def __init__(self) -> None:
        self.status = "idle"
        self.running = False
        self.workers = 0
        self.logs: list[dict] = []
        self.summary = {"ok": 0, "error": 0, "processed": 0, "total": 0}
        self._lock = threading.Lock()
        self._next_seq = 1

    def push_log(self, level: str, message: str) -> None:
        with self._lock:
            self.logs.append({"seq": self._next_seq, "ts": _now(), "level": level, "message": message})
            self._next_seq += 1
            self.logs = self.logs[-400:]

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "status": self.status,
                "running": self.running,
                "workers": self.workers,
                "summary": dict(self.summary),
                "logs": list(self.logs),
            }

    def paged_logs(self, *, page: int = 1, page_size: int = 50) -> dict:
        page = int(page)
        page_size = int(page_size)
        with self._lock:
            total = len(self.logs)
            if page_size <= 0:
                return {
                    "items": list(self.logs),
                    "pagination": {
                        "page": 1,
                        "page_size": 0,
                        "total": total,
                        "pages": 1,
                    },
                }
            page_size = max(1, min(page_size, 200))
            pages = max(1, (total + page_size - 1) // page_size)
            if page <= 0:
                page = pages
            else:
                page = min(page, pages)
            start = (page - 1) * page_size
            end = start + page_size
            items = self.logs[start:end]
            return {
                "items": list(items),
                "pagination": {
                    "page": page,
                    "page_size": page_size,
                    "total": total,
                    "pages": pages,
                },
            }

    def logs_since(self, after: int) -> list[dict]:
        after = int(after)
        with self._lock:
            return [dict(item) for item in self.logs if int(item.get("seq") or 0) > after]

    def reset_run(self, *, total: int, workers: int) -> None:
        with self._lock:
            self.status = "running"
            self.running = True
            self.workers = workers
            self.summary = {"ok": 0, "error": 0, "processed": 0, "total": total}

    def set_status(self, status: str, *, running: bool | None = None) -> None:
        with self._lock:
            self.status = status
            if running is not None:
                self.running = running

    def bump_summary(self, key: str, amount: int = 1) -> None:
        with self._lock:
            self.summary[key] = int(self.summary.get(key) or 0) + amount


class RenewEngine:
    _skip_email_precheck = False

    def __init__(self, runtime_dir: Path) -> None:
        self._runtime_dir = runtime_dir
        self.store = RenewStore(runtime_dir)
        self.task = JobState()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._active_workers = 0
        self._active_workers_lock = threading.Lock()
        self._resource_lock = threading.Lock()
        self._proxy_config_path = self._resolve_proxy_config_path()
        self._env_status = self.check_environment()
        self._pool_ref = AccountRegistry(str(self.store.db_path))

    def _write_error_trace(self, name: str, content: str) -> Path:
        target = self.store.log_dir / name
        target.write_text(content, encoding="utf-8")
        return target

    def _resolve_proxy_config_path(self) -> Path:
        imported = self._runtime_dir / "proxy_config.yaml"
        if imported.exists():
            return imported
        return Path(DEFAULT_PROXY_CONFIG)

    def prepare_runtime_resources(self) -> None:
        with self._resource_lock:
            ensure_runtime_mihomo("")

    def check_environment(self) -> dict:
        checks: dict[str, dict[str, str | bool]] = {}
        proxy_config = self._proxy_config_path
        checks["proxy_config"] = {
            "ok": proxy_config.exists(),
            "path": str(proxy_config),
            "detail": "found" if proxy_config.exists() else "missing",
        }
        checks["mihomo"] = {
            "ok": RUNTIME_MIHOmo_BIN.exists(),
            "path": str(RUNTIME_MIHOmo_BIN),
            "detail": "found" if RUNTIME_MIHOmo_BIN.exists() else "missing",
        }
        checks["embedded_runtime"] = {
            "ok": True,
            "path": str(PROJECT_ROOT),
            "detail": "standalone",
        }
        overall_ok = all(bool(item.get("ok")) for item in checks.values())
        return {"ok": overall_ok, "checks": checks, "checked_at": _now()}

    def get_environment_status(self) -> dict:
        self._env_status = self.check_environment()
        return dict(self._env_status)

    def import_proxy_file(self, file_path: Path) -> dict:
        target = self._runtime_dir / "proxy_config.yaml"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(file_path.read_bytes())
        self._proxy_config_path = target
        self.task.push_log("info", f"代理配置已导入: {target.name}")
        return {"path": str(target), "name": target.name}

    def get_proxy_options(self) -> dict:
        config_path = self._proxy_config_path
        data = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
        group_names: list[str] = []
        group_to_nodes: dict[str, dict[str, list[str]]] = {}
        for group in data.get("proxy-groups") or []:
            group_name = str(group.get("name") or "").strip()
            if not group_name:
                continue
            try:
                resolved_nodes, info_nodes = load_group_display_entries(config_path, group_name)
                nodes = [item.name for item in resolved_nodes]
            except Exception:
                continue
            if not nodes:
                continue
            group_names.append(group_name)
            group_to_nodes[group_name] = {"nodes": nodes, "info_nodes": info_nodes}
        default_group = DEFAULT_PROXY_GROUP if DEFAULT_PROXY_GROUP in group_to_nodes else (group_names[0] if group_names else "")
        return {
            "config_path": str(config_path),
            "default_group": default_group,
            "groups": [
                {
                    "name": name,
                    "nodes": (group_to_nodes.get(name) or {}).get("nodes") or [],
                    "info_nodes": (group_to_nodes.get(name) or {}).get("info_nodes") or [],
                }
                for name in group_names
            ],
        }

    def import_file(self, file_path: Path) -> dict:
        summary = self.store.append_import(file_path)
        self.task.push_log("info", f"导入完成: {file_path.name}; total={summary['total']}")
        return summary

    def clear_accounts(self) -> dict:
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError("任务运行中，不能清空账号")
        summary = self.store.clear_accounts()
        self.task.push_log("info", "账号已清空")
        return summary

    def list_accounts(self, *, page: int = 1, page_size: int = 20) -> dict:
        data = self.store.list_accounts(page=page, page_size=page_size)
        data["summary"] = self.store.summary()
        return data

    def refresh_quota(self, source_rows: list[int]) -> dict:
        rows = source_rows or [
            item["source_row"]
            for item in self.store.list_all_accounts()
            if item.get("status") != "bad" and item.get("codex_refresh_token")
        ]
        if not rows:
            self.task.push_log("info", "刷新额度完成: ok=0 fail=0")
            return {"ok": 0, "fail": 0}
        ok, fail = self.store.refresh_claims(rows)
        self.task.push_log("info", f"刷新额度完成: ok={ok} fail={fail}")
        return {"ok": ok, "fail": fail}

    def query_codex_quota(self, access_token: str, proxy_url: str = "") -> dict:
        from datetime import datetime as _dt, timezone as _tz
        result: dict = {}
        errors: list[str] = []
        claims = _extract_auth_claims(access_token, "")
        chatgpt_account_id = str(claims.get("chatgpt_account_id") or "").strip()
        headers = {
            "authorization": f"Bearer {access_token}",
            "accept": "application/json",
            "user-agent": CHROME_FINGERPRINT.user_agent,
            "origin": "https://chatgpt.com",
            "referer": "https://chatgpt.com/",
        }
        if chatgpt_account_id:
            headers["chatgpt-account-id"] = chatgpt_account_id

        try:
            with httpx.Client(timeout=30.0, follow_redirects=True, verify=False, proxy=proxy_url or None) as client:
                params = {"account_id": chatgpt_account_id} if chatgpt_account_id else {}
                sub_resp = client.get("https://chatgpt.com/backend-api/subscriptions", headers=headers, params=params)
                if sub_resp.is_success:
                    sub_data = sub_resp.json()
                    if isinstance(sub_data, list) and sub_data:
                        sub = sub_data[0]
                    elif isinstance(sub_data, dict):
                        sub = sub_data
                    else:
                        sub = {}
                    result["subscription_plan"] = str(sub.get("plan_type") or "").strip() or None
                    result["subscription_expires_at"] = str(sub.get("active_until") or "").strip() or None
                    if sub.get("plan_type"):
                        result["plan_type"] = str(sub["plan_type"])
                elif sub_resp.status_code == 404:
                    result["subscription_plan"] = "free"
                    result["plan_type"] = "free"
                else:
                    errors.append(f"subscriptions {sub_resp.status_code}")
        except Exception as exc:
            errors.append(f"subscriptions error: {exc}")

        try:
            probe_prompt = (PROJECT_ROOT / "core" / "probe_prompt.txt").read_text(encoding="utf-8")
            codex_headers = {
                "content-type": "application/json",
                "authorization": f"Bearer {access_token}",
                "accept": "text/event-stream",
                "openai-beta": "responses=experimental",
                "originator": "codex_cli_rs",
                "version": "0.125.0",
                "user-agent": "codex_cli_rs/0.125.0 (Ubuntu 22.4.0; x86_64) xterm-256color",
            }
            if chatgpt_account_id:
                codex_headers["chatgpt-account-id"] = chatgpt_account_id
            probe_payload = {
                "model": "gpt-5.5",
                "input": [{"role": "user", "content": [{"type": "input_text", "text": "hi"}]}],
                "stream": True,
                "store": False,
                "instructions": probe_prompt,
            }
            with httpx.Client(timeout=15.0, follow_redirects=False, verify=False, proxy=proxy_url or None) as client:
                probe_resp = client.post(
                    "https://chatgpt.com/backend-api/codex/responses",
                    headers=codex_headers,
                    json=probe_payload,
                )
                resp_headers = probe_resp.headers
                primary_used = resp_headers.get("x-codex-primary-used-percent")
                primary_reset = resp_headers.get("x-codex-primary-reset-after-seconds")
                primary_window = resp_headers.get("x-codex-primary-window-minutes")
                secondary_used = resp_headers.get("x-codex-secondary-used-percent")
                secondary_reset = resp_headers.get("x-codex-secondary-reset-after-seconds")
                secondary_window = resp_headers.get("x-codex-secondary-window-minutes")
                now_ts = _dt.now(_tz.utc)
                windows = []
                if primary_used is not None:
                    p_window = int(primary_window or 0)
                    p_reset_s = int(primary_reset or 0)
                    windows.append((p_window, float(primary_used), p_reset_s))
                if secondary_used is not None:
                    s_window = int(secondary_window or 0)
                    s_reset_s = int(secondary_reset or 0)
                    windows.append((s_window, float(secondary_used), s_reset_s))
                for window_min, used_pct, reset_s in windows:
                    reset_at = (now_ts + timedelta(seconds=reset_s)).strftime("%Y-%m-%dT%H:%M:%SZ") if reset_s else None
                    if window_min and window_min <= 360:
                        result["codex_5h_used_percent"] = used_pct
                        result["codex_5h_reset_at"] = reset_at
                    elif window_min and window_min >= 360:
                        result["codex_7d_used_percent"] = used_pct
                        result["codex_7d_reset_at"] = reset_at
                if primary_used is not None or secondary_used is not None:
                    result["codex_usage_updated_at"] = now_ts.strftime("%Y-%m-%dT%H:%M:%SZ")
                elif not probe_resp.is_success:
                    errors.append(f"codex probe {probe_resp.status_code}")
        except Exception as exc:
            errors.append(f"codex probe error: {exc}")

        if errors:
            result["_errors"] = "; ".join(errors)
        return result

    def start_renew(
        self,
        source_rows: list[int],
        workers: int = DEFAULT_WORKERS,
        proxy_group: str = DEFAULT_PROXY_GROUP,
        selected_node_names: list[str] | None = None,
    ) -> dict:
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError("任务仍在运行")
        self.prepare_runtime_resources()
        workers = max(1, min(int(workers or DEFAULT_WORKERS), 16))
        proxy_group = str(proxy_group or DEFAULT_PROXY_GROUP).strip() or DEFAULT_PROXY_GROUP
        selected_node_names = [str(item).strip() for item in (selected_node_names or []) if str(item).strip()]
        if selected_node_names and workers > len(selected_node_names):
            raise RuntimeError(f"进程数 {workers} 超过已选节点数 {len(selected_node_names)}")
        rows = source_rows or [
            item["source_row"]
            for item in self.store.list_all_accounts()
            if item.get("status") != "bad" and not item.get("codex_refresh_token")
        ]
        self._stop_event.clear()
        self.task.reset_run(total=len(rows), workers=workers)
        detail = f"group={proxy_group} selected={len(selected_node_names)}" if selected_node_names else f"group={proxy_group}"
        self.task.push_log("info", f"开始重新连接: total={len(rows)} workers={workers} {detail}")
        self._thread = threading.Thread(target=self._run_renew, args=(rows, workers, proxy_group, selected_node_names), daemon=True, name="renew")
        self._thread.start()
        return self.task.snapshot()

    def stop_renew(self) -> dict:
        if self._thread is None or not self._thread.is_alive():
            raise RuntimeError("当前没有运行中的任务")
        self._stop_event.set()
        self.task.set_status("stopping", running=True)
        self.task.push_log("info", "收到结束请求，等待运行中的账号收尾")
        return self.task.snapshot()

    def _set_active_workers(self, delta: int) -> None:
        with self._active_workers_lock:
            self._active_workers = max(0, self._active_workers + delta)
            if self._stop_event.is_set() and self._active_workers == 0 and self.task.status in {"stopping", "running"}:
                self.task.set_status("stopped", running=False)

    def _run_single_renew(self, source_row: int, proxy_url: str) -> dict:
        provider = DbAccountSource(
            db_path=str(self.store.db_path),
            fixed_source_row=source_row,
            log_name_prefix=f"renew_{source_row}",
            proxy_url=proxy_url,
        )
        record = self._pool_ref.get_account_by_source_row(source_row)
        if not record or not (record.client_id and record.refresh_token):
            raise RuntimeError(f"账号缺少邮箱凭据(client_id+refresh_token)，无法走无密码协议流程: row={source_row}")
        return self._run_single_renew_flow(source_row, proxy_url, provider)

    def _run_single_renew_flow(self, source_row: int, proxy_url: str, provider: DbAccountSource) -> dict:
        from core.session_renew import renew_codex_session
        from datetime import datetime as _dt, timezone as _tz

        record = provider._resolve_valid_record()
        email = record.openai_email or record.account
        if not (record.client_id and record.refresh_token):
            raise RuntimeError(f"passwordless flow requires mailbox credentials (client_id + refresh_token) for row={source_row}, email={email}")
        _otp_baseline_time: list[str] = [_dt.now(_tz.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")]

        def otp_fetcher_adapter() -> tuple[str | None, str | None]:
            rec = provider._resolve_valid_record()
            channel = provider._email_channel or "graph"
            if channel == "graph":
                try:
                    result = provider._email_client.fetch_email_otp_graph(rec, after_time=_otp_baseline_time[0])
                    if result:
                        self.task.push_log("info", f"OTP fetch (graph): code={result[0]} time={result[1]}")
                        return result[0], result[1]
                    self.task.push_log("info", "OTP fetch (graph): no qualifying OTP")
                except Exception as exc:
                    self.task.push_log("warning", f"OTP fetch (graph) failed, switching to IMAP: {exc}")
                    provider._email_channel = "imap"
                    channel = "imap"
            if channel == "imap":
                try:
                    code = provider._email_client.fetch_email_otp_imap(rec, after_time=_otp_baseline_time[0])
                    if code:
                        self.task.push_log("info", f"OTP fetch (imap): code={code}")
                        return code, ""
                    self.task.push_log("info", "OTP fetch (imap): no qualifying OTP")
                except Exception as exc:
                    self.task.push_log("error", f"OTP fetch (imap) failed: {exc}")
            return None, None

        def reset_otp_baseline(after_time: str) -> None:
            _otp_baseline_time[0] = str(after_time or _otp_baseline_time[0])

        otp_fetcher_adapter.reset_baseline = reset_otp_baseline  # type: ignore[attr-defined]

        result = renew_codex_session(
            email=email,
            otp_code="",
            proxy=proxy_url,
            otp_fetcher=otp_fetcher_adapter,
        )
        return {
            "source_row": source_row,
            "email": email,
            "callback_url": result.callback_url,
            "tokens": result.tokens,
        }

    def _summarize_error(self, exc: Exception) -> str:
        message = str(exc).strip()
        if "invalid_credentials" in message:
            return "账号密码错误"
        if "authentication_error" in message:
            return "认证错误页"
        if "phone_verification_required" in message:
            return "需要手机号验证"
        if "account_deactivated" in message:
            return "账号已被封禁"
        if message.startswith("邮箱不可收件:"):
            detail = message.split(":", 1)[1].strip().lower()
            if "graph=" in detail and "imap=" in detail:
                return "邮箱不可收件: Graph 和 IMAP 均失败"
            return "邮箱不可收件"
        if message.startswith("邮箱未收到验证码:"):
            return "邮箱未收到验证码"
        if "无法自动读取邮箱" in message and "验证码" in message:
            return "邮箱验证码读取失败"
        if "授权后未跳转" in message or "localhost 回调" in message or "未跳转到 localhost" in message:
            return "登录流程超时: 未完成登录OAuth回调"
        if "邮箱凭据失效" in message:
            return "邮箱凭据失效: refresh_token已过期"
        if message.startswith("graph=") and "imap=" in message:
            return "邮箱凭据失效: Graph和IMAP双失败"
        first_line = message.splitlines()[0].strip() if message else exc.__class__.__name__
        return first_line[:120]

    def _verify_codex_access(self, result: dict, proxy_url: str = "") -> dict:
        tokens = result.get("tokens") or {}
        access_token = str(tokens.get("access_token") or "").strip()
        if not access_token:
            raise RuntimeError("授权后测试失败: 缺少 access_token")
        claims = _extract_auth_claims(access_token, str(tokens.get("id_token") or ""))
        expires_at = int(claims.get("expires_at") or 0)
        if not expires_at:
            raise RuntimeError("授权后测试失败: access_token 缺少 exp")
        if expires_at <= int(time.time()):
            raise RuntimeError("授权后测试失败: access_token 已过期")
        headers = {
            "authorization": f"Bearer {access_token}",
            "accept": "application/json",
            "accept-language": CHROME_FINGERPRINT.accept_language,
            "user-agent": CHROME_FINGERPRINT.user_agent,
            "sec-ch-ua": CHROME_FINGERPRINT.sec_ch_ua,
            "sec-ch-ua-mobile": "?0",
            "sec-ch-ua-platform": '"Windows"',
        }
        with httpx.Client(timeout=30.0, follow_redirects=True, verify=False, proxy=proxy_url or None) as client:
            response = client.get(CHATGPT_USER_SETTINGS_API, headers=headers)
        if not response.is_success:
            raise RuntimeError(f"授权后测试失败: settings/user {response.status_code} {response.text[:300]}")
        payload = response.json()
        if not isinstance(payload, dict):
            raise RuntimeError(f"授权后测试失败: settings/user 返回异常 {type(payload).__name__}")
        return {
            "status_code": int(response.status_code),
            "email": str((payload.get("user") or {}).get("email") or "").strip() or str(result.get("email") or ""),
        }

    def _worker_main(self, worker_id: int, runtime_pool: ProxyPool, source_rows: Queue) -> None:
        instance = None
        try:
            instance = runtime_pool.acquire()
            self.task.push_log("info", f"worker={worker_id} 已就绪 proxy={instance.node.name}")
            while True:
                if self._stop_event.is_set():
                    return
                try:
                    source_row = source_rows.get_nowait()
                except Empty:
                    return
                owner = secrets.token_hex(4)
                self._set_active_workers(1)
                self.task.push_log("info", f"worker={worker_id} 开始账号: row={source_row}")
                try:
                    record = AccountRegistry(self.store.db_path).get_account_by_source_row(source_row)
                    if not record or not (record.client_id and record.refresh_token):
                        self.store.mark_bad(source_row, "缺少邮箱凭据(client_id+refresh_token)")
                        self.task.bump_summary("error")
                        self.task.push_log("error", f"worker={worker_id} 跳过: row={source_row} 缺少邮箱凭据")
                        continue
                    if not self._skip_email_precheck:
                        self.task.push_log("info", f"worker={worker_id} 预检邮箱凭据: row={source_row}")
                        try:
                            original_refresh_token = str(record.refresh_token or "")
                            MailOtpReader(proxy_url=instance.proxy_url).detect_channel(record)
                            rotated_refresh_token = str(record.refresh_token or "")
                            if rotated_refresh_token and rotated_refresh_token != original_refresh_token:
                                self.store.update_mailbox_refresh_token(source_row, rotated_refresh_token)
                                self.task.push_log("info", f"worker={worker_id} 邮箱 refresh_token 已轮换写回: row={source_row}")
                        except Exception as pre_exc:
                            short_message = self._summarize_error(pre_exc)
                            self.store.mark_bad(source_row, short_message)
                            self.task.bump_summary("error")
                            self.task.push_log("error", f"worker={worker_id} 邮箱凭据预检失败: row={source_row} {short_message}")
                            continue
                        self.task.push_log("info", f"worker={worker_id} 邮箱凭据预检通过: row={source_row}")
                    self.store.mark_running(source_row, owner)
                    result = self._run_single_renew(source_row, instance.proxy_url)
                    self.task.push_log("info", f"worker={worker_id} 授权完成: row={source_row}，开始测试")
                    verify_result = self._verify_codex_access(result, instance.proxy_url)
                    self.store.save_tokens(source_row, result)
                    self.task.bump_summary("ok")
                    self.task.push_log("info", f"worker={worker_id} 测试通过: row={source_row} status={verify_result.get('status_code')} {verify_result.get('email') or result.get('email')}")
                    try:
                        access_token = (result.get("tokens") or {}).get("access_token") or ""
                        if access_token:
                            quota = self.query_codex_quota(access_token, instance.proxy_url)
                            if quota:
                                self.store.save_quota(source_row, quota)
                                parts = []
                                if quota.get("subscription_plan"):
                                    parts.append(f"plan={quota['subscription_plan']}")
                                if quota.get("codex_5h_used_percent") is not None:
                                    parts.append(f"5h={quota['codex_5h_used_percent']}%")
                                if quota.get("codex_7d_used_percent") is not None:
                                    parts.append(f"7d={quota['codex_7d_used_percent']}%")
                                if quota.get("_errors"):
                                    parts.append(f"errors={quota['_errors']}")
                                self.task.push_log("info", f"worker={worker_id} 额度查询: row={source_row} {' '.join(parts) if parts else '无数据'}")
                    except Exception as quota_exc:
                        self.task.push_log("warning", f"worker={worker_id} 额度查询失败: row={source_row} {quota_exc}")
                except Exception as exc:
                    short_message = self._summarize_error(exc)
                    self.store.mark_bad(source_row, short_message)
                    self.task.bump_summary("error")
                    trace_path = self._write_error_trace(
                        f"worker_{worker_id}_row_{source_row}_{int(time.time())}.log",
                        traceback.format_exc(),
                    )
                    self.task.push_log("error", f"worker={worker_id} 授权失败: row={source_row} {short_message}")
                    self.task.push_log("error", f"详细错误已写入: {trace_path.name}")
                finally:
                    self.task.bump_summary("processed")
                    self._set_active_workers(-1)
                    source_rows.task_done()
        finally:
            if instance is not None:
                runtime_pool.release(instance)

    def _run_renew(self, source_rows: list[int], workers: int, proxy_group: str, selected_node_names: list[str] | None) -> None:
        proxy_pool = ProxyPool(
            mihomo_bin="",
            proxy_config=str(self._proxy_config_path),
            proxy_group=proxy_group,
            workers=workers,
            base_port=DEFAULT_BASE_PORT,
            selected_node_names=selected_node_names,
        )
        queue: Queue = Queue()
        threads: list[threading.Thread] = []
        self._active_workers = 0
        for source_row in source_rows:
            queue.put(source_row)
        try:
            proxy_pool.start()
            for worker_id in range(workers):
                thread = threading.Thread(target=self._worker_main, args=(worker_id, proxy_pool, queue), daemon=True, name=f"renew-worker-{worker_id}")
                thread.start()
                threads.append(thread)
            for thread in threads:
                thread.join()
            if self._stop_event.is_set():
                self.task.set_status("stopped", running=False)
                self.task.push_log("info", f"任务已结束: remaining={queue.qsize()}")
            else:
                self.task.set_status("completed", running=False)
                self.task.push_log("info", "重新连接完成")
        except Exception as exc:
            self.task.set_status("error", running=False)
            trace_path = self._write_error_trace(
                f"task_error_{int(time.time())}.log",
                traceback.format_exc(),
            )
            self.task.push_log("error", f"任务失败: {exc}")
            self.task.push_log("error", f"详细错误已写入: {trace_path.name}")
        finally:
            proxy_pool.shutdown()
            self._thread = None

    def export_selected(self, source_rows: list[int]) -> Path:
        rows = source_rows or [
            item["source_row"]
            for item in self.store.list_all_accounts()
            if item.get("status") != "bad" and item.get("codex_refresh_token")
        ]
        if rows:
            target = self.store.export_sub2(rows)
        else:
            ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            target = self.store.export_dir / f"accountflow-redeem-sub2-{ts}.json"
            target.write_text(json.dumps(self.store.build_sub2_payload([]), ensure_ascii=False, indent=2), encoding="utf-8")
        self.task.push_log("info", f"导出完成: {target.name}")
        return target
