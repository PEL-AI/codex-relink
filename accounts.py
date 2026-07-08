from __future__ import annotations

"""SQLite-backed account registry: import, status tracking and lookup."""

import sqlite3
from dataclasses import dataclass
from datetime import datetime
from datetime import timedelta
from pathlib import Path


NOW_FMT = "%Y-%m-%dT%H:%M:%S"


@dataclass
class AccountRecord:
    id: int
    source_file: str
    source_row: int
    account: str
    password: str
    client_id: str
    refresh_token: str
    status: str
    last_error: str | None
    checked_at: str | None
    lease_owner: str | None
    lease_until: str | None
    selected_at: str | None
    used_at: str | None
    attempt_count: int
    openai_email: str | None
    openai_password: str | None
    codex_access_token: str | None
    codex_refresh_token: str | None
    codex_id_token: str | None


class AccountRegistry:
    def __init__(self, db_path: str | Path) -> None:
        self._db_path = Path(db_path)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self._db_path, timeout=30.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS accounts (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,
                  source_file TEXT NOT NULL,
                  source_row INTEGER NOT NULL,
                  account TEXT NOT NULL,
                  password TEXT NOT NULL,
                  client_id TEXT NOT NULL,
                  refresh_token TEXT NOT NULL,
                  status TEXT NOT NULL DEFAULT 'new',
                  last_error TEXT,
                  checked_at TEXT,
                  lease_owner TEXT,
                  lease_until TEXT,
                  selected_at TEXT,
                  used_at TEXT,
                  attempt_count INTEGER NOT NULL DEFAULT 0,
                  openai_email TEXT,
                  openai_password TEXT,
                  codex_access_token TEXT,
                  codex_refresh_token TEXT,
                  codex_id_token TEXT,
                  UNIQUE(source_file, source_row)
                )
                """
            )
            self._ensure_column(conn, "lease_owner", "TEXT")
            self._ensure_column(conn, "lease_until", "TEXT")
            self._ensure_column(conn, "selected_at", "TEXT")
            self._ensure_column(conn, "used_at", "TEXT")
            self._ensure_column(conn, "attempt_count", "INTEGER NOT NULL DEFAULT 0")
            self._ensure_column(conn, "openai_email", "TEXT")
            self._ensure_column(conn, "openai_password", "TEXT")
            self._ensure_column(conn, "codex_access_token", "TEXT")
            self._ensure_column(conn, "codex_refresh_token", "TEXT")
            self._ensure_column(conn, "codex_id_token", "TEXT")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_accounts_status_row ON accounts(status, source_row)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_accounts_lease ON accounts(lease_until, source_row)")

    def _ensure_column(self, conn: sqlite3.Connection, name: str, definition: str) -> None:
        columns = {row[1] for row in conn.execute("PRAGMA table_info(accounts)").fetchall()}
        if name not in columns:
            conn.execute(f"ALTER TABLE accounts ADD COLUMN {name} {definition}")

    def _now(self) -> datetime:
        return datetime.now()

    def _now_str(self) -> str:
        return self._now().strftime(NOW_FMT)

    def _lease_until_str(self, lease_seconds: int) -> str:
        return (self._now() + timedelta(seconds=lease_seconds)).strftime(NOW_FMT)

    def _row_to_account(self, row: sqlite3.Row) -> AccountRecord:
        return AccountRecord(
            id=row["id"],
            source_file=row["source_file"],
            source_row=row["source_row"],
            account=row["account"],
            password=row["password"],
            client_id=row["client_id"],
            refresh_token=row["refresh_token"],
            status=row["status"],
            last_error=row["last_error"],
            checked_at=row["checked_at"],
            lease_owner=row["lease_owner"],
            lease_until=row["lease_until"],
            selected_at=row["selected_at"],
            used_at=row["used_at"],
            attempt_count=row["attempt_count"],
            openai_email=row["openai_email"],
            openai_password=row["openai_password"],
            codex_access_token=row["codex_access_token"],
            codex_refresh_token=row["codex_refresh_token"],
            codex_id_token=row["codex_id_token"],
        )

    def acquire_account_by_db(self, owner_id: str, start_row: int = 0, lease_seconds: int = 300) -> AccountRecord | None:
        now = self._now_str()
        lease_until = self._lease_until_str(lease_seconds)
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    UPDATE accounts
                    SET status = 'available',
                        lease_owner = NULL,
                        lease_until = NULL
                    WHERE status IN ('checking', 'in_use')
                      AND (lease_until IS NULL OR lease_until < ?)
                    """,
                    (now,),
                )

                row = conn.execute(
                    """
                    SELECT *
                    FROM accounts
                    WHERE source_row >= ?
                      AND status IN ('available', 'new')
                    ORDER BY source_row ASC, id ASC
                    LIMIT 1
                    """,
                    (start_row,),
                ).fetchone()
                if row is None:
                    conn.commit()
                    return None

                conn.execute(
                    """
                    UPDATE accounts
                    SET status = 'in_use',
                        lease_owner = ?,
                        lease_until = ?,
                        selected_at = ?,
                        attempt_count = attempt_count + 1
                    WHERE id = ?
                    """,
                    (owner_id, lease_until, now, row["id"]),
                )
                updated = conn.execute("SELECT * FROM accounts WHERE id = ?", (row["id"],)).fetchone()
                conn.commit()
                return self._row_to_account(updated)
            except Exception:
                conn.rollback()
                raise

    def get_account_by_id(self, account_id: int) -> AccountRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM accounts WHERE id = ?", (account_id,)).fetchone()
        return self._row_to_account(row) if row is not None else None

    def get_account_by_source_row(self, source_row: int) -> AccountRecord | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT *
                FROM accounts
                WHERE source_row = ?
                ORDER BY
                    CASE status
                        WHEN 'in_use' THEN 3
                        WHEN 'available' THEN 2
                        WHEN 'new' THEN 1
                        ELSE 0
                    END DESC,
                    id DESC
                LIMIT 1
                """,
                (source_row,),
            ).fetchone()
        return self._row_to_account(row) if row is not None else None

    def update_refresh_token(self, source_row: int, refresh_token: str) -> None:
        with self._connect() as conn:
            conn.execute(
                "UPDATE accounts SET refresh_token=?, checked_at=? WHERE source_row=?",
                (refresh_token, self._now_str(), source_row),
            )

    def mark_bad(self, account_id: int, owner_id: str, error: str) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                UPDATE accounts
                SET status = 'bad',
                    last_error = ?,
                    checked_at = ?,
                    lease_owner = NULL,
                    lease_until = NULL
                WHERE id = ? AND lease_owner = ?
                """,
                (error, self._now_str(), account_id, owner_id),
            )
