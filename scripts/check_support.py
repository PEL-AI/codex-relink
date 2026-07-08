from __future__ import annotations

from pathlib import Path

from accounts import AccountRegistry


def load_account_row(db_path: str | Path, source_row: int):
    pool = AccountRegistry(db_path)
    row = pool.get_account_by_source_row(source_row)
    if row is None:
        raise RuntimeError(f"source_row={source_row} 不存在")
    return pool, row
