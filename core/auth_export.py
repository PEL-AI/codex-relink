from __future__ import annotations

"""Build and persist the sub2-style auth bundle from exchanged tokens."""

import base64
import json
from datetime import datetime, timezone
from pathlib import Path


def decode_jwt_payload(token: str) -> dict:
    segment = token.split(".")[1]
    padding = "=" * (-len(segment) % 4)
    return json.loads(base64.urlsafe_b64decode(segment + padding).decode("utf-8"))


def make_auth_bundle(token_payload: dict) -> dict:
    id_claims = decode_jwt_payload(token_payload["id_token"])
    auth_claims = id_claims.get("https://api.openai.com/auth", {})
    return {
        "auth_mode": "chatgpt",
        "OPENAI_API_KEY": None,
        "tokens": {
            "id_token": token_payload["id_token"],
            "access_token": token_payload["access_token"],
            "refresh_token": token_payload["refresh_token"],
            "account_id": auth_claims.get("chatgpt_account_id"),
        },
        "last_refresh": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "agent_identity": None,
    }


def write_auth_bundle(data: dict, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
