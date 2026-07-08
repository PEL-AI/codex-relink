from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from camoufox.sync_api import Camoufox

from browser.oauth_browser import complete_codex_oauth_authorization
from core.oauth_steps import make_oauth_request, redeem_oauth_code
from core.auth_export import make_auth_bundle, write_auth_bundle
from fingerprint import FIREFOX_FINGERPRINT
from scripts.check_support import load_account_row
from sources import OtpProvider


def run_browser_codex_oauth(
    *,
    db_path: str,
    card_row: int,
    headless: bool,
    output: str | None,
    proxy: str = "",
    verification_provider: OtpProvider,
) -> dict:
    pool, row = load_account_row(db_path, card_row)
    if not row.openai_email:
        raise RuntimeError(f"source_row={card_row} 缺少 openai_email")

    bundle = make_oauth_request()
    launch_options = {"headless": headless, "locale": "en-US"}
    if proxy:
        launch_options["proxy"] = {"server": proxy}
        launch_options["geoip"] = True
    with Camoufox(**launch_options) as browser:
        context = browser.new_context(
            locale="en-US",
            extra_http_headers={"Accept-Language": FIREFOX_FINGERPRINT.accept_language},
        )
        page = context.new_page()
        try:
            callback = complete_codex_oauth_authorization(
                page,
                bundle.auth_url,
                row.openai_email,
                row.openai_password,
                verification_provider=verification_provider,
            )
            token_payload = redeem_oauth_code(callback["code"], bundle.code_verifier)
            auth_json = make_auth_bundle(token_payload)
            if output:
                write_auth_bundle(auth_json, Path(output))
            result = {
                "source_row": card_row,
                "email": row.openai_email,
                "callback_url": callback["callback_url"],
                "account_id": auth_json["tokens"]["account_id"],
                "tokens": auth_json["tokens"],
            }
            if output:
                result["output"] = str(Path(output).resolve())
            return result
        except Exception as exc:
            output_path = Path(output) if output else Path(db_path).resolve().parent / f"auth.row{card_row}.json"
            snap_dir = output_path.parent / "debug_snaps"
            snap_dir.mkdir(parents=True, exist_ok=True)
            stem = f"row{card_row}"
            screenshot_path = snap_dir / f"{stem}.png"
            html_path = snap_dir / f"{stem}.html"
            meta_path = snap_dir / f"{stem}.json"
            try:
                page.screenshot(path=str(screenshot_path), full_page=True)
            except Exception:
                pass
            try:
                html_path.write_text(page.content(), encoding="utf-8")
            except Exception:
                pass
            try:
                meta_path.write_text(
                    json.dumps(
                        {
                            "source_row": card_row,
                            "email": row.openai_email,
                            "url": str(page.url or ""),
                            "error": str(exc),
                            "screenshot": str(screenshot_path.resolve()),
                            "html": str(html_path.resolve()),
                        },
                        ensure_ascii=False,
                        indent=2,
                    ),
                    encoding="utf-8",
                )
            except Exception:
                pass
            raise
        finally:
            # Firefox/Camoufox 在页面已销毁或协议层状态失配时，context.close()
            # 可能抛 removeBrowserContext 协议错误；这是收尾噪音，不应覆盖主错误。
            try:
                context.close()
            except Exception:
                pass
