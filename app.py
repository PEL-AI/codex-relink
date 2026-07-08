from __future__ import annotations

import asyncio
import json
import shutil
from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import FileResponse, HTMLResponse
from fastapi.responses import StreamingResponse
from fastapi.staticfiles import StaticFiles

try:
    from .service import RenewEngine
except ImportError:
    from engine import RenewEngine


ROOT = Path(__file__).resolve().parent
STATIC_DIR = ROOT / "static"
RUNTIME_DIR = ROOT / "runtime"

def create_app(runtime_dir: Path | None = None) -> FastAPI:
    runtime = RenewEngine(runtime_dir or RUNTIME_DIR)
    app = FastAPI(title="Codex Relink")
    app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")

    @app.on_event("startup")
    def on_startup() -> None:
        try:
            runtime.prepare_runtime_resources()
        except Exception:
            pass
        runtime.get_environment_status()

    @app.get("/", response_class=HTMLResponse)
    def index() -> str:
        return (STATIC_DIR / "index.html").read_text(encoding="utf-8")

    @app.get("/api/accounts")
    def get_accounts(page: int = 1, page_size: int = 20) -> dict:
        return runtime.list_accounts(page=page, page_size=page_size)

    @app.get("/api/task")
    def get_task() -> dict:
        return runtime.task.snapshot()

    @app.get("/api/proxy/options")
    def get_proxy_options() -> dict:
        return runtime.get_proxy_options()

    @app.get("/api/runtime/health")
    def get_runtime_health() -> dict:
        return runtime.get_environment_status()

    @app.get("/api/task/logs")
    def get_task_logs(page: int = 0, page_size: int = 50) -> dict:
        return runtime.task.paged_logs(page=page, page_size=page_size)

    @app.get("/api/task/logs/stream")
    async def stream_task_logs(after: int = 0):
        async def event_stream():
            last_seq = int(after)
            while True:
                items = runtime.task.logs_since(last_seq)
                if items:
                    for item in items:
                        last_seq = max(last_seq, int(item.get("seq") or 0))
                        yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
                else:
                    yield ": keepalive\n\n"
                await asyncio.sleep(1)

        return StreamingResponse(event_stream(), media_type="text/event-stream")

    @app.post("/api/import")
    async def post_import(file: UploadFile = File(...)) -> dict:
        target = runtime.store.db_path.parent / file.filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(await file.read())
        return runtime.import_file(target)

    @app.post("/api/proxy/import")
    async def post_proxy_import(file: UploadFile = File(...)) -> dict:
        target = runtime.store.db_path.parent / file.filename
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(await file.read())
        return runtime.import_proxy_file(target)

    @app.post("/api/accounts/clear")
    def post_clear_accounts() -> dict:
        try:
            return runtime.clear_accounts()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/refresh-quota")
    def post_refresh_quota(payload: dict) -> dict:
        rows = [int(item) for item in (payload.get("source_rows") or [])]
        return runtime.refresh_quota(rows)

    @app.post("/api/renew")
    def post_renew(payload: dict) -> dict:
        rows = [int(item) for item in (payload.get("source_rows") or [])]
        workers = int(payload.get("workers") or 0)
        proxy_group = str(payload.get("proxy_group") or "")
        selected_node_names = [str(item) for item in (payload.get("selected_node_names") or [])]
        try:
            return runtime.start_renew(rows, workers=workers, proxy_group=proxy_group, selected_node_names=selected_node_names)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/renew/stop")
    def post_renew_stop() -> dict:
        try:
            return runtime.stop_renew()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc

    @app.post("/api/export-sub2")
    def post_export(payload: dict):
        rows = [int(item) for item in (payload.get("source_rows") or [])]
        target = runtime.export_selected(rows)
        return FileResponse(target, filename=target.name, media_type="application/json")

    return app


app = create_app()
