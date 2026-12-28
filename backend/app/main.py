"""FastAPI application entrypoint for CyberAgent."""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.api.ai_analysis import router as ai_analysis_router
from app.api.external_scans import router as external_scans_router
from app.api.external_targets import router as external_targets_router
from app.api.passive_recon import router as passive_recon_router
from app.api.routes import router
from app.core.config import settings
from app.core.logging_utils import logger
from app.database.session import SessionLocal, init_db
from app.services.recovery import recover_interrupted_work
from app.services.websocket_manager import ws_manager
from app.tools.manager import ToolManager


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.ensure_directories()
    init_db()
    ws_manager.bind_loop(asyncio.get_running_loop())
    db = SessionLocal()
    try:
        recovered = recover_interrupted_work(db)
        if any(recovered.values()):
            logger.warning("Closed out work interrupted by the last shutdown: %s", recovered)
        if not settings.skip_startup_tool_sync:
            ToolManager().sync_inventory(db)
    except Exception as exc:
        logger.warning("Startup maintenance warning: %s", exc)
    finally:
        db.close()
    logger.info("CyberAgent backend started on http://%s:%s", settings.host, settings.port)
    yield
    logger.info("CyberAgent backend shutting down.")


app = FastAPI(
    title=settings.app_name,
    version=settings.app_version,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router)
app.include_router(external_targets_router)
app.include_router(passive_recon_router)
app.include_router(ai_analysis_router)
app.include_router(external_scans_router)


@app.websocket("/ws/scans")
async def ws_scans_global(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)
    except Exception:
        ws_manager.disconnect(websocket)


@app.websocket("/ws/scans/{scan_id}")
async def ws_scan_detail(websocket: WebSocket, scan_id: int):
    await ws_manager.connect(websocket, scan_id=scan_id)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket, scan_id=scan_id)
    except Exception:
        ws_manager.disconnect(websocket, scan_id=scan_id)
