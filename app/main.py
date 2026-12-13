import asyncio
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from app import config
from app.dashboard import DASHBOARD_HTML
from app.engine import SOAREngine

engine = SOAREngine()


class AlertPayload(BaseModel):
    alert_id: Optional[str] = Field(default=None)
    category: str = Field(...)
    severity: int = Field(..., ge=1, le=15)
    src_ip: Optional[str] = Field(default=None)
    host_ip: Optional[str] = Field(default=None)
    file_hash: Optional[str] = Field(default=None, description="Optional SHA256 hash for VirusTotal v3 enrichment")
    domain: Optional[str] = Field(default=None, description="Optional domain name for VirusTotal v3 enrichment")
    description: Optional[str] = Field(default="")


def verify_api_key(x_api_key: Optional[str] = Header(default=None)) -> None:
    if not x_api_key or x_api_key != config.API_KEY:
        raise HTTPException(status_code=401, detail="Invalid or missing X-API-Key")


async def _auto_unban_loop() -> None:
    while True:
        try:
            engine.sweep_expired()
        except Exception:
            pass
        await asyncio.sleep(2)


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(_auto_unban_loop())
    try:
        yield
    finally:
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass


app = FastAPI(
    title="Mini-SOAR Incident Response Engine",
    version="1.3.0",
    lifespan=lifespan,
)


@app.get("/", response_class=HTMLResponse)
def get_dashboard() -> HTMLResponse:
    return HTMLResponse(content=DASHBOARD_HTML)


@app.get("/health")
def health_check():
    return {
        "status": "ok",
        "dry_run": config.DRY_RUN,
        "approval_required": sorted(list(config.APPROVAL_REQUIRED_PLAYBOOKS)),
        "virustotal_configured": bool(config.VIRUSTOTAL_API_KEY),
        "abuseipdb_configured": bool(config.ABUSEIPDB_API_KEY),
    }


@app.get("/api/state")
def get_state():
    return engine.get_state()


@app.post("/webhook/alert", dependencies=[Depends(verify_api_key)])
def ingest_alert(payload: AlertPayload):
    try:
        return engine.process_alert(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))


@app.post("/api/approvals/{approval_id}/approve", dependencies=[Depends(verify_api_key)])
def approve_queued_action(approval_id: str):
    try:
        return engine.approve_action(approval_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@app.post("/api/approvals/{approval_id}/reject", dependencies=[Depends(verify_api_key)])
def reject_queued_action(approval_id: str):
    try:
        return engine.reject_action(approval_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.post("/api/unblock/{target}", dependencies=[Depends(verify_api_key)])
def manual_unblock(target: str):
    try:
        res = engine.unblock_target(target, reason="manual")
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))
    if not res:
        raise HTTPException(status_code=404, detail=f"No active containment for {target}")
    return res
