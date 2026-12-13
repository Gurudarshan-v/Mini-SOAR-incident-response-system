import asyncio
from contextlib import asynccontextmanager
from typing import Optional
from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from app.config import DRY_RUN, WEBHOOK_API_KEY
from app.dashboard import DASHBOARD_HTML
from app.engine import get_dashboard_state, process_alert, sweep_expired_containments, unblock_target


async def _auto_unban_worker():
    """Background loop that checks and releases expired firewall blocks every 2 seconds."""
    while True:
        await asyncio.sleep(2)
        sweep_expired_containments()


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(_auto_unban_worker())
    yield
    task.cancel()


app = FastAPI(title="Mini-SOAR Incident Response Engine", version="2.0.0", lifespan=lifespan)


class SecurityAlert(BaseModel):
    alert_id: str = Field(..., example="wazuh-90210")
    category: str = Field(..., example="brute_force")
    severity: int = Field(..., ge=1, le=15, example=10)
    src_ip: Optional[str] = Field(None, example="203.0.113.45")
    agent_ip: Optional[str] = Field(None, example="192.168.1.55")
    description: str = Field(..., example="Multiple failed SSH login attempts detected")


@app.get("/", response_class=HTMLResponse)
def dashboard_ui():
    return DASHBOARD_HTML


@app.get("/health")
def health_check():
    return {"status": "online", "dry_run": DRY_RUN}


@app.get("/api/state")
def dashboard_state():
    return get_dashboard_state()


@app.post("/api/unblock/{target}")
def manual_unblock(
    target: str,
    x_api_key: str = Header(..., alias="X-API-Key"),
):
    if x_api_key != WEBHOOK_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API Key")

    result = unblock_target(target, trigger="manual_unban")
    if result.get("status") == "not_found":
        raise HTTPException(status_code=404, detail=result["detail"])
    return {"target": target, "dry_run": DRY_RUN, "result": result}


@app.post("/webhook/alert")
def receive_alert(
    alert: SecurityAlert,
    x_api_key: str = Header(..., alias="X-API-Key"),
):
    if x_api_key != WEBHOOK_API_KEY:
        raise HTTPException(status_code=401, detail="Invalid API Key")

    result = process_alert(alert.model_dump())
    return {"alert_id": alert.alert_id, "dry_run": DRY_RUN, "result": result}