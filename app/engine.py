import json
import time
from datetime import datetime, timezone
from pathlib import Path
import app.config as config
from app import db
from app.threat_intel import check_ip_reputation
from playbooks.block_ip import run_block_ip, run_unblock_ip
from playbooks.isolate_host import run_isolate_host, run_unisolate_host
from playbooks.notify_soc import send_soc_notification

AUDIT_LOG_PATH = Path("logs/soar_audit.jsonl")
AUDIT_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)


def _write_audit_log(record: dict) -> None:
    record["timestamp"] = datetime.now(timezone.utc).isoformat()
    with AUDIT_LOG_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record) + "\n")


def process_alert(alert: dict) -> dict:
    alert_id = alert.get("alert_id", "N/A")
    category = alert.get("category", "").lower()
    src_ip = alert.get("src_ip")
    agent_ip = alert.get("agent_ip")
    severity = alert.get("severity", 0)
    description = alert.get("description", "No description provided")

    if severity < 7:
        result = {"action": "ignored", "reason": f"Severity {severity} below threshold (7)"}
        _write_audit_log({"alert": alert, "outcome": result})
        return result

    playbook_name = config.PLAYBOOK_ROUTING.get(category)
    if not playbook_name:
        result = {"action": "ignored", "reason": f"No playbook mapped for category '{category}'"}
        _write_audit_log({"alert": alert, "outcome": result})
        return result

    target = src_ip if playbook_name == "block_ip" else agent_ip
    if not target:
        result = {"action": "failed", "reason": f"Missing target IP for playbook '{playbook_name}'"}
        _write_audit_log({"alert": alert, "outcome": result})
        return result

    if target in config.SAFELIST_IPS:
        result = {"action": "blocked_by_guardrail", "reason": f"Target {target} is in SAFELIST_IPS"}
        _write_audit_log({"alert": alert, "outcome": result})
        return result

    now = time.time()
    cooldown_expiry = db.get_cooldown(playbook_name, target)
    if cooldown_expiry and cooldown_expiry > now:
        remaining = int(cooldown_expiry - now)
        result = {"action": "deduplicated", "reason": f"Cooldown active for {target} ({remaining}s left)"}
        _write_audit_log({"alert": alert, "outcome": result})
        return result

    intel = None
    if playbook_name == "block_ip":
        intel = check_ip_reputation(target)
        score = intel.get("abuse_confidence_score", 0)
        if score < config.ABUSEIPDB_MIN_CONFIDENCE:
            result = {
                "action": "skipped_low_reputation",
                "reason": f"Abuse score {score}% below threshold ({config.ABUSEIPDB_MIN_CONFIDENCE}%) [{intel.get('isp')}]",
                "threat_intel": intel,
            }
            _write_audit_log({"alert": alert, "outcome": result})
            return result

    if playbook_name == "block_ip":
        outcome = run_block_ip(src_ip=target, reason=description)
    elif playbook_name == "isolate_host":
        outcome = run_isolate_host(agent_ip=target, reason=description)
    else:
        outcome = {"status": "failed", "detail": "Unknown playbook"}

    if intel:
        outcome["threat_intel"] = intel

    if outcome.get("status") in {"executed", "simulated"}:
        db.set_cooldown(playbook_name, target, now + config.COOLDOWN_SECONDS)
        db.upsert_containment(
            {
                "target": target,
                "playbook": playbook_name,
                "alert_id": alert_id,
                "category": category,
                "reason": description,
                "mode": outcome["status"],
                "threat_intel": intel,
                "created_at": datetime.now(timezone.utc).isoformat(),
                "expires_at": now + config.AUTO_UNBAN_SECONDS,
            }
        )
        outcome["chatops"] = send_soc_notification(
            event_type="CONTAINMENT",
            alert_id=alert_id,
            category=category,
            target=target,
            playbook=playbook_name,
            reason=description,
            mode=outcome["status"],
            threat_intel=intel,
        )

    _write_audit_log({"alert": alert, "outcome": outcome})
    return outcome


def unblock_target(target: str, trigger: str = "manual_unban") -> dict:
    entry = db.pop_containment(target)
    if not entry:
        return {"status": "not_found", "detail": f"No active containment found for {target}"}

    playbook = entry["playbook"]
    db.delete_cooldown(playbook, target)

    reason = f"Released via {trigger} (original alert: {entry['alert_id']})"
    if playbook == "block_ip":
        outcome = run_unblock_ip(src_ip=target, reason=reason)
    else:
        outcome = run_unisolate_host(agent_ip=target, reason=reason)

    outcome["trigger"] = trigger
    outcome["chatops"] = send_soc_notification(
        event_type="ROLLBACK",
        alert_id=entry["alert_id"],
        category=trigger,
        target=target,
        playbook=outcome.get("playbook", playbook),
        reason=reason,
        mode=outcome.get("status", "unknown"),
        threat_intel=entry.get("threat_intel"),
    )
    _write_audit_log(
        {
            "alert": {"alert_id": entry["alert_id"], "category": trigger, "target": target},
            "outcome": outcome,
        }
    )
    return outcome


def sweep_expired_containments() -> list[dict]:
    expired_targets = db.get_expired_targets(time.time())
    return [unblock_target(target, trigger="auto_unban") for target in expired_targets]


def get_dashboard_state(log_limit: int = 25) -> dict:
    now = time.time()
    active_list = []
    for item in db.list_active_containments():
        item["seconds_remaining"] = max(0, int(item["expires_at"] - now))
        active_list.append(item)

    recent_logs = []
    if AUDIT_LOG_PATH.exists():
        lines = AUDIT_LOG_PATH.read_text(encoding="utf-8").splitlines()
        for raw_line in reversed(lines[-log_limit:]):
            try:
                recent_logs.append(json.loads(raw_line))
            except json.JSONDecodeError:
                continue

    return {
        "dry_run": config.DRY_RUN,
        "auto_unban_seconds": config.AUTO_UNBAN_SECONDS,
        "intel_mode": "LIVE" if config.ABUSEIPDB_API_KEY else "SIMULATED",
        "active_containments": active_list,
        "audit_logs": recent_logs,
    }