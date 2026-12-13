import json
import urllib.error
import urllib.request
from datetime import datetime, timezone
from typing import Optional
import app.config as config


def send_soc_notification(
    event_type: str,
    alert_id: str,
    category: str,
    target: str,
    playbook: str,
    reason: str,
    mode: str,
    threat_intel: Optional[dict] = None,
) -> dict:
    """
    Posts a formatted containment or rollback alert card to Discord or Slack.
    """
    webhook_url = config.CHATOPS_WEBHOOK_URL.strip()
    mitre_tag = config.MITRE_MAPPING.get(category.lower(), "N/A (Rollback / Lifecycle)")

    intel_summary = "Internal Endpoint (No External Lookup)"
    if threat_intel:
        score = threat_intel.get("abuse_confidence_score", "N/A")
        country = threat_intel.get("country", "??")
        isp = threat_intel.get("isp", "Unknown")
        intel_summary = f"{score}% Abuse Confidence | {country} | {isp}"

    if not webhook_url:
        return {
            "status": "simulated",
            "detail": "SOAR_CHATOPS_WEBHOOK_URL not set; notification logged locally",
            "mitre": mitre_tag,
        }

    is_containment = event_type.upper() == "CONTAINMENT"
    title = (
        f"[Mini-SOAR] Active Containment Executed ({playbook})"
        if is_containment
        else f"[Mini-SOAR] Containment Released ({playbook})"
    )

    if "discord.com" in webhook_url.lower() or "discordapp.com" in webhook_url.lower():
        payload = {
            "username": "Mini-SOAR Responder",
            "embeds": [
                {
                    "title": title,
                    "color": 15158332 if is_containment else 3066993,  # Red vs Green
                    "fields": [
                        {"name": "Target IP", "value": f"`{target}`", "inline": True},
                        {"name": "Alert ID", "value": f"`{alert_id}`", "inline": True},
                        {"name": "Execution Mode", "value": mode.upper(), "inline": True},
                        {"name": "MITRE ATT&CK", "value": mitre_tag, "inline": False},
                        {"name": "Threat Intelligence", "value": intel_summary, "inline": False},
                        {"name": "Details", "value": reason, "inline": False},
                    ],
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                }
            ],
        }
    else:
        # Slack Incoming Webhook payload format
        payload = {
            "text": f"*{title}*",
            "attachments": [
                {
                    "color": "#ef4444" if is_containment else "#22c55e",
                    "fields": [
                        {"title": "Target IP", "value": target, "short": True},
                        {"title": "Alert ID", "value": alert_id, "short": True},
                        {"title": "Execution Mode", "value": mode.upper(), "short": True},
                        {"title": "MITRE ATT&CK", "value": mitre_tag, "short": True},
                        {"title": "Threat Intel", "value": intel_summary, "short": False},
                        {"title": "Details", "value": reason, "short": False},
                    ],
                }
            ],
        }

    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "Mini-SOAR-Engine/2.0",
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return {"status": "sent", "http_code": resp.status, "mitre": mitre_tag}
    except (urllib.error.URLError, TimeoutError) as exc:
        return {"status": "failed", "detail": str(exc), "mitre": mitre_tag}