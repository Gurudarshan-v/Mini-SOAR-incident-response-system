import inspect
import ipaddress
import json
import os
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Sequence

from app import config, threat_intel
from app.db import StateDB
from playbooks import block_ip as block_ip_pb
from playbooks import isolate_host as isolate_host_pb

try:
    from playbooks import notify_soc
except Exception:
    notify_soc = None


class SOAREngine:
    def __init__(
        self,
        db_path: Optional[str] = None,
        audit_log_path: Optional[str] = None,
    ):
        self.db = StateDB(db_path or config.DB_PATH)
        self.audit_log_path = audit_log_path or config.AUDIT_LOG_PATH
        parent = os.path.dirname(self.audit_log_path)
        if parent:
            os.makedirs(parent, exist_ok=True)

    @staticmethod
    def validate_ip(ip_str: Optional[str]) -> str:
        if not ip_str or not isinstance(ip_str, str):
            raise ValueError("Missing IP address")
        cleaned = ip_str.strip()
        ipaddress.ip_address(cleaned)
        return cleaned

    @staticmethod
    def _resolve_fn(
        module: Any,
        preferred_names: Sequence[str],
        include_token: str,
        exclude_token: Optional[str] = None,
    ) -> Callable[..., Any]:
        for name in preferred_names:
            fn = getattr(module, name, None)
            if callable(fn):
                return fn
        for name in dir(module):
            if name.startswith("_"):
                continue
            if include_token in name and (not exclude_token or exclude_token not in name):
                fn = getattr(module, name, None)
                if callable(fn):
                    return fn
        raise AttributeError(
            f"No matching callable found in {module.__name__} for {preferred_names}"
        )

    def _write_audit(self, entry: Dict[str, Any]) -> None:
        record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **entry,
        }
        with open(self.audit_log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(record) + "\n")

    def _read_recent_audits(self, limit: int = 25) -> List[Dict[str, Any]]:
        if not os.path.exists(self.audit_log_path):
            return []
        with open(self.audit_log_path, "r", encoding="utf-8") as f:
            lines = f.readlines()
        entries = []
        for line in reversed(lines[-limit:]):
            line = line.strip()
            if line:
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
        return entries

    def _check_reputation(self, ip: str) -> Dict[str, Any]:
        res = threat_intel.check_ip_reputation(ip)
        score = int(res.get("abuse_confidence_score", res.get("score", 0)))
        return {
            "score": score,
            "malicious": score >= config.ABUSEIPDB_MIN_CONFIDENCE,
            "source": res.get("source", "AbuseIPDB"),
        }

    def _check_file_hash(self, file_hash: str) -> Dict[str, Any]:
        return threat_intel.enrich_hash(file_hash)

    def _check_domain(self, domain: str) -> Dict[str, Any]:
        return threat_intel.enrich_domain(domain)

    def _notify(self, payload: Dict[str, Any]) -> None:
        if notify_soc is None or not config.CHATOPS_WEBHOOK_URL:
            return
        fn = getattr(notify_soc, "send_soc_alert", None) or getattr(
            notify_soc, "notify_soc", None
        )
        if callable(fn):
            try:
                sig = inspect.signature(fn)
                if len(sig.parameters) == 1:
                    fn(payload)
                else:
                    fn(
                        webhook_url=config.CHATOPS_WEBHOOK_URL,
                        alert=payload,
                    )
            except Exception:
                pass

    def _call_playbook_fn(
        self,
        fn: Callable[..., Any],
        target: str,
        reason: str = "SOAR automated containment",
    ) -> Dict[str, Any]:
        sig = inspect.signature(fn)
        kwargs: Dict[str, Any] = {}
        if "reason" in sig.parameters:
            kwargs["reason"] = reason
        if "dry_run" in sig.parameters:
            kwargs["dry_run"] = config.DRY_RUN
        if "soc_ip" in sig.parameters:
            kwargs["soc_ip"] = config.SOC_MANAGEMENT_IP
        res = fn(target, **kwargs)
        return res if isinstance(res, dict) else {"status": "ok", "detail": str(res)}

    def _execute_containment(
        self,
        playbook: str,
        target: str,
        alert_id: str,
        category: str,
        mitre: Dict[str, str],
        description: str = "",
        intel_summary: str = "",
        approved_by: Optional[str] = None,
    ) -> Dict[str, Any]:
        reason_text = description or f"{category} ({mitre['id']})"
        if playbook == "block_ip":
            fn = self._resolve_fn(
                block_ip_pb,
                ("run_block_ip", "block_ip"),
                include_token="block",
                exclude_token="unblock",
            )
            pb_res = self._call_playbook_fn(fn, target, reason=reason_text)
        elif playbook == "isolate_host":
            fn = self._resolve_fn(
                isolate_host_pb,
                ("run_isolate_host", "isolate_host"),
                include_token="isolate",
                exclude_token="unisolate",
            )
            pb_res = self._call_playbook_fn(fn, target, reason=reason_text)
        else:
            raise ValueError(f"Unsupported playbook: {playbook}")

        containment = self.db.add_containment(
            target=target,
            playbook=playbook,
            alert_id=alert_id,
            category=category,
            mitre_id=mitre["id"],
            ttl_seconds=config.AUTO_UNBAN_SECONDS,
        )

        status_label = "approved_and_executed" if approved_by else "executed"
        audit_payload = {
            "status": status_label,
            "alert_id": alert_id,
            "category": category,
            "playbook": playbook,
            "target": target,
            "mitre": f"{mitre['id']} ({mitre['name']})",
            "intel_summary": intel_summary,
            "dry_run": config.DRY_RUN,
            "ttl_seconds": config.AUTO_UNBAN_SECONDS,
            "detail": pb_res,
        }
        if approved_by:
            audit_payload["approved_by"] = approved_by

        self._write_audit(audit_payload)
        self._notify(
            {
                "title": f"SOAR Containment Executed: {playbook}",
                "alert_id": alert_id,
                "category": category,
                "playbook": playbook,
                "target": target,
                "mitre_id": mitre["id"],
                "mitre_name": mitre["name"],
                "description": f"{description} | {intel_summary}".strip(" |"),
                "dry_run": config.DRY_RUN,
            }
        )

        return {
            "status": status_label,
            "alert_id": alert_id,
            "playbook": playbook,
            "target": target,
            "mitre": mitre,
            "intel_summary": intel_summary,
            "dry_run": config.DRY_RUN,
            "expires_at": containment["expires_at"],
            "playbook_result": pb_res,
        }

    def process_alert(self, alert: Dict[str, Any]) -> Dict[str, Any]:
        raw_alert_id = alert.get("alert_id")
        alert_id = str(raw_alert_id) if raw_alert_id else f"ALRT-{uuid.uuid4().hex[:6].upper()}"
        category = str(alert.get("category", "unknown")).strip().lower()
        severity = int(alert.get("severity", 0))
        description = str(alert.get("description", ""))
        src_ip = alert.get("src_ip")
        host_ip = alert.get("host_ip")
        file_hash = alert.get("file_hash")
        domain = alert.get("domain")

        if severity < config.SEVERITY_THRESHOLD:
            self._write_audit(
                {
                    "status": "ignored_low_severity",
                    "alert_id": alert_id,
                    "category": category,
                    "severity": severity,
                }
            )
            return {
                "status": "ignored_low_severity",
                "alert_id": alert_id,
                "reason": f"Severity {severity} below threshold {config.SEVERITY_THRESHOLD}",
            }

        playbook = config.PLAYBOOK_ROUTING.get(category)
        if not playbook:
            self._write_audit(
                {
                    "status": "ignored_unmapped_category",
                    "alert_id": alert_id,
                    "category": category,
                }
            )
            return {
                "status": "ignored_unmapped_category",
                "alert_id": alert_id,
                "reason": f"No playbook mapped for category '{category}'",
            }

        raw_target = host_ip if playbook == "isolate_host" and host_ip else src_ip
        target = self.validate_ip(raw_target)

        # Validate & enrich optional VirusTotal indicators early to reject malformed inputs
        vt_notes: List[str] = []
        vt_results: List[Dict[str, Any]] = []

        if file_hash:
            hash_intel = self._check_file_hash(file_hash)
            vt_results.append(hash_intel)
            vt_notes.append(
                f"VT SHA256: {hash_intel['malicious_count']}/{hash_intel['total_engines']} ({hash_intel['threat_label']})"
            )

        if domain:
            domain_intel = self._check_domain(domain)
            vt_results.append(domain_intel)
            vt_notes.append(
                f"VT Domain [{domain_intel['indicator']}]: {domain_intel['malicious_count']}/{domain_intel['total_engines']} ({domain_intel['threat_label']})"
            )

        if target in config.SAFELIST_IPS:
            self._write_audit(
                {
                    "status": "blocked_by_safelist",
                    "alert_id": alert_id,
                    "category": category,
                    "playbook": playbook,
                    "target": target,
                }
            )
            return {
                "status": "blocked_by_safelist",
                "alert_id": alert_id,
                "target": target,
                "reason": f"Target {target} is protected by SOC safelist",
            }

        if self.db.is_target_contained(target):
            self._write_audit(
                {
                    "status": "suppressed_cooldown",
                    "alert_id": alert_id,
                    "category": category,
                    "playbook": playbook,
                    "target": target,
                }
            )
            return {
                "status": "suppressed_cooldown",
                "alert_id": alert_id,
                "target": target,
                "reason": f"Target {target} is already under active containment",
            }

        if self.db.has_pending_approval(target, playbook):
            self._write_audit(
                {
                    "status": "suppressed_pending_approval",
                    "alert_id": alert_id,
                    "category": category,
                    "playbook": playbook,
                    "target": target,
                }
            )
            return {
                "status": "suppressed_pending_approval",
                "alert_id": alert_id,
                "target": target,
                "reason": f"Action {playbook} for {target} is already queued for analyst approval",
            }

        vt_confirmed_malicious = any(item.get("malicious") for item in vt_results)
        intel_parts: List[str] = []

        if playbook == "block_ip":
            ip_intel = self._check_reputation(target)
            intel_parts.append(f"AbuseIPDB: {ip_intel['score']}%")
            intel_parts.extend(vt_notes)

            if ip_intel["score"] < config.ABUSEIPDB_MIN_CONFIDENCE and not vt_confirmed_malicious:
                self._write_audit(
                    {
                        "status": "suppressed_low_reputation",
                        "alert_id": alert_id,
                        "category": category,
                        "playbook": playbook,
                        "target": target,
                        "abuse_score": ip_intel["score"],
                        "intel_summary": " | ".join(intel_parts),
                    }
                )
                return {
                    "status": "suppressed_low_reputation",
                    "alert_id": alert_id,
                    "target": target,
                    "abuse_score": ip_intel["score"],
                    "intel_summary": " | ".join(intel_parts),
                    "reason": f"AbuseIPDB score {ip_intel['score']}% below minimum {config.ABUSEIPDB_MIN_CONFIDENCE}%",
                }
        else:
            # For host isolation: if SHA256 or domain indicators were supplied and ALL came back clean,
            # suppress host quarantine to avoid isolating endpoints on benign false positives.
            if vt_results and not vt_confirmed_malicious:
                summary = " | ".join(vt_notes)
                self._write_audit(
                    {
                        "status": "suppressed_clean_indicators",
                        "alert_id": alert_id,
                        "category": category,
                        "playbook": playbook,
                        "target": target,
                        "intel_summary": summary,
                    }
                )
                return {
                    "status": "suppressed_clean_indicators",
                    "alert_id": alert_id,
                    "target": target,
                    "intel_summary": summary,
                    "reason": f"Supplied VirusTotal indicators below threshold ({summary})",
                }
            intel_parts.extend(vt_notes or ["Behavioral telemetry (no IOC hash/domain)"])

        intel_summary = " | ".join(intel_parts)
        mitre = config.MITRE_MAPPING.get(
            category, {"id": "T0000", "name": "Unmapped Technique"}
        )

        if playbook in config.APPROVAL_REQUIRED_PLAYBOOKS:
            approval_id = f"APR-{uuid.uuid4().hex[:8].upper()}"
            record = self.db.create_pending_approval(
                {
                    "approval_id": approval_id,
                    "alert_id": alert_id,
                    "category": category,
                    "severity": severity,
                    "playbook": playbook,
                    "target": target,
                    "src_ip": src_ip,
                    "host_ip": host_ip,
                    "description": description,
                    "mitre_id": mitre["id"],
                    "mitre_name": mitre["name"],
                    "intel_summary": intel_summary,
                    "created_at": time.time(),
                }
            )
            self._write_audit(
                {
                    "status": "approval_queued",
                    "approval_id": approval_id,
                    "alert_id": alert_id,
                    "category": category,
                    "playbook": playbook,
                    "target": target,
                    "mitre": f"{mitre['id']} ({mitre['name']})",
                    "intel_summary": intel_summary,
                    "reason": "Human-in-the-Loop approval required before execution",
                }
            )
            self._notify(
                {
                    "title": f"APPROVAL REQUIRED ({approval_id}): {playbook} on {target}",
                    "alert_id": alert_id,
                    "category": category,
                    "playbook": playbook,
                    "target": target,
                    "mitre_id": mitre["id"],
                    "mitre_name": mitre["name"],
                    "description": f"{description} | {intel_summary}".strip(" |"),
                    "dry_run": config.DRY_RUN,
                }
            )
            return {
                "status": "pending_approval",
                "approval_id": approval_id,
                "alert_id": alert_id,
                "playbook": playbook,
                "target": target,
                "mitre": mitre,
                "intel_summary": intel_summary,
                "record": record,
            }

        return self._execute_containment(
            playbook=playbook,
            target=target,
            alert_id=alert_id,
            category=category,
            mitre=mitre,
            description=description,
            intel_summary=intel_summary,
        )

    def approve_action(
        self, approval_id: str, analyst: str = "soc_analyst"
    ) -> Dict[str, Any]:
        resolved = self.db.resolve_pending_approval(approval_id, status="approved")
        if not resolved:
            raise KeyError(f"Pending approval '{approval_id}' not found or already resolved")

        target = self.validate_ip(resolved["target"])
        if target in config.SAFELIST_IPS:
            raise ValueError(f"Target {target} is protected by SOC safelist")

        mitre = {"id": resolved["mitre_id"], "name": resolved["mitre_name"]}
        result = self._execute_containment(
            playbook=resolved["playbook"],
            target=target,
            alert_id=resolved["alert_id"],
            category=resolved["category"],
            mitre=mitre,
            description=resolved.get("description", ""),
            intel_summary=resolved.get("intel_summary", ""),
            approved_by=analyst,
        )
        result["approval_id"] = approval_id
        return result

    def reject_action(
        self, approval_id: str, analyst: str = "soc_analyst"
    ) -> Dict[str, Any]:
        resolved = self.db.resolve_pending_approval(approval_id, status="rejected")
        if not resolved:
            raise KeyError(f"Pending approval '{approval_id}' not found or already resolved")

        self._write_audit(
            {
                "status": "approval_rejected",
                "approval_id": approval_id,
                "alert_id": resolved["alert_id"],
                "category": resolved["category"],
                "playbook": resolved["playbook"],
                "target": resolved["target"],
                "rejected_by": analyst,
            }
        )
        return {
            "status": "rejected",
            "approval_id": approval_id,
            "alert_id": resolved["alert_id"],
            "playbook": resolved["playbook"],
            "target": resolved["target"],
        }

    def unblock_target(self, target: str, reason: str = "manual") -> Optional[Dict[str, Any]]:
        cleaned = self.validate_ip(target)
        existing = self.db.remove_containment(cleaned)
        if not existing:
            return None

        playbook = existing["playbook"]
        if playbook == "block_ip":
            fn = self._resolve_fn(
                block_ip_pb,
                ("run_unblock_ip", "unblock_ip", "rollback_block_ip"),
                include_token="unblock",
            )
            pb_res = self._call_playbook_fn(fn, cleaned, reason=reason)
        elif playbook == "isolate_host":
            fn = self._resolve_fn(
                isolate_host_pb,
                ("run_unisolate_host", "unisolate_host", "rollback_isolate_host"),
                include_token="unisolate",
            )
            pb_res = self._call_playbook_fn(fn, cleaned, reason=reason)
        else:
            pb_res = {"status": "released"}

        self._write_audit(
            {
                "status": "unblocked",
                "reason": reason,
                "alert_id": existing["alert_id"],
                "playbook": playbook,
                "target": cleaned,
                "dry_run": config.DRY_RUN,
                "detail": pb_res,
            }
        )
        return {
            "status": "unblocked",
            "reason": reason,
            "target": cleaned,
            "playbook": playbook,
            "playbook_result": pb_res,
        }

    def sweep_expired(self) -> List[Dict[str, Any]]:
        expired = self.db.get_expired_containments()
        released = []
        for item in expired:
            res = self.unblock_target(item["target"], reason="auto_ttl_expired")
            if res:
                released.append(res)
        return released

    def get_state(self) -> Dict[str, Any]:
        return {
            "dry_run": config.DRY_RUN,
            "approval_required_playbooks": sorted(list(config.APPROVAL_REQUIRED_PLAYBOOKS)),
            "active_containments": self.db.list_active_containments(),
            "pending_approvals": self.db.list_pending_approvals(),
            "audit_logs": self._read_recent_audits(limit=25),
        }
