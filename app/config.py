import os
from typing import Dict, Set

DRY_RUN: bool = os.getenv("SOAR_DRY_RUN", "true").lower() == "true"
API_KEY: str = os.getenv("SOAR_API_KEY", "super-secret-soar-key")

DB_PATH: str = os.getenv("SOAR_DB_PATH", "data/soar_state.db")
AUDIT_LOG_PATH: str = os.getenv("SOAR_AUDIT_LOG_PATH", "logs/soar_audit.jsonl")

AUTO_UNBAN_SECONDS: int = int(os.getenv("SOAR_AUTO_UNBAN_SECONDS", "60"))
SEVERITY_THRESHOLD: int = int(os.getenv("SOAR_SEVERITY_THRESHOLD", "7"))
SOC_MANAGEMENT_IP: str = os.getenv("SOAR_SOC_IP", "10.0.0.1")

# Threat Intelligence APIs
ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
ABUSEIPDB_MIN_CONFIDENCE: int = int(os.getenv("ABUSEIPDB_MIN_CONFIDENCE", "50"))

VIRUSTOTAL_API_KEY: str = os.getenv("VIRUSTOTAL_API_KEY", "")
VIRUSTOTAL_MIN_MALICIOUS: int = int(os.getenv("VIRUSTOTAL_MIN_MALICIOUS", "3"))

CHATOPS_WEBHOOK_URL: str = os.getenv("SOAR_CHATOPS_WEBHOOK_URL", "")

SAFELIST_IPS: Set[str] = {
    "127.0.0.1",
    "::1",
    "0.0.0.0",
    "10.0.0.1",
    "192.168.1.1",
    "192.168.0.1",
}

SAFELIST_DOMAINS: Set[str] = {
    "localhost",
    "microsoft.com",
    "windowsupdate.com",
    "google.com",
    "github.com",
    "ubuntu.com",
}

PLAYBOOK_ROUTING: Dict[str, str] = {
    "brute_force": "block_ip",
    "port_scan": "block_ip",
    "c2_communication": "block_ip",
    "malware_detected": "isolate_host",
    "ransomware_behavior": "isolate_host",
}

APPROVAL_REQUIRED_PLAYBOOKS: Set[str] = {
    item.strip()
    for item in os.getenv("SOAR_APPROVAL_PLAYBOOKS", "isolate_host").split(",")
    if item.strip()
}

MITRE_MAPPING: Dict[str, Dict[str, str]] = {
    "brute_force": {"id": "T1110", "name": "Brute Force"},
    "port_scan": {"id": "T1595", "name": "Active Scanning"},
    "c2_communication": {"id": "T1071", "name": "Application Layer Protocol"},
    "malware_detected": {"id": "T1204", "name": "User Execution"},
    "ransomware_behavior": {"id": "T1486", "name": "Data Encrypted for Impact"},
}
