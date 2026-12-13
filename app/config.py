import os

# Toggle False on a Linux/Windows lab host with admin privileges to enforce real firewall rules
DRY_RUN: bool = os.getenv("SOAR_DRY_RUN", "true").lower() == "true"

# Shared secret to authenticate incoming webhooks and dashboard actions
WEBHOOK_API_KEY: str = os.getenv("SOAR_API_KEY", "super-secret-soar-key")

# AbuseIPDB Threat Intelligence settings (optional — simulates intel if key is empty)
ABUSEIPDB_API_KEY: str = os.getenv("ABUSEIPDB_API_KEY", "")
ABUSEIPDB_MIN_CONFIDENCE: int = int(os.getenv("ABUSEIPDB_MIN_CONFIDENCE", "50"))

# Discord or Slack Incoming Webhook URL for real-time SOC notifications
CHATOPS_WEBHOOK_URL: str = os.getenv("SOAR_CHATOPS_WEBHOOK_URL", "")

# SQLite database path for persistent active bans and cooldowns
DB_PATH: str = os.getenv("SOAR_DB_PATH", "data/soar_state.db")

# Critical infrastructure that must NEVER be blocked or isolated
SAFELIST_IPS: set[str] = {
    "127.0.0.1",
    "::1",
    "192.168.1.1",   # Default gateway
    "10.0.0.1",      # Management / SOC server
}

# Prevent duplicate playbook execution for the same target within N seconds
COOLDOWN_SECONDS: int = 300

# Automatically roll back firewall blocks/quarantines after N seconds
AUTO_UNBAN_SECONDS: int = int(os.getenv("SOAR_AUTO_UNBAN_SECONDS", "60"))

# Map alert categories/tags to specific playbooks
PLAYBOOK_ROUTING: dict[str, str] = {
    "brute_force": "block_ip",
    "port_scan": "block_ip",
    "malware_detected": "isolate_host",
    "ransomware_behavior": "isolate_host",
}

# MITRE ATT&CK technique mapping for SOC context & ChatOps cards
MITRE_MAPPING: dict[str, str] = {
    "brute_force": "T1110 - Brute Force",
    "port_scan": "T1595 - Active Scanning",
    "malware_detected": "T1204 - User Execution",
    "ransomware_behavior": "T1486 - Data Encrypted for Impact",
}