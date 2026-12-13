#!/usr/bin/env python3
"""
Wazuh Custom Integration Script for Mini-SOAR.
Deploy on Wazuh Manager:
  cp custom-soar.py /var/ossec/integrations/custom-soar.py
  chmod 750 /var/ossec/integrations/custom-soar.py
  chown root:wazuh /var/ossec/integrations/custom-soar.py
"""
import json
import sys
import urllib.error
import urllib.request


def map_wazuh_category(groups: list[str]) -> str:
    group_set = {g.lower() for g in groups}
    if group_set & {"ransomware", "malware", "rootcheck", "syscheck"}:
        return "ransomware_behavior"
    if group_set & {"recon", "portscan", "ids"}:
        return "port_scan"
    if group_set & {"authentication_failed", "authentication_failures", "sshd", "brute_force"}:
        return "brute_force"
    return "brute_force"


def main() -> None:
    if len(sys.argv) < 4:
        sys.exit(1)

    alert_file_path = sys.argv[1]
    api_key = sys.argv[2]
    hook_url = sys.argv[3]

    with open(alert_file_path, "r", encoding="utf-8") as f:
        wazuh_alert = json.load(f)

    rule = wazuh_alert.get("rule", {})
    data = wazuh_alert.get("data", {})
    agent = wazuh_alert.get("agent", {})

    soar_payload = {
        "alert_id": f"wazuh-{wazuh_alert.get('id', '0')}",
        "category": map_wazuh_category(rule.get("groups", [])),
        "severity": int(rule.get("level", 7)),
        "src_ip": data.get("srcip") or wazuh_alert.get("srcip"),
        "agent_ip": agent.get("ip"),
        "description": rule.get("description", "Wazuh SIEM Alert"),
    }

    req = urllib.request.Request(
        hook_url,
        data=json.dumps(soar_payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-API-Key": api_key,
        },
        method="POST",
    )

    try:
        with urllib.request.urlopen(req, timeout=5):
            pass
    except urllib.error.URLError as exc:
        sys.stderr.write(f"Mini-SOAR webhook error: {exc}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()