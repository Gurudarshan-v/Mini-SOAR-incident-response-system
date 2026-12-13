# Mini-SOAR Incident Response Engine

A lightweight, cross-platform **Security Orchestration, Automation, and Response (SOAR)** engine built with Python and FastAPI. It ingests SIEM alerts (Wazuh, Elastic, or custom webhooks), enriches indicators with **AbuseIPDB** threat intelligence, enforces defense-in-depth guardrails, executes automated containment via **Windows Defender Firewall (`netsh`)** or **Linux (`iptables`)**, persists active state in **SQLite**, posts **MITRE ATT&CK** alert cards to Discord/Slack, and provides a live dark-mode SOC Operations Console.

---

## System Architecture

```text
[ Wazuh SIEM / Elastic / Web Simulator ]
                  │  HTTP POST (/webhook/alert + X-API-Key)
                  ▼
┌─────────────────────────────────────────────────────────┐
│               FastAPI Ingestion & Triage                │
│  • Pydantic Schema & API Key Authentication             │
│  • Severity Gate (>= 7) & Safelist Protection           │
│  • SQLite Cooldown Deduplication (WAL Mode)             │
└────────────────────────────┬────────────────────────────┘
                             │
                             ▼
┌─────────────────────────────────────────────────────────┐
│            AbuseIPDB Threat Intel Enrichment            │
│  • Queries IP reputation score before external blocks   │
│  • Suppresses low-confidence noise (< 50% score)        │
└────────────────────────────┬────────────────────────────┘
                             │
             ┌───────────────┴───────────────┐
             ▼                               ▼
  [ Playbook: block_ip ]          [ Playbook: isolate_host ]
   • Win netsh / Linux iptables    • Cuts external network
   • Drops inbound & outbound      • Keeps SOC IP (10.0.0.1)
             │                               │
             └───────────────┬───────────────┘
                             ▼
┌─────────────────────────────────────────────────────────┐
│    SQLite State DB  •  Auto-Unban Worker  •  ChatOps    │
│  • Persists TTLs across restarts & auto-rolls back      │
│  • Posts MITRE-tagged embeds to Discord / Slack         │
│  • Streams JSONL audit logs to Live Web Console         │
└─────────────────────────────────────────────────────────┘
```

---

## Key Features & Defensive Guardrails

* **Cross-Platform Automated Containment:** Executes `block_ip` and `isolate_host` playbooks natively on **Windows (`netsh advfirewall`)** and **Linux (`iptables`)**, paired with a safe `DRY_RUN` simulation mode.
* **Persistent State & Timed Rollback:** Uses SQLite in WAL mode (`data/soar_state.db`) so active bans and cooldowns survive server restarts, while a background `asyncio` worker automatically releases expired containments.
* **Defense-in-Depth Guardrails:**
  * **Safelist Protection:** Prevents self-inflicted outages by blocking containment against loopback, default gateways, and SOC management IPs.
  * **Command Injection Prevention:** Validates all IP addresses strictly via Python's `ipaddress` library and executes OS firewall binaries using argument lists (`shell=False`).
  * **Cooldown Deduplication:** Suppresses duplicate playbook execution for targets already under active containment.
* **Threat Intelligence Gating:** Enriches external attacker IPs via the **AbuseIPDB v2 API** and skips blocking when confidence scores fall below threshold.
* **Live SOC Console & One-Click Simulator:** Built-in web dashboard at `/` featuring a one-click alert simulator, live auto-unban countdowns, manual **Unblock Now** controls, and a real-time JSONL audit trail.
* **ChatOps & Wazuh SIEM Ready:** Dispatches color-coded incident and rollback cards to Discord or Slack (`playbooks/notify_soc.py`) and includes an official Wazuh integrator script (`integrations/wazuh/custom-soar.py`).

---

## Project Structure

```text
mini-soar/
├── app/
│   ├── __init__.py
│   ├── config.py              # Environment config, safelist, routing & MITRE mappings
│   ├── dashboard.py           # Self-contained dark-mode SOC Operations Console
│   ├── db.py                  # SQLite WAL persistence for active blocks & cooldowns
│   ├── engine.py              # Triage pipeline, guardrails, sweeper & audit logger
│   ├── main.py                # FastAPI server, webhook routes & background worker
│   └── threat_intel.py        # AbuseIPDB v2 reputation lookup & lab range handler
├── integrations/
│   └── wazuh/
│       └── custom-soar.py     # Wazuh SIEM custom integration script
├── playbooks/
│   ├── __init__.py
│   ├── block_ip.py            # Windows netsh / Linux iptables IP block & rollback
│   ├── isolate_host.py        # Host quarantine & restoration playbooks
│   └── notify_soc.py          # Discord & Slack webhook alert formatter
├── tests/
│   ├── __init__.py
│   └── test_engine.py         # Pytest suite verifying guardrails, TTLs & injection defense
├── logs/                      # Runtime JSONL audit logs (gitignored)
├── data/                      # Runtime SQLite database (gitignored)
├── .env.example               # Environment variable template
├── .gitignore
├── requirements.txt
└── README.md
```

---

## MITRE ATT&CK Coverage

| Alert Category | MITRE ATT&CK Technique | Playbook Triggered | Automated Response |
| :--- | :--- | :--- | :--- |
| `brute_force` | **T1110** – Brute Force | `block_ip` | Blocks inbound/outbound traffic from attacker IP |
| `port_scan` | **T1595** – Active Scanning | `block_ip` | Blocks inbound/outbound traffic from scanner IP |
| `malware_detected` | **T1204** – User Execution | `isolate_host` | Quarantines host while keeping SOC management IP open |
| `ransomware_behavior` | **T1486** – Data Encrypted for Impact | `isolate_host` | Quarantines host while keeping SOC management IP open |

---

## Quick Start

### 1. Clone & Set Up Virtual Environment
```bash
git clone <your-repo-url>
cd mini-soar
python -m venv venv

# Windows PowerShell:
.\venv\Scripts\Activate.ps1

# Linux / macOS:
source venv/bin/activate

pip install -r requirements.txt
```

### 2. Start the Server (`DRY_RUN` Safe Mode)
```bash
python -m uvicorn app.main:app --reload --port 8000
```
Open **http://127.0.0.1:8000/** in your browser to view the SOC Operations Console and use the **Alert Simulator** panel to test playbooks with one click.

### 3. Run the Automated Test Suite
```bash
python -m pytest -v
```

---

## Configuration (Environment Variables)

Copy `.env.example` to `.env` or export variables directly in your shell:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `SOAR_DRY_RUN` | `true` | Set to `false` (as Admin/root) to enforce live OS firewall rules |
| `SOAR_API_KEY` | `super-secret-soar-key` | Shared secret required in the `X-API-Key` header |
| `ABUSEIPDB_API_KEY` | `""` | AbuseIPDB v2 API key (uses realistic simulated scores when blank) |
| `ABUSEIPDB_MIN_CONFIDENCE` | `50` | Minimum AbuseIPDB confidence score (0–100) required to block an IP |
| `SOAR_CHATOPS_WEBHOOK_URL` | `""` | Discord or Slack Incoming Webhook URL for real-time SOC notifications |
| `SOAR_AUTO_UNBAN_SECONDS` | `60` | Time-to-live (in seconds) before active blocks automatically roll back |
| `SOAR_DB_PATH` | `data/soar_state.db` | File path for the SQLite state database |

---

## API Endpoints

| Method | Endpoint | Auth Required | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | No | Serves the SOC Operations Console & Alert Simulator UI |
| `GET` | `/health` | No | Returns service health and current `dry_run` mode |
| `GET` | `/api/state` | No | Returns active containments, countdown timers, and recent audit logs |
| `POST` | `/webhook/alert` | `X-API-Key` | Ingests a security alert JSON payload and runs the SOAR pipeline |
| `POST` | `/api/unblock/{target}` | `X-API-Key` | Manually releases an active IP block or host quarantine |

### Example Webhook Request
```bash
curl -X POST [http://127.0.0.1:8000/webhook/alert](http://127.0.0.1:8000/webhook/alert) \
  -H "Content-Type: application/json" \
  -H "X-API-Key: super-secret-soar-key" \
  -d '{
    "alert_id": "ALRT-101",
    "category": "brute_force",
    "severity": 10,
    "src_ip": "203.0.113.45",
    "description": "45 failed SSH logins in 60 seconds"
  }'
```

---

## Wazuh SIEM Integration

To forward live Wazuh alerts to Mini-SOAR:

1. Copy `integrations/wazuh/custom-soar.py` to `/var/ossec/integrations/custom-soar.py` on your Wazuh Manager:
   ```bash
   sudo cp integrations/wazuh/custom-soar.py /var/ossec/integrations/custom-soar.py
   sudo chmod 750 /var/ossec/integrations/custom-soar.py
   sudo chown root:wazuh /var/ossec/integrations/custom-soar.py
   ```
2. Add the integration block to `/var/ossec/etc/ossec.conf` and restart `wazuh-manager`:
   ```xml
   <integration>
     <name>custom-soar.py</name>
     <hook_url>http://<SOAR_SERVER_IP>:8000/webhook/alert</hook_url>
     <api_key>super-secret-soar-key</api_key>
     <level>10</level>
     <alert_format>json</alert_format>
   </integration>
   ```
```