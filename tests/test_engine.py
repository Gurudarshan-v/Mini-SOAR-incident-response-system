import time
import pytest
from fastapi.testclient import TestClient
import app.config as config
import app.engine as engine
import app.main as main
from playbooks.block_ip import run_block_ip

API_KEY = config.WEBHOOK_API_KEY
HEADERS = {"X-API-Key": API_KEY}


@pytest.fixture(autouse=True)
def isolated_soar_env(tmp_path, monkeypatch):
    """
    Isolates every test with a fresh SQLite DB, temporary audit log,
    forced DRY_RUN=True, and disabled external ChatOps calls.
    """
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "test_soar.db"))
    monkeypatch.setattr(engine, "AUDIT_LOG_PATH", tmp_path / "test_audit.jsonl")
    monkeypatch.setattr(config, "DRY_RUN", True)
    monkeypatch.setattr(main, "DRY_RUN", True)
    monkeypatch.setattr(config, "CHATOPS_WEBHOOK_URL", "")
    monkeypatch.setattr(config, "ABUSEIPDB_API_KEY", "")


@pytest.fixture
def client():
    with TestClient(main.app) as test_client:
        yield test_client


def test_health_endpoint(client):
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json() == {"status": "online", "dry_run": True}


def test_rejects_unauthorized_webhook_requests(client):
    payload = {
        "alert_id": "TEST-401",
        "category": "brute_force",
        "severity": 10,
        "src_ip": "203.0.113.10",
        "description": "Unauthorized test",
    }
    bad_res = client.post("/webhook/alert", json=payload, headers={"X-API-Key": "wrong-key"})
    assert bad_res.status_code == 401

    unblock_res = client.post("/api/unblock/203.0.113.10", headers={"X-API-Key": "wrong-key"})
    assert unblock_res.status_code == 401


def test_safelist_guardrail_protects_gateway(client):
    payload = {
        "alert_id": "TEST-SAFE",
        "category": "brute_force",
        "severity": 12,
        "src_ip": "192.168.1.1",
        "description": "False positive targeting gateway",
    }
    res = client.post("/webhook/alert", json=payload, headers=HEADERS)
    assert res.status_code == 200
    assert res.json()["result"]["action"] == "blocked_by_guardrail"

    state = client.get("/api/state").json()
    assert state["active_containments"] == []


def test_low_severity_alert_ignored(client):
    payload = {
        "alert_id": "TEST-LOW",
        "category": "brute_force",
        "severity": 4,
        "src_ip": "203.0.113.20",
        "description": "Low severity informational event",
    }
    res = client.post("/webhook/alert", json=payload, headers=HEADERS)
    assert res.status_code == 200
    assert res.json()["result"]["action"] == "ignored"


def test_block_ip_and_cooldown_deduplication(client):
    payload = {
        "alert_id": "TEST-BRUTE",
        "category": "brute_force",
        "severity": 10,
        "src_ip": "203.0.113.45",
        "description": "45 failed SSH logins",
    }
    first = client.post("/webhook/alert", json=payload, headers=HEADERS).json()
    assert first["result"]["status"] == "simulated"
    assert first["result"]["playbook"] == "block_ip"

    # Immediate duplicate alert should be suppressed by cooldown
    second = client.post("/webhook/alert", json=payload, headers=HEADERS).json()
    assert second["result"]["action"] == "deduplicated"


def test_skips_blocking_low_reputation_ip(client, monkeypatch):
    monkeypatch.setattr(
        engine,
        "check_ip_reputation",
        lambda ip: {
            "source": "mock_intel",
            "abuse_confidence_score": 0,
            "country": "US",
            "isp": "Cloudflare DNS",
            "total_reports": 0,
        },
    )
    payload = {
        "alert_id": "TEST-BENIGN",
        "category": "port_scan",
        "severity": 9,
        "src_ip": "1.1.1.1",
        "description": "Benign public resolver scan noise",
    }
    res = client.post("/webhook/alert", json=payload, headers=HEADERS).json()
    assert res["result"]["action"] == "skipped_low_reputation"


def test_host_isolation_and_manual_unblock(client):
    payload = {
        "alert_id": "TEST-RANSOM",
        "category": "ransomware_behavior",
        "severity": 14,
        "agent_ip": "192.168.1.88",
        "description": "Canary file encrypted",
    }
    res = client.post("/webhook/alert", json=payload, headers=HEADERS).json()
    assert res["result"]["status"] == "simulated"
    assert res["result"]["playbook"] == "isolate_host"

    state = client.get("/api/state").json()
    assert len(state["active_containments"]) == 1
    assert state["active_containments"][0]["target"] == "192.168.1.88"

    unblock = client.post("/api/unblock/192.168.1.88", headers=HEADERS).json()
    assert unblock["result"]["status"] == "simulated"
    assert unblock["result"]["playbook"] == "unisolate_host"

    state_after = client.get("/api/state").json()
    assert state_after["active_containments"] == []


def test_auto_unban_sweeper_releases_expired_blocks(client, monkeypatch):
    monkeypatch.setattr(config, "AUTO_UNBAN_SECONDS", 1)
    payload = {
        "alert_id": "TEST-TTL",
        "category": "brute_force",
        "severity": 10,
        "src_ip": "198.51.100.77",
        "description": "Short TTL test",
    }
    client.post("/webhook/alert", json=payload, headers=HEADERS)
    assert len(client.get("/api/state").json()["active_containments"]) == 1

    time.sleep(1.1)
    released = engine.sweep_expired_containments()
    assert len(released) == 1
    assert released[0]["trigger"] == "auto_unban"
    assert client.get("/api/state").json()["active_containments"] == []


def test_command_injection_rejected_by_ip_validator():
    result = run_block_ip("203.0.113.45; calc.exe", "Injection attempt")
    assert result["status"] == "failed"
    assert "Invalid IP address" in result["detail"]