DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Mini-SOAR Operations Console</title>
  <style>
    :root {
      --bg: #0b0f19;
      --panel: #131a2a;
      --border: #23304a;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --accent: #38bdf8;
      --accent-hover: #0284c7;
      --danger: #ef4444;
      --danger-hover: #dc2626;
      --ok: #22c55e;
      --warn: #f59e0b;
    }
    * { box-sizing: border-box; font-family: system-ui, -apple-system, sans-serif; }
    body { margin: 0; background: var(--bg); color: var(--text); padding: 24px; }
    .container { max-width: 1220px; margin: 0 auto; }
    header {
      display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
      gap: 16px; background: var(--panel); border: 1px solid var(--border);
      border-radius: 10px; padding: 16px 20px; margin-bottom: 20px;
    }
    h1 { margin: 0; font-size: 1.25rem; letter-spacing: 0.4px; }
    .badges { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
    .badge {
      padding: 4px 10px; border-radius: 999px; font-size: 0.76rem; font-weight: 600;
      background: #1e293b; border: 1px solid var(--border);
    }
    .badge.live { color: var(--ok); border-color: rgba(34,197,94,0.4); }
    .badge.dry { color: var(--warn); border-color: rgba(245,158,11,0.4); }
    .key-box { display: flex; align-items: center; gap: 8px; font-size: 0.85rem; color: var(--muted); }
    .key-box input, .sim-form input, .sim-form select {
      background: #0b0f19; border: 1px solid var(--border); color: var(--text);
      padding: 7px 10px; border-radius: 6px; font-size: 0.85rem;
    }
    .panel {
      background: var(--panel); border: 1px solid var(--border);
      border-radius: 10px; padding: 20px; margin-bottom: 20px;
    }
    .panel-header {
      display: flex; justify-content: space-between; align-items: center; margin-bottom: 14px;
    }
    .panel-header h2 { margin: 0; font-size: 1.05rem; }
    .sim-presets { display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 14px; }
    .sim-form { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
    button {
      border: none; padding: 7px 13px; border-radius: 6px; cursor: pointer;
      font-weight: 600; font-size: 0.82rem; transition: background 0.15s;
    }
    button.btn-primary { background: var(--accent); color: #0b0f19; }
    button.btn-primary:hover { background: var(--accent-hover); color: #fff; }
    button.btn-secondary { background: #1e293b; color: var(--text); border: 1px solid var(--border); }
    button.btn-secondary:hover { background: #293548; }
    button.unblock-btn { background: var(--danger); color: white; padding: 6px 11px; }
    button.unblock-btn:hover { background: var(--danger-hover); }
    table { width: 100%; border-collapse: collapse; font-size: 0.86rem; }
    th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); }
    th { color: var(--muted); font-weight: 600; text-transform: uppercase; font-size: 0.74rem; }
    code { background: #0b0f19; padding: 2px 6px; border-radius: 4px; color: var(--accent); }
    .pill {
      display: inline-block; padding: 2px 8px; border-radius: 4px;
      font-size: 0.74rem; font-weight: 600; text-transform: uppercase;
    }
    .pill-simulated, .pill-executed { background: rgba(239,68,68,0.18); color: #fca5a5; }
    .pill-deduplicated, .pill-ignored, .pill-skipped_low_reputation { background: rgba(148,163,184,0.18); color: #cbd5e1; }
    .pill-blocked_by_guardrail { background: rgba(245,158,11,0.18); color: #fcd34d; }
    .empty { color: var(--muted); text-align: center; padding: 20px; }
    #toast {
      position: fixed; bottom: 20px; right: 20px; background: #1e293b;
      border: 1px solid var(--accent); padding: 10px 16px; border-radius: 8px;
      font-size: 0.85rem; display: none; z-index: 99;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Mini-SOAR Incident Response Console</h1>
      </div>
      <div class="badges">
        <span id="modeBadge" class="badge">Loading...</span>
        <span id="intelBadge" class="badge">Intel: --</span>
        <span id="ttlBadge" class="badge">Auto-Unban: --s</span>
        <div class="key-box">
          <label for="apiKeyInput">API Key:</label>
          <input id="apiKeyInput" type="password" value="super-secret-soar-key" />
        </div>
      </div>
    </header>

    <section class="panel">
      <div class="panel-header">
        <h2>Alert Simulator (One-Click Playbook Testing)</h2>
        <span style="font-size:0.8rem; color:var(--muted);">Sends real HTTP POST to <code>/webhook/alert</code></span>
      </div>
      <div class="sim-presets">
        <button class="btn-secondary" onclick="firePreset('brute_force', '203.0.113.45', null, 10, '45 failed SSH logins in 60s')">
          1. Simulate SSH Brute-Force (203.0.113.45)
        </button>
        <button class="btn-secondary" onclick="firePreset('ransomware_behavior', null, '192.168.1.88', 14, 'High-entropy canary file modified')">
          2. Simulate Ransomware Quarantine (192.168.1.88)
        </button>
        <button class="btn-secondary" onclick="firePreset('brute_force', '192.168.1.1', null, 10, 'False positive on default gateway')">
          3. Test Gateway Safelist Guardrail (192.168.1.1)
        </button>
      </div>
      <div class="sim-form">
        <select id="customCategory">
          <option value="brute_force">brute_force (block_ip)</option>
          <option value="port_scan">port_scan (block_ip)</option>
          <option value="ransomware_behavior">ransomware_behavior (isolate_host)</option>
        </select>
        <input id="customIp" type="text" placeholder="Target IP (e.g. 198.51.100.24)" value="198.51.100.24" />
        <input id="customDesc" type="text" placeholder="Alert description" value="Custom SOC test trigger" style="min-width:220px;" />
        <button class="btn-primary" onclick="fireCustomAlert()">Fire Custom Alert</button>
      </div>
    </section>

    <section class="panel">
      <div class="panel-header">
        <h2>Active Firewall Containments (<span id="activeCount">0</span>)</h2>
        <span style="font-size:0.8rem; color:var(--muted);">Auto-refreshes every 2s</span>
      </div>
      <table>
        <thead>
          <tr>
            <th>Target IP</th>
            <th>Playbook</th>
            <th>Threat Intel</th>
            <th>Alert ID</th>
            <th>Reason</th>
            <th>Auto-Unban In</th>
            <th>Action</th>
          </tr>
        </thead>
        <tbody id="activeBody">
          <tr><td colspan="7" class="empty">No active firewall blocks or host isolations.</td></tr>
        </tbody>
      </table>
    </section>

    <section class="panel">
      <div class="panel-header">
        <h2>Recent Incident Audit Log (<code>logs/soar_audit.jsonl</code>)</h2>
      </div>
      <table>
        <thead>
          <tr>
            <th>Timestamp (UTC)</th>
            <th>Alert / Trigger</th>
            <th>Target</th>
            <th>Outcome</th>
            <th>Details & Threat Intel</th>
          </tr>
        </thead>
        <tbody id="auditBody">
          <tr><td colspan="5" class="empty">No audit events recorded yet.</td></tr>
        </tbody>
      </table>
    </section>
  </div>

  <div id="toast"></div>

  <script>
    let simCounter = 100;

    function esc(str) {
      return String(str ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;");
    }

    function showToast(msg) {
      const el = document.getElementById("toast");
      el.textContent = msg;
      el.style.display = "block";
      setTimeout(() => { el.style.display = "none"; }, 3500);
    }

    async function sendWebhook(payload) {
      const apiKey = document.getElementById("apiKeyInput").value;
      try {
        const res = await fetch("/webhook/alert", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-API-Key": apiKey },
          body: JSON.stringify(payload)
        });
        const data = await res.json();
        if (!res.ok) {
          showToast(`Error: ${data.detail || "Webhook rejected"}`);
          return;
        }
        const outcome = data.result || {};
        showToast(`Alert ${payload.alert_id}: ${outcome.status || outcome.action}`);
        refreshDashboard();
      } catch (err) {
        showToast("Network error calling /webhook/alert");
      }
    }

    function firePreset(category, srcIp, agentIp, severity, description) {
      simCounter += 1;
      sendWebhook({
        alert_id: `SIM-${simCounter}`,
        category,
        severity,
        src_ip: srcIp,
        agent_ip: agentIp,
        description
      });
    }

    function fireCustomAlert() {
      const category = document.getElementById("customCategory").value;
      const ip = document.getElementById("customIp").value.trim();
      const description = document.getElementById("customDesc").value.trim() || "Manual UI trigger";
      if (!ip) {
        showToast("Enter a target IP address first");
        return;
      }
      const isHostIsolation = category === "ransomware_behavior" || category === "malware_detected";
      firePreset(category, isHostIsolation ? null : ip, isHostIsolation ? ip : null, 11, description);
    }

    async function unblockTarget(targetIp) {
      const apiKey = document.getElementById("apiKeyInput").value;
      try {
        const res = await fetch(`/api/unblock/${encodeURIComponent(targetIp)}`, {
          method: "POST",
          headers: { "X-API-Key": apiKey }
        });
        const data = await res.json();
        if (!res.ok) {
          showToast(`Error: ${data.detail || "Unblock failed"}`);
          return;
        }
        showToast(`Released containment for ${targetIp}`);
        refreshDashboard();
      } catch (err) {
        showToast("Network error calling unblock endpoint");
      }
    }

    function formatIntel(intel) {
      if (!intel) return "N/A (Internal Host)";
      return `Score: ${intel.abuse_confidence_score}% (${intel.country})`;
    }

    async function refreshDashboard() {
      try {
        const res = await fetch("/api/state");
        const data = await res.json();

        const modeBadge = document.getElementById("modeBadge");
        if (data.dry_run) {
          modeBadge.textContent = "MODE: DRY_RUN";
          modeBadge.className = "badge dry";
        } else {
          modeBadge.textContent = "MODE: LIVE ENFORCEMENT";
          modeBadge.className = "badge live";
        }

        const intelBadge = document.getElementById("intelBadge");
        intelBadge.textContent = `AbuseIPDB: ${data.intel_mode}`;
        intelBadge.className = data.intel_mode === "LIVE" ? "badge live" : "badge";

        document.getElementById("ttlBadge").textContent = `Auto-Unban: ${data.auto_unban_seconds}s`;

        const activeBody = document.getElementById("activeBody");
        const items = data.active_containments || [];
        document.getElementById("activeCount").textContent = items.length;

        if (items.length === 0) {
          activeBody.innerHTML = '<tr><td colspan="7" class="empty">No active firewall blocks or host isolations.</td></tr>';
        } else {
          activeBody.innerHTML = items.map(item => `
            <tr>
              <td><code>${esc(item.target)}</code></td>
              <td>${esc(item.playbook)}</td>
              <td>${esc(formatIntel(item.threat_intel))}</td>
              <td>${esc(item.alert_id)}</td>
              <td>${esc(item.reason)}</td>
              <td><strong>${esc(item.seconds_remaining)}s</strong></td>
              <td><button class="unblock-btn" onclick="unblockTarget('${esc(item.target)}')">Unblock Now</button></td>
            </tr>
          `).join("");
        }

        const auditBody = document.getElementById("auditBody");
        const logs = data.audit_logs || [];
        if (logs.length === 0) {
          auditBody.innerHTML = '<tr><td colspan="5" class="empty">No audit events recorded yet.</td></tr>';
        } else {
          auditBody.innerHTML = logs.map(entry => {
            const alert = entry.alert || {};
            const outcome = entry.outcome || {};
            const status = outcome.status || outcome.action || "unknown";
            const target = outcome.target || outcome.target_host || alert.src_ip || alert.agent_ip || alert.target || "-";
            const baseDetail = outcome.command || (outcome.commands ? outcome.commands.join(" ; ") : "") || outcome.reason || outcome.detail || "";
            const intelNote = outcome.threat_intel ? ` | Intel: ${outcome.threat_intel.abuse_confidence_score}% [${outcome.threat_intel.isp}]` : "";
            return `
              <tr>
                <td>${esc(entry.timestamp)}</td>
                <td>${esc(alert.category || "-")} (${esc(alert.alert_id || "N/A")})</td>
                <td><code>${esc(target)}</code></td>
                <td><span class="pill pill-${esc(status)}">${esc(status)}</span></td>
                <td>${esc(baseDetail + intelNote)}</td>
              </tr>
            `;
          }).join("");
        }
      } catch (e) {
        console.error("Dashboard poll failed", e);
      }
    }

    refreshDashboard();
    setInterval(refreshDashboard, 2000);
  </script>
</body>
</html>
"""