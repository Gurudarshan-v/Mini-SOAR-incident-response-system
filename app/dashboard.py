DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Mini-SOAR | SOC Operations Console</title>
  <style>
    :root {
      --bg: #0b1120;
      --panel: #111827;
      --border: #1f2937;
      --text: #f3f4f6;
      --muted: #9ca3af;
      --accent: #38bdf8;
      --danger: #ef4444;
      --warn: #f59e0b;
      --success: #10b981;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      padding: 24px;
    }
    .container { max-width: 1200px; margin: 0 auto; }
    header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
      padding-bottom: 18px;
      border-bottom: 1px solid var(--border);
      margin-bottom: 24px;
    }
    h1 { margin: 0; font-size: 1.4rem; letter-spacing: 0.02em; }
    .subtitle { color: var(--muted); font-size: 0.88rem; margin-top: 4px; }
    .badges { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
    .badge {
      padding: 6px 12px;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 600;
      background: #1e293b;
      border: 1px solid #334155;
    }
    .badge.dry { color: #38bdf8; border-color: #0284c7; }
    .badge.live { color: #ef4444; border-color: #dc2626; }
    .badge.hitl { color: #fbbf24; border-color: #d97706; }
    .grid {
      display: grid;
      grid-template-columns: 1fr;
      gap: 20px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 18px;
    }
    .card h2 {
      margin: 0 0 14px 0;
      font-size: 1.02rem;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .sim-buttons {
      display: flex;
      flex-wrap: wrap;
      gap: 10px;
    }
    button {
      cursor: pointer;
      border: 1px solid #374151;
      background: #1f2937;
      color: var(--text);
      padding: 9px 14px;
      border-radius: 8px;
      font-size: 0.85rem;
      font-weight: 600;
      transition: all 0.15s ease;
    }
    button:hover { border-color: var(--accent); background: #263244; }
    button.btn-approve { background: #065f46; border-color: #10b981; color: #ecfdf5; }
    button.btn-approve:hover { background: #047857; }
    button.btn-reject { background: #7f1d1d; border-color: #ef4444; color: #fef2f2; }
    button.btn-reject:hover { background: #991b1b; }
    button.btn-unblock { background: #1e3a8a; border-color: #3b82f6; padding: 6px 10px; font-size: 0.78rem; }
    .sim-status {
      margin-top: 12px;
      font-size: 0.84rem;
      color: var(--accent);
      min-height: 20px;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      font-size: 0.85rem;
    }
    th, td {
      text-align: left;
      padding: 10px 8px;
      border-bottom: 1px solid var(--border);
    }
    th { color: var(--muted); font-weight: 600; font-size: 0.78rem; text-transform: uppercase; }
    .pill {
      display: inline-block;
      padding: 3px 8px;
      border-radius: 6px;
      font-size: 0.75rem;
      font-weight: 600;
      background: #1e293b;
    }
    .pill.warn { background: rgba(245, 158, 11, 0.16); color: #fbbf24; border: 1px solid rgba(245, 158, 11, 0.4); }
    .pill.danger { background: rgba(239, 68, 68, 0.16); color: #f87171; border: 1px solid rgba(239, 68, 68, 0.4); }
    .pill.ok { background: rgba(16, 185, 129, 0.16); color: #34d399; border: 1px solid rgba(16, 185, 129, 0.4); }
    .empty { color: var(--muted); font-size: 0.85rem; padding: 8px 0; }
    .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
    .key-bar { display: flex; gap: 8px; align-items: center; margin-bottom: 12px; }
    .key-bar input {
      background: #0f172a;
      border: 1px solid #334155;
      color: var(--text);
      padding: 6px 10px;
      border-radius: 6px;
      font-size: 0.82rem;
      width: 220px;
    }
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>Mini-SOAR Operations Console</h1>
        <div class="subtitle">Automated SIEM Triage, Threat Intel Enrichment &amp; Human-in-the-Loop Containment</div>
      </div>
      <div class="badges">
        <span id="modeBadge" class="badge dry">MODE: LOADING...</span>
        <span id="hitlBadge" class="badge hitl">APPROVAL GATE: isolate_host</span>
      </div>
    </header>

    <div class="grid">
      <div class="card">
        <h2>Alert Simulator &amp; Analyst Session</h2>
        <div class="key-bar">
          <label for="apiKeyInput" style="font-size:0.82rem;color:var(--muted);">X-API-Key:</label>
          <input id="apiKeyInput" type="password" value="super-secret-soar-key" />
        </div>
        <div class="sim-buttons">
          <button onclick="simulateAlert('brute_force', 10, '203.0.113.45', null, '45 failed SSH logins in 60s')">
            1. Simulate SSH Brute-Force (Auto Block)
          </button>
          <button onclick="simulateAlert('ransomware_behavior', 12, '198.51.100.77', '10.0.20.14', 'Mass file encryption detected on finance-ws-14')">
            2. Simulate Ransomware (Queues Approval)
          </button>
          <button onclick="simulateAlert('port_scan', 8, '198.51.100.10', null, 'Low-confidence SYN scan noise')">
            3. Simulate Low-Reputation Noise
          </button>
          <button onclick="simulateAlert('brute_force', 10, '192.168.1.1', null, 'Spoofed gateway traffic')">
            4. Simulate Gateway Safelist Guardrail
          </button>
        </div>
        <div id="simStatus" class="sim-status"></div>
      </div>

      <div class="card" style="border-color: rgba(245, 158, 11, 0.45);">
        <h2>
          <span>Pending Analyst Approvals (Human-in-the-Loop)</span>
          <span id="approvalCount" class="pill warn">0 Pending</span>
        </h2>
        <div id="approvalsContainer" class="empty">No high-impact actions waiting for analyst approval.</div>
      </div>

      <div class="card">
        <h2>
          <span>Active Containments &amp; Auto-Rollback Timers</span>
          <span id="activeCount" class="pill danger">0 Active</span>
        </h2>
        <div id="activeContainer" class="empty">No active firewall blocks or host isolations.</div>
      </div>

      <div class="card">
        <h2>Recent SOAR Audit Trail (JSONL)</h2>
        <div id="auditContainer" class="empty">Waiting for incoming telemetry...</div>
      </div>
    </div>
  </div>

  <script>
    function getApiKey() {
      return document.getElementById("apiKeyInput").value.trim();
    }

    async function simulateAlert(category, severity, src_ip, host_ip, description) {
      const statusEl = document.getElementById("simStatus");
      statusEl.textContent = "Dispatching alert to SOAR webhook...";
      try {
        const res = await fetch("/webhook/alert", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-Key": getApiKey()
          },
          body: JSON.stringify({ category, severity, src_ip, host_ip, description })
        });
        const data = await res.json();
        if (!res.ok) {
          statusEl.textContent = "Error: " + (data.detail || res.statusText);
        } else if (data.status === "pending_approval") {
          statusEl.textContent = `Queued for Analyst Approval (${data.approval_id}): ${data.playbook} on ${data.target}`;
        } else {
          statusEl.textContent = `Result [${data.status}]: ${data.reason || data.playbook + " -> " + data.target}`;
        }
        await refreshState();
      } catch (err) {
        statusEl.textContent = "Request failed: " + err.message;
      }
    }

    async function resolveApproval(approvalId, action) {
      const statusEl = document.getElementById("simStatus");
      try {
        const res = await fetch(`/api/approvals/${approvalId}/${action}`, {
          method: "POST",
          headers: { "X-API-Key": getApiKey() }
        });
        const data = await res.json();
        if (!res.ok) {
          statusEl.textContent = "Approval error: " + (data.detail || res.statusText);
        } else {
          statusEl.textContent = `Approval ${approvalId} -> ${data.status} (${data.target})`;
        }
        await refreshState();
      } catch (err) {
        statusEl.textContent = "Request failed: " + err.message;
      }
    }

    async function manualUnblock(target) {
      const statusEl = document.getElementById("simStatus");
      try {
        const res = await fetch(`/api/unblock/${encodeURIComponent(target)}`, {
          method: "POST",
          headers: { "X-API-Key": getApiKey() }
        });
        const data = await res.json();
        statusEl.textContent = res.ok
          ? `Released containment for ${data.target}`
          : "Unblock error: " + (data.detail || res.statusText);
        await refreshState();
      } catch (err) {
        statusEl.textContent = "Request failed: " + err.message;
      }
    }

    async function refreshState() {
      try {
        const res = await fetch("/api/state");
        const state = await res.json();

        const modeBadge = document.getElementById("modeBadge");
        if (state.dry_run) {
          modeBadge.textContent = "MODE: DRY_RUN (SAFE)";
          modeBadge.className = "badge dry";
        } else {
          modeBadge.textContent = "MODE: LIVE FIREWALL";
          modeBadge.className = "badge live";
        }

        const hitlBadge = document.getElementById("hitlBadge");
        const gates = (state.approval_required_playbooks || []).join(", ") || "none";
        hitlBadge.textContent = `APPROVAL GATE: ${gates}`;

        // Render Pending Approvals
        const approvals = state.pending_approvals || [];
        document.getElementById("approvalCount").textContent = `${approvals.length} Pending`;
        const approvalsEl = document.getElementById("approvalsContainer");
        if (approvals.length === 0) {
          approvalsEl.innerHTML = '<div class="empty">No high-impact actions waiting for analyst approval.</div>';
        } else {
          approvalsEl.innerHTML = `
            <table>
              <thead>
                <tr>
                  <th>Approval ID</th>
                  <th>Playbook</th>
                  <th>Target Host</th>
                  <th>MITRE ATT&amp;CK</th>
                  <th>Reason</th>
                  <th>Waiting</th>
                  <th>Analyst Decision</th>
                </tr>
              </thead>
              <tbody>
                ${approvals.map(a => `
                  <tr>
                    <td class="mono">${a.approval_id}</td>
                    <td><span class="pill warn">${a.playbook}</span></td>
                    <td class="mono">${a.target}</td>
                    <td>${a.mitre_id} – ${a.mitre_name}</td>
                    <td>${a.description || a.category}</td>
                    <td>${a.wait_seconds}s</td>
                    <td style="display:flex;gap:6px;">
                      <button class="btn-approve" onclick="resolveApproval('${a.approval_id}', 'approve')">Approve &amp; Execute</button>
                      <button class="btn-reject" onclick="resolveApproval('${a.approval_id}', 'reject')">Reject</button>
                    </td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          `;
        }

        // Render Active Containments
        const active = state.active_containments || [];
        document.getElementById("activeCount").textContent = `${active.length} Active`;
        const activeEl = document.getElementById("activeContainer");
        if (active.length === 0) {
          activeEl.innerHTML = '<div class="empty">No active firewall blocks or host isolations.</div>';
        } else {
          activeEl.innerHTML = `
            <table>
              <thead>
                <tr>
                  <th>Target</th>
                  <th>Playbook</th>
                  <th>Category</th>
                  <th>MITRE</th>
                  <th>Auto-Rollback</th>
                  <th>Action</th>
                </tr>
              </thead>
              <tbody>
                ${active.map(c => `
                  <tr>
                    <td class="mono">${c.target}</td>
                    <td><span class="pill danger">${c.playbook}</span></td>
                    <td>${c.category}</td>
                    <td class="mono">${c.mitre_id}</td>
                    <td>${c.remaining_seconds}s remaining</td>
                    <td><button class="btn-unblock" onclick="manualUnblock('${c.target}')">Unblock Now</button></td>
                  </tr>
                `).join("")}
              </tbody>
            </table>
          `;
        }

        // Render Audit Logs
        const audits = state.audit_logs || [];
        const auditEl = document.getElementById("auditContainer");
        if (audits.length === 0) {
          auditEl.innerHTML = '<div class="empty">Waiting for incoming telemetry...</div>';
        } else {
          auditEl.innerHTML = `
            <table>
              <thead>
                <tr>
                  <th>Timestamp (UTC)</th>
                  <th>Status</th>
                  <th>Playbook / Category</th>
                  <th>Target</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                ${audits.map(log => {
                  const st = log.status || "info";
                  const cls = st.includes("executed") ? "ok" : (st.includes("approval_queued") ? "warn" : "");
                  return `
                    <tr>
                      <td class="mono" style="font-size:0.78rem;">${(log.timestamp || "").replace("T", " ").slice(0, 19)}</td>
                      <td><span class="pill ${cls}">${st}</span></td>
                      <td>${log.playbook || log.category || "-"}</td>
                      <td class="mono">${log.target || "-"}</td>
                      <td style="color:var(--muted);">${log.reason || log.mitre || log.approval_id || "-"}</td>
                    </tr>
                  `;
                }).join("")}
              </tbody>
            </table>
          `;
        }
      } catch (err) {
        console.error(err);
      }
    }

    refreshState();
    setInterval(refreshState, 2000);
  </script>
</body>
</html>
"""
