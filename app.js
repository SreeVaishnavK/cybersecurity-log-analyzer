const state = { events: [], findings: [] };

const sampleLog = `2026-12-15T08:00:01Z auth login user=alice ip=203.0.113.10 status=failed reason=password
2026-12-15T08:00:03Z auth login user=alice ip=203.0.113.10 status=failed reason=password
2026-12-15T08:00:05Z auth login user=alice ip=203.0.113.10 status=failed reason=password
2026-12-15T08:00:07Z auth login user=alice ip=203.0.113.10 status=failed reason=password
2026-12-15T08:00:09Z auth login user=alice ip=203.0.113.10 status=failed reason=password
2026-12-15T08:00:11Z auth login user=alice ip=203.0.113.10 status=failed reason=password
203.0.113.20 - - [15/Dec/2026:08:10:10 +0000] "GET /products?id=1%27%20OR%201=1 HTTP/1.1" 500 482 "-" "sqlmap/1.7"
203.0.113.20 - - [15/Dec/2026:08:10:12 +0000] "GET /products?id=1%27%20UNION%20SELECT HTTP/1.1" 403 220 "-" "sqlmap/1.7"
203.0.113.30 - - [15/Dec/2026:08:12:01 +0000] "GET /missing HTTP/1.1" 404 180 "-" "Mozilla/5.0"
203.0.113.30 - - [15/Dec/2026:08:12:03 +0000] "GET /missing HTTP/1.1" 404 180 "-" "Mozilla/5.0"
203.0.113.30 - - [15/Dec/2026:08:12:05 +0000] "GET /missing HTTP/1.1" 404 180 "-" "Mozilla/5.0"
203.0.113.30 - - [15/Dec/2026:08:12:07 +0000] "GET /missing HTTP/1.1" 404 180 "-" "Mozilla/5.0"
203.0.113.30 - - [15/Dec/2026:08:12:09 +0000] "GET /missing HTTP/1.1" 404 180 "-" "Mozilla/5.0"
203.0.113.30 - - [15/Dec/2026:08:12:11 +0000] "GET /missing HTTP/1.1" 404 180 "-" "Mozilla/5.0"`;

const elements = {
  fileInput: document.querySelector("#fileInput"),
  logInput: document.querySelector("#logInput"),
  sampleButton: document.querySelector("#sampleButton"),
  analyzeButton: document.querySelector("#analyzeButton"),
  clearButton: document.querySelector("#clearButton"),
  statusMessage: document.querySelector("#statusMessage"),
  dashboard: document.querySelector("#dashboard"),
  eventCount: document.querySelector("#eventCount"),
  ipCount: document.querySelector("#ipCount"),
  findingCount: document.querySelector("#findingCount"),
  highCount: document.querySelector("#highCount"),
  findingsTable: document.querySelector("#findingsTable"),
  severityFilter: document.querySelector("#severityFilter"),
  jsonExport: document.querySelector("#jsonExport"),
  csvExport: document.querySelector("#csvExport"),
  eventPreview: document.querySelector("#eventPreview")
};

function parseLogs(text) {
  return text.split(/\r?\n/).filter(line => line.trim()).map((line, index) => {
    const access = line.match(/^([^\s]+).*?\[(.*?)\]\s+"(.*?)"\s+(\d{3})\s+(\S+)/);
    if (access) {
      const request = access[3];
      const method = (request.match(/^\S+/) || [""])[0];
      const status = Number(access[4]);
      const uaMatch = line.match(/"([^"]*)"\s*"([^"]*)"\s*$/);
      return { index, timestamp: access[2], ip: access[1], user: "-", method, request, status, bytes: access[5], userAgent: uaMatch ? uaMatch[2] : "", raw: line };
    }

    const auth = line.match(/^(\S+)\s+auth\s+login\s+user=(\S+)\s+ip=([\d.]+)\s+status=(\w+)/);
    if (auth) {
      return { index, timestamp: auth[1], ip: auth[3], user: auth[2], method: "LOGIN", request: "authentication", status: auth[4] === "failed" ? 401 : 200, raw: line };
    }

    const ipMatch = line.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    return { index, timestamp: "", ip: ipMatch ? ipMatch[0] : "-", user: "-", method: "UNKNOWN", request: "", status: null, raw: line };
  });
}

function detect(events) {
  const findings = [];
  const failedByIp = {};
  const failedByUser = {};
  const statusCounts = {};
  const uaCounts = {};
  const repeated404 = {};

  events.forEach(event => {
    if (event.status === 401 || event.raw.toLowerCase().includes("status=failed")) {
      failedByIp[event.ip] = (failedByIp[event.ip] || 0) + 1;
      if (event.user !== "-") failedByUser[event.user] = (failedByUser[event.user] || 0) + 1;
    }

    if (event.status) statusCounts[`${event.status}`] = (statusCounts[`${event.status}`] || 0) + 1;
    if (event.status === 404) repeated404[event.ip] = (repeated404[event.ip] || 0) + 1;

    const ua = (event.userAgent || "").trim();
    if (ua) uaCounts[ua] = (uaCounts[ua] || 0) + 1;

    const request = decodeURIComponent(event.request || "").toLowerCase();
    if (/(union\s+select|%27|\bor\b\s+1=1|%3b|select\s+.*\s+from)/i.test(request)) {
      findings.push({ severity: "high", title: "Possible SQL injection indicator", evidence: event.raw, confidence: "Low - manual verification required", timestamp: event.timestamp, ip: event.ip });
    }

    if (/sqlmap|nikto|nmap|acunetix|burp|curl/i.test(ua)) {
      findings.push({ severity: "medium", title: "Automated or scanner user-agent observed", evidence: event.raw, confidence: "Medium", timestamp: event.timestamp, ip: event.ip });
    }
  });

  Object.entries(failedByIp).filter(([, count]) => count >= 5).forEach(([ip, count]) => {
    findings.push({ severity: "high", title: "Repeated authentication failures", evidence: `${count} failed login events from ${ip}`, confidence: "Medium", timestamp: events.find(e => e.ip === ip)?.timestamp || "", ip });
  });

  Object.entries(failedByUser).filter(([, count]) => count >= 5).forEach(([user, count]) => {
    findings.push({ severity: "medium", title: "Repeated failures against one account", evidence: `${count} failed login events for ${user}`, confidence: "Medium", timestamp: "", ip: "-" });
  });

  Object.entries(repeated404).filter(([, count]) => count >= 5).forEach(([ip, count]) => {
    findings.push({ severity: "low", title: "High number of missing-resource requests", evidence: `${count} HTTP 404 responses from ${ip}`, confidence: "Low - may be normal crawling", timestamp: "", ip });
  });

  return findings;
}

function escapeHtml(value) {
  return String(value).replace(/[&<>'"]/g, character => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", "\"": "&quot;" })[character]);
}

function render() {
  const ips = new Set(state.events.map(event => event.ip).filter(ip => ip && ip !== "-"));
  elements.eventCount.textContent = state.events.length;
  elements.ipCount.textContent = ips.size;
  elements.findingCount.textContent = state.findings.length;
  elements.highCount.textContent = state.findings.filter(finding => finding.severity === "high").length;

  const filter = elements.severityFilter.value;
  const visible = filter === "all" ? state.findings : state.findings.filter(finding => finding.severity === filter);
  elements.findingsTable.innerHTML = visible.length ? visible.map(finding => `
    <tr>
      <td><span class="badge ${finding.severity}">${escapeHtml(finding.severity)}</span></td>
      <td><strong>${escapeHtml(finding.title)}</strong></td>
      <td>${escapeHtml(finding.evidence)}</td>
      <td>${escapeHtml(finding.confidence)}</td>
    </tr>`).join("") : '<tr><td colspan="4">No findings match this filter.</td></tr>';

  elements.eventPreview.textContent = state.events.slice(0, 100).map(event => event.raw).join("\n");
}

function analyze() {
  const text = elements.logInput.value.trim();
  if (!text) {
    elements.statusMessage.textContent = "Paste log text or choose a file first.";
    elements.statusMessage.className = "status error";
    return;
  }

  state.events = parseLogs(text);
  state.findings = detect(state.events);
  elements.statusMessage.textContent = `Analyzed ${state.events.length} lines locally. Findings require manual verification.`;
  elements.statusMessage.className = "status";
  elements.dashboard.hidden = false;
  render();
}

function download(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  link.click();
  URL.revokeObjectURL(url);
}

function csvEscape(value) {
  const text = String(value ?? "");
  return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

elements.sampleButton.addEventListener("click", () => { elements.logInput.value = sampleLog; elements.statusMessage.textContent = "Synthetic sample loaded."; elements.statusMessage.className = "status"; });
elements.analyzeButton.addEventListener("click", analyze);
elements.clearButton.addEventListener("click", () => { elements.logInput.value = ""; elements.statusMessage.textContent = ""; elements.dashboard.hidden = true; state.events = []; state.findings = []; });
elements.fileInput.addEventListener("change", async event => { const file = event.target.files[0]; if (!file) return; elements.logInput.value = await file.text(); elements.statusMessage.textContent = `Loaded ${file.name} locally.`; elements.statusMessage.className = "status"; });
elements.severityFilter.addEventListener("change", render);
elements.jsonExport.addEventListener("click", () => download("log-findings.json", JSON.stringify(state.findings, null, 2), "application/json"));
elements.csvExport.addEventListener("click", () => {
  const header = ["severity", "title", "evidence", "confidence", "timestamp", "ip"];
  const rows = state.findings.map(finding => header.map(key => csvEscape(finding[key])).join(","));
  download("log-findings.csv", [header.join(","), ...rows].join("\n"), "text/csv;charset=utf-8");
});
