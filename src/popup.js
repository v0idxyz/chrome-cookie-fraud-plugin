"use strict";

const statusBar   = document.getElementById("status-bar");
const statusText  = document.getElementById("status-text");
const findingsCtr = document.getElementById("findings-container");
const historyBtn  = document.getElementById("history-btn");
const historyView = document.getElementById("history-view");

function tagClass(signal) {
  if (signal.startsWith("known_fraudulent_name"))   return "name";
  if (signal.startsWith("suspicious_value"))        return "value";
  if (signal.startsWith("patterned_value"))         return "value";
  if (signal.startsWith("keyword_value_residue"))   return "value";
  if (signal.startsWith("spoofed_domain"))          return "domain";
  if (signal.startsWith("batch_timestamp"))         return "batch";
  if (signal.startsWith("residue_count"))           return "batch";
  if (signal.startsWith("batch_timestamp_across"))  return "batch";
  if (signal.startsWith("runtime_js_injection"))    return "batch";
  if (signal.startsWith("late_injection_detected")) return "batch";
  if (signal.startsWith("found_in_script"))         return "domain";
  return "";
}

function getSourceLabel(source) {
  const map = {
    "document.cookie":        "Live Cookie",
    "cookie_residue":         "Residue",
    "page_source_json":       "Source JSON",
    "cookie_proxy_intercept": "Proxy Intercept",
    "cookie_poll_diff":       "Late Injection",
    "injected_script":        "Injected Script",
    "injected_script_json":   "Injected Script JSON",
  };
  return map[source] || source;
}

function renderFindings(findings) {
  if (!findings || findings.length === 0) return;

  findings.forEach(f => {
    const div = document.createElement("div");
    div.className = "finding";

    const sourceLabel = getSourceLabel(f.source);

    div.innerHTML = `
      <div class="finding-header">
        <span class="finding-name">${escHtml(f.name)}</span>
        <span class="finding-source">${escHtml(sourceLabel)}</span>
      </div>
      ${f.domain ? `<div class="finding-domain">Domain: ${escHtml(f.domain)}</div>` : ""}
      <div class="finding-value">${escHtml(String(f.value))}</div>
      <div class="signals">
        ${(f.signals || []).map(s =>
          `<span class="signal-tag ${tagClass(s)}">${escHtml(s)}</span>`
        ).join("")}
      </div>
    `;
    findingsCtr.appendChild(div);
  });
}

function setStatus(verdict, count) {
  statusBar.className = ""; // reset
  if (verdict === "FRAUD_DETECTED") {
    statusBar.classList.add("status-bar", "status-fraud");
    statusText.textContent = `⚠ FRAUD DETECTED — ${count} signal${count !== 1 ? "s" : ""}`;
  } else if (verdict === "SUSPICIOUS") {
    statusBar.classList.add("status-bar", "status-suspect");
    statusText.textContent = `Suspicious — ${count} signal${count !== 1 ? "s" : ""}`;
  } else {
    statusBar.classList.add("status-bar", "status-clean");
    statusText.textContent = "Clean — no spoofed cookies detected";
  }
}

function escHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatTime(ts) {
  const d = new Date(ts);
  return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

// ── Load current tab result ─────────────────────────────────────────────

chrome.runtime.sendMessage({ type: "GET_TAB_RESULT" }, (result) => {
  if (!result) {
    statusBar.className = "status-bar status-scanning";
    statusText.textContent = "No data yet — reload the page";
    return;
  }

  setStatus(result.verdict, result.totalSignals);
  renderFindings(result.findings);
});

// ── History ─────────────────────────────────────────────────────────────

let historyOpen = false;

historyBtn.addEventListener("click", () => {
  historyOpen = !historyOpen;
  historyBtn.textContent = historyOpen ? "▾ Detection History" : "▸ Detection History";

  if (!historyOpen) {
    historyView.style.display = "none";
    return;
  }

  historyView.style.display = "block";
  historyView.innerHTML = "";

  chrome.storage.local.get({ detections: [] }, ({ detections }) => {
    if (detections.length === 0) {
      historyView.innerHTML = `<div style="color:#4a5568;padding:8px 0;font-size:11px;">No detections recorded yet.</div>`;
      return;
    }

    detections.forEach(d => {
      const verdictClass = d.verdict === "FRAUD_DETECTED"
        ? "hist-verdict-fraud" : "hist-verdict-suspect";

      const entry = document.createElement("div");
      entry.className = "hist-entry";
      entry.innerHTML = `
        <span class="hist-time">${escHtml(formatTime(d.ts))}</span>
        <span class="hist-host">${escHtml(d.hostname)}</span>
        <span class="${verdictClass}"> — ${escHtml(d.verdict)} (${d.totalSignals} signals)</span>
      `;
      historyView.appendChild(entry);
    });
  });
});
