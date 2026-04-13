/**
 * content.js — runs at document_start in page context.
 *
 * Scan vectors:
 *   1. document.cookie snapshot at load (first-party readable cookies)
 *   2. Raw HTML source scan for embedded JSON cookie seed arrays
 *   3. Cookie residue — multiple patterned values on same domain
 *   4. [NEW] document.cookie Proxy — intercepts every JS cookie write
 *      before it lands, regardless of when the script runs
 *   5. [NEW] Continuous cookie polling + diff — catches late injection
 *      from setTimeout / lazy loaders / interaction triggers
 *   6. [NEW] MutationObserver on <script> tags — scans dynamically
 *      injected scripts for seed patterns before/as they execute
 *   7. [NEW] Visibility re-scan — re-checks on tab focus (common
 *      trigger for lazy fraud scripts)
 *
 * What this still cannot catch:
 *   - HttpOnly cookies (server-set, JS-invisible by design)
 *   - Cross-origin iframe injection
 *   - An operator who detects this extension and disables their injector
 */

(function () {
  "use strict";

  // ── Rules (inline — content scripts cannot import modules) ──────────────

  const SUSPICIOUS_NAMES = new Set([
    "high_value_intent", "interest_category", "study_intent",
    "scholarship_search", "user_segment", "audience_segment",
    "intent_category", "user_intent", "buyer_intent",
    "income_bracket", "net_worth_segment", "career_stage",
    "investment_intent",
  ]);

  const SPOOFED_DOMAINS = [
    "google.co.uk", "google.com", "aviva.co.uk", "aviva.com",
    "ucas.com", "britishcouncil.org", "pwc.co.uk", "pwc.com",
    "linkedin.com", "bloomberg.com", "ft.com",
    "hsbc.co.uk", "hsbc.com", "barclays.co.uk", "lloydsbank.com",
    "nationwide.co.uk", "kpmg.co.uk", "deloitte.com",
  ];

  const VALUE_PATTERN = /^[A-Z][a-zA-Z0-9]+(_[A-Z][a-zA-Z0-9]+){2,}$/;

  const VALUE_KEYWORDS = [
    "Insurance", "MBA", "Scholarship", "Legal", "Finance",
    "Investment", "Mortgage", "Pension", "Equity", "Wealth",
    "High_Net_Worth", "Professional", "Business_", "Postgraduate",
    "Chevening", "Law_", "Medical",
  ];

  const BATCH_WINDOW         = 60;
  const ALERT_THRESHOLD      = 2;
  const POLL_INTERVAL_MS     = 1500;
  const MAX_POLL_DURATION_MS = 60000;

  // ── State ────────────────────────────────────────────────────────────────

  const reportedKeys = new Set();
  let lastCookieStr  = "";
  let pollTimer      = null;

  // ── Helpers ──────────────────────────────────────────────────────────────

  function scoreValue(val) {
    let score = 0;
    if (VALUE_PATTERN.test(val)) score++;
    for (const kw of VALUE_KEYWORDS) {
      if (val.includes(kw)) { score++; break; }
    }
    return score;
  }

  function parseDomainKey(domain) {
    return domain.replace(/^\./, "").toLowerCase();
  }

  function findingKey(f) {
    return `${f.source}:${f.name}:${f.value}`;
  }

  function emitFinding(finding) {
    const key = findingKey(finding);
    if (reportedKeys.has(key)) return;
    reportedKeys.add(key);

    const totalSignals = finding.signals.length;
    const verdict      = totalSignals >= ALERT_THRESHOLD ? "FRAUD_DETECTED" : "SUSPICIOUS";

    const payload = {
      type:        "COOKIE_SPOOF_RESULT",
      url:         location.href,
      hostname:    location.hostname,
      verdict,
      totalSignals,
      findings:    [finding],
      ts:          Date.now(),
    };

    chrome.runtime.sendMessage(payload).catch(() => {});
    console.log("[CookieSpoofDetector]", verdict, JSON.stringify(finding, null, 2));
  }

  function emitFindings(findings) {
    findings.forEach(emitFinding);
  }

  function parseCookieStr(str) {
    const result = [];
    for (const pair of str.split(";")) {
      const eqIdx = pair.indexOf("=");
      if (eqIdx === -1) continue;
      result.push({
        name:  pair.slice(0, eqIdx).trim(),
        value: pair.slice(eqIdx + 1).trim(),
      });
    }
    return result;
  }

  // ── 1. Snapshot scan ─────────────────────────────────────────────────────

  function scanDocumentCookies() {
    const findings = [];
    for (const { name, value } of parseCookieStr(document.cookie)) {
      const signals = [];
      if (SUSPICIOUS_NAMES.has(name))  signals.push(`known_fraudulent_name:${name}`);
      if (scoreValue(value) >= 1)      signals.push(`suspicious_value_pattern:${value}`);
      if (signals.length > 0) findings.push({ source: "document.cookie", name, value, signals });
    }
    return findings;
  }

  // ── 2. Page source JSON scan ──────────────────────────────────────────────

  function scanPageSource(html) {
    const findings     = [];
    const jsonArrayPat = /\[\s*\{[^[\]]{50,5000}\}\s*\]/g;
    let match;

    while ((match = jsonArrayPat.exec(html)) !== null) {
      let parsed;
      try { parsed = JSON.parse(match[0]); } catch { continue; }
      if (!Array.isArray(parsed)) continue;

      const cookieLike = parsed.filter(
        o => o && typeof o === "object" && "name" in o && "value" in o
      );
      if (cookieLike.length < 2) continue;

      const expirations = cookieLike
        .map(c => c.expirationDate)
        .filter(e => typeof e === "number");

      const hasBatchTimestamp = expirations.length >= 2 &&
        expirations.every(e => Math.abs(e - expirations[0]) <= BATCH_WINDOW);

      const domains           = cookieLike.map(c => parseDomainKey(c.domain || ""));
      const spoofedDomainHits = domains.filter(d =>
        SPOOFED_DOMAINS.some(sd => d.includes(sd))
      );

      for (const c of cookieLike) {
        const signals = [];
        if (SUSPICIOUS_NAMES.has(c.name))      signals.push(`known_fraudulent_name:${c.name}`);
        if (scoreValue(String(c.value)) >= 1)   signals.push(`suspicious_value_pattern:${c.value}`);
        if (hasBatchTimestamp)                  signals.push(`batch_timestamp:${c.expirationDate}`);
        if (spoofedDomainHits.includes(parseDomainKey(c.domain || ""))) {
          signals.push(`spoofed_domain:${c.domain}`);
        }
        if (signals.length >= 1) {
          findings.push({
            source: "page_source_json", name: c.name, value: c.value,
            domain: c.domain, expirationDate: c.expirationDate, signals,
          });
        }
      }

      if (hasBatchTimestamp && spoofedDomainHits.length >= 2) {
        findings.push({
          source:  "page_source_json",
          name:    "__array__",
          value:   `${cookieLike.length} cookies, ${spoofedDomainHits.length} spoofed domains`,
          signals: [
            "batch_timestamp_across_domains",
            `spoofed_domains:${spoofedDomainHits.join(",")}`,
          ],
        });
      }
    }

    return findings;
  }

  // ── 3. Cookie residue scan ────────────────────────────────────────────────

  function scanCookieResidues() {
    const findings  = [];
    const pairs     = parseCookieStr(document.cookie);
    const patterned = pairs.filter(({ value }) => scoreValue(value) >= 1);

    if (patterned.length >= 2) {
      findings.push({
        source:  "cookie_residue",
        name:    "__residue__",
        value:   `${patterned.length} patterned cookies on ${location.hostname}`,
        signals: [
          `residue_count:${patterned.length}`,
          ...patterned.map(c => `patterned_value:${c.name}=${c.value}`),
        ],
      });
    }

    for (const { name, value } of pairs) {
      if (SUSPICIOUS_NAMES.has(name)) continue;
      if (VALUE_KEYWORDS.some(kw => value.includes(kw)) &&
          !patterned.some(p => p.name === name)) {
        findings.push({
          source: "cookie_residue", name, value,
          signals: [`keyword_value_residue:${value}`],
        });
      }
    }

    return findings;
  }

  // ── 4. [NEW] document.cookie Proxy ───────────────────────────────────────
  // Intercepts every document.cookie = "..." write at the JS engine level.
  // Installed at document_start so it wraps the setter before any page
  // script has a chance to run. Even scripts injected later by the page
  // go through this setter.

  function installCookieProxy() {
    try {
      const cookieDesc =
        Object.getOwnPropertyDescriptor(Document.prototype, "cookie") ||
        Object.getOwnPropertyDescriptor(HTMLDocument.prototype, "cookie");

      if (!cookieDesc || !cookieDesc.set) return;

      const nativeSet = cookieDesc.set.bind(document);
      const nativeGet = cookieDesc.get.bind(document);

      Object.defineProperty(document, "cookie", {
        configurable: true,
        enumerable:   true,

        get() { return nativeGet(); },

        set(cookieStr) {
          nativeSet(cookieStr); // write first — browser validates attributes

          // Cookie write format: "name=value; SameSite=Lax; Secure; ..."
          const firstSemi = cookieStr.indexOf(";");
          const pair      = firstSemi === -1 ? cookieStr : cookieStr.slice(0, firstSemi);
          const eqIdx     = pair.indexOf("=");
          if (eqIdx === -1) return;

          const name  = pair.slice(0, eqIdx).trim();
          let   value = pair.slice(eqIdx + 1).trim();
          try { value = decodeURIComponent(value); } catch { /* keep raw */ }

          const signals = [];
          if (SUSPICIOUS_NAMES.has(name))  signals.push(`known_fraudulent_name:${name}`);
          if (scoreValue(value) >= 1)      signals.push(`suspicious_value_pattern:${value}`);

          if (signals.length > 0) {
            emitFinding({
              source:  "cookie_proxy_intercept",
              name,
              value,
              signals: ["runtime_js_injection", ...signals],
            });
          }
        },
      });

      console.log("[CookieSpoofDetector] Cookie proxy installed");
    } catch (err) {
      console.log("[CookieSpoofDetector] Cookie proxy failed:", err);
    }
  }

  // ── 5. [NEW] Cookie polling + diff ───────────────────────────────────────
  // Belt-and-suspenders for anything the proxy might miss:
  //   - Cookies set from a Worker or via fetch() Set-Cookie response header
  //   - Cases where the page re-overrides the descriptor after our proxy
  // Diffs the cookie string every POLL_INTERVAL_MS for MAX_POLL_DURATION_MS.

  function diffCookies(oldStr, newStr) {
    const oldMap   = new Map(parseCookieStr(oldStr).map(({ name, value }) => [name, value]));
    const findings = [];

    for (const { name, value } of parseCookieStr(newStr)) {
      if (oldMap.get(name) === value) continue; // unchanged

      const signals = [];
      if (SUSPICIOUS_NAMES.has(name))  signals.push(`known_fraudulent_name:${name}`);
      if (scoreValue(value) >= 1)      signals.push(`suspicious_value_pattern:${value}`);

      if (signals.length > 0) {
        findings.push({
          source:  "cookie_poll_diff",
          name,
          value,
          signals: ["late_injection_detected", ...signals],
        });
      }
    }

    return findings;
  }

  function startCookiePolling() {
    lastCookieStr = document.cookie;
    const start   = Date.now();

    pollTimer = setInterval(() => {
      if (Date.now() - start > MAX_POLL_DURATION_MS) {
        clearInterval(pollTimer);
        console.log("[CookieSpoofDetector] Polling stopped after 60s");
        return;
      }
      const current = document.cookie;
      if (current !== lastCookieStr) {
        emitFindings(diffCookies(lastCookieStr, current));
        lastCookieStr = current;
      }
    }, POLL_INTERVAL_MS);
  }

  // ── 6. [NEW] Script injection observer ───────────────────────────────────
  // Watches for dynamically added <script> elements via MutationObserver.
  // Scans both inline content and fetched external source for:
  //   - document.cookie assignment strings with suspicious values
  //   - embedded JSON cookie seed arrays

  function scanScriptText(text, scriptSrc) {
    const findings      = [];
    const assignPat     = /document\.cookie\s*=\s*["'`]([^"'`]{5,300})["'`]/g;
    let m;

    while ((m = assignPat.exec(text)) !== null) {
      const raw    = m[1];
      const eqIdx  = raw.indexOf("=");
      if (eqIdx === -1) continue;
      const name   = raw.slice(0, eqIdx).trim();
      const value  = raw.slice(eqIdx + 1).split(";")[0].trim();

      const signals = [];
      if (SUSPICIOUS_NAMES.has(name))  signals.push(`known_fraudulent_name:${name}`);
      if (scoreValue(value) >= 1)      signals.push(`suspicious_value_pattern:${value}`);

      if (signals.length > 0) {
        findings.push({
          source:  "injected_script",
          name,
          value,
          signals: [`found_in_script:${scriptSrc || "inline"}`, ...signals],
        });
      }
    }

    // Also run JSON seed scan on script text
    const jsonFindings = scanPageSource(text);
    jsonFindings.forEach(f => {
      f.source = "injected_script_json";
      f.signals.push(`found_in_script:${scriptSrc || "inline"}`);
    });
    findings.push(...jsonFindings);

    return findings;
  }

  function observeScriptInjections() {
    const observer = new MutationObserver((mutations) => {
      for (const mutation of mutations) {
        for (const node of mutation.addedNodes) {
          if (node.nodeName !== "SCRIPT") continue;
          const el = /** @type {HTMLScriptElement} */ (node);

          if (el.textContent && el.textContent.length > 10) {
            emitFindings(scanScriptText(el.textContent, null));
          }

          if (el.src && el.src.startsWith("http")) {
            fetch(el.src, { credentials: "omit" })
              .then(r => r.ok ? r.text() : "")
              .then(text => { if (text) emitFindings(scanScriptText(text, el.src)); })
              .catch(() => {});
          }
        }
      }
    });

    observer.observe(document.documentElement, { childList: true, subtree: true });
    return observer;
  }

  // ── 7. [NEW] Visibility re-scan ───────────────────────────────────────────
  // Fraud scripts often hold off until the tab is foregrounded to avoid
  // headless/automated scanner detection. Re-run all cookie scans
  // on every hidden→visible transition.

  function installVisibilityRescan() {
    let wasHidden = document.hidden;

    document.addEventListener("visibilitychange", () => {
      const nowHidden = document.hidden;

      if (!nowHidden && wasHidden) {
        console.log("[CookieSpoofDetector] Visibility re-scan triggered");
        emitFindings(scanDocumentCookies());
        emitFindings(scanCookieResidues());
        emitFindings(scanPageSource(document.documentElement.outerHTML));
      }

      wasHidden = nowHidden;
    });
  }

  // ── Source fetch ──────────────────────────────────────────────────────────

  function fetchAndScanSource() {
    try {
      const xhr = new XMLHttpRequest();
      xhr.open("GET", location.href, false); // sync — at document_start this is fine
      xhr.send(null);
      if (xhr.status === 200) return scanPageSource(xhr.responseText);
    } catch {
      document.addEventListener("DOMContentLoaded", () => {
        emitFindings(scanPageSource(document.documentElement.outerHTML));
      }, { once: true });
    }
    return [];
  }

  // ── Bootstrap ─────────────────────────────────────────────────────────────

  function run() {
    // Interception installed first — before any page script runs
    installCookieProxy();
    observeScriptInjections();
    installVisibilityRescan();

    // Initial scans
    emitFindings(scanDocumentCookies());
    emitFindings(scanCookieResidues());
    emitFindings(fetchAndScanSource());

    // Continuous polling
    startCookiePolling();
  }

  run();

})();
