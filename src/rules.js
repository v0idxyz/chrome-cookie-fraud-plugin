/**
 * Cookie Spoof Detector — shared detection rules.
 * Targets audience cookie injection fraud: fake first-party signals
 * injected via anti-detect browsers / cookie seeders to inflate CPM.
 */

const RULES = {

  // ── Known spoofed cookie names ────────────────────────────────────────
  // These names appear in injected profiles but never in real browser sessions
  // from the claimed domains.
  SUSPICIOUS_NAMES: new Set([
    "high_value_intent",
    "interest_category",
    "study_intent",
    "scholarship_search",
    "user_segment",
    "audience_segment",
    "intent_category",
    "user_intent",
    "buyer_intent",
    "income_bracket",
    "net_worth_segment",
    "career_stage",
    "investment_intent",
  ]),

  // ── High-value domain targets commonly spoofed ─────────────────────────
  // Fraudsters inject cookies pretending to be from these domains
  // to signal premium audience membership to DSPs.
  SPOOFED_DOMAINS: [
    "google.co.uk", "google.com",
    "aviva.co.uk", "aviva.com",
    "ucas.com",
    "britishcouncil.org",
    "pwc.co.uk", "pwc.com",
    "linkedin.com",
    "bloomberg.com",
    "ft.com",
    "hsbc.co.uk", "hsbc.com",
    "barclays.co.uk",
    "lloydsbank.com",
    "nationwide.co.uk",
    "kpmg.co.uk",
    "deloitte.com",
  ],

  // ── Value pattern: Title_Case_Underscore_Tokens ────────────────────────
  // Real behavioural cookies use opaque IDs or lowercase keys.
  // Spoofed values use human-readable underscore-separated title-case tokens
  // e.g. "UK_Insurance_Legal_MBA_Scholarships", "High_Net_Worth_Professional"
  VALUE_PATTERN: /^[A-Z][a-zA-Z0-9]+(_[A-Z][a-zA-Z0-9]+){2,}$/,

  // ── High-value vertical keywords inside values ──────────────────────────
  VALUE_KEYWORDS: [
    "Insurance", "MBA", "Scholarship", "Legal", "Finance",
    "Investment", "Mortgage", "Pension", "Equity", "Wealth",
    "High_Net_Worth", "Professional", "Business_", "Postgraduate",
    "Chevening", "Law_", "Medical",
  ],

  // ── Batch-generation timestamp fingerprint ─────────────────────────────
  // Injected profiles share identical or near-identical expiration timestamps
  // across cookies from different domains — impossible in organic browsing.
  // Flag cookies expiring within ±60s of another cookie from a different domain.
  BATCH_TIMESTAMP_WINDOW_SEC: 60,

  // ── Minimum suspicious signals to raise an alert ──────────────────────
  ALERT_THRESHOLD: 2,
};

// Export for both content script (inline) and background (module)
if (typeof module !== "undefined") module.exports = { RULES };
