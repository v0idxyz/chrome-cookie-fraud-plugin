# 🍪 Cookie Spoof Detector

> A Chrome extension for catching ad fraudsters who apparently skipped the part of computer science class where they taught "don't leave your crime scene evidence in the page source."

---

## What is this?

This is a Chrome extension that detects **audience cookie spoofing** — a delightful form of ad fraud where incredibly sophisticated criminals inject fake first-party cookies into their browsers to pretend they're high-value users, so that DSPs bid £20 CPM on what is essentially a Romanian botnet visiting a blank page with three ads on it.

The fraud works by making a browser profile *look* like it belongs to someone who recently visited Aviva, PwC, LinkedIn, and got accepted to a Chevening Scholarship — all at the same time — and is therefore totally definitely a High Net Worth Professional who wants to buy Business Insurance.

Advertisers pay a lot of money for this kind of audience. The audience does not exist.

---

## How were these people caught?

They left the cookie seed file **in the page source**.

Not in a database. Not on a private server. In the HTML. Served publicly. To everyone. Including us.

To be fair to them, they did use a very secure filename.

---

## What it detects

The extension runs **seven independent scan vectors** because apparently one is not enough to catch people who export their fraud toolkit as a JSON file and forget to delete it:

| Vector | What it catches |
|---|---|
| **Live cookie scan** | Known fraudulent cookie names present on load |
| **Source JSON scan** | Seed files embedded in page HTML or inline scripts |
| **Residue scan** | Multiple `Title_Case_Underscore_Token` values coexisting on one domain, which real humans do not produce |
| **Cookie proxy** | Intercepts every `document.cookie =` write at the JS engine level, before it lands |
| **Poll diff** | Catches late injection from `setTimeout`, lazy loaders, or interaction triggers |
| **Script observer** | Watches dynamically injected `<script>` tags and scans their content |
| **Visibility re-scan** | Re-checks on tab focus, because some scripts wait for a human to appear before running, which is honestly pretty clever for people who also left a JSON file in the source |

---

## Signals it flags

### Cookie names
These names exist in documented fraud toolkits and nowhere else in the observable universe:
```
high_value_intent, interest_category, study_intent,
scholarship_search, user_segment, audience_segment,
intent_category, user_intent, buyer_intent,
income_bracket, net_worth_segment, career_stage, investment_intent
```

No legitimate website has ever set a cookie called `high_value_intent`. If you find one, please open an issue.

### Value pattern
Real browser cookies look like: `sid=a8f3k2x9`

Spoofed cookies look like: `UK_Insurance_Legal_MBA_Scholarships`

This is because the people building these tools apparently thought that DSPs parse cookie *names and values* as raw strings and make bidding decisions based on whether they say "MBA" in them. To be fair, some do.

### Batch timestamps
Organically accumulated browsing history across a dozen premium financial domains over months of real human life does not result in cookies that all expire at **exactly Unix timestamp 1773562800**.

Generating a cookie profile at 2am with an anti-detect browser does.

### Spoofed domain references
Claiming to have first-party cookies from Aviva, PwC, UCAS, the British Council, and Google simultaneously is statistically equivalent to claiming you've personally met every member of the Royal Family, hold three MBAs, and are currently being headhunted by McKinsey.

---

## Installation

1. Download the zip
2. Go to `chrome://extensions`
3. Enable Developer Mode
4. Click **Load unpacked**
5. Select the `cookie-fraud-detector` folder
6. Visit any site you suspect of fraud
7. Watch the badge turn red
8. Screenshot it
9. Send it to your DSP partners

---

## Popup display

The extension badge shows:
- **⚠ red** — FRAUD_DETECTED (multiple signals confirmed)
- **? orange** — SUSPICIOUS (something's off but below threshold)
- **nothing** — clean (or they're better at this than average, which is a low bar)

The popup breaks down every finding by source, so you can tell whether the evidence was in the page source (embarrassing), in a live cookie (sloppy), or caught mid-injection by the proxy (at least they tried).

---

## What it cannot detect

In the interest of scientific honesty:

- **HttpOnly cookies** set server-side — invisible to JavaScript by design. A smarter operator would seed cookies server-side on the redirect chain. Most do not because they are not smarter operators.
- **Cross-origin iframe injection** — sandboxed from the content script.
- **An operator who detects this extension** and disables their injector. This would require them to know this extension exists and to have written detection logic for it, both of which seem optimistic given the source-JSON situation.
- **Fully obfuscated values** — if they drop the `Title_Case_Underscore` format and use opaque IDs, the value pattern check goes blind. The name-based and batch-timestamp checks still work.

---

## The fundamental truth

Client-side detection is inherently a cat-and-mouse game played on the attacker's home turf. The real ground truth is **server-side signal correlation** — seeing the same structured cookie values replayed across thousands of different IPs in your win logs is something no client-side obfuscation can hide, because the fraudster has to send those values in the bid request for them to have any monetary value at all.

This extension is a **forensic investigation tool**. It is very good at catching people who leave their seed files in the page source.

---

## Contributing

If you find a new cookie name or value pattern in the wild, open a PR against `src/rules.js`. Please include a brief description of where you found it and how spectacularly it was left exposed.

---

## Legal

This tool detects fraud. Detecting fraud is legal. Committing fraud is not. If you are reading this README because you are the person who left the JSON file in the page source: hello. We see you. Please consider a different career.

---

*Built as part of the [ClearTrust SafePixel](https://revbid.io) IVT detection infrastructure.*
