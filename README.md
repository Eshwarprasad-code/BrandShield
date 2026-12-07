# BrandShield

A browser extension + backend that scores the site you're currently on for
phishing / brand-impersonation risk, in real time, and warns you before you
type a password or submit a form on a risky page.

> **What this is:** a phishing / brand-impersonation detector (typosquatted
> domains, fake login pages, redirect chains, bad certs, known-malicious
> URLs via Google Safe Browsing / VirusTotal).
> **What this isn't:** a general "is this site legal/trustworthy/malware-free"
> scanner. It won't flag piracy, adult content, or anything that simply
> doesn't impersonate a brand — see [Known limitations](#known-limitations).

## Project structure

```
DARKWEBDECT/
├── backend/                 Node/Express API — scores a URL, logs to MySQL
│   ├── src/
│   │   ├── server.js
│   │   ├── routes/risk.js
│   │   ├── services/riskEngine.js
│   │   ├── middleware/auth.js
│   │   ├── utils/           ssrfGuard, safeFetch, domainUtils, levenshtein, redact
│   │   ├── config/db.js
│   │   └── db/schema.sql    run this once to create the database
│   ├── .env.example         copy to .env and fill in
│   └── package.json
└── extension/                Manifest V3 Chrome/Edge extension
    ├── manifest.json
    ├── background.js         evaluates URLs, shows notifications, hard-blocks dangerous sites
    ├── content.js             floating badge, form/overlay warnings, popup-spam detection
    ├── warning.html/.js       extension-controlled block page (for confirmed "dangerous" verdicts)
    └── popup.html/.js         threshold settings UI
```

## Prerequisites

- **Node.js** 18 or later (`node -v` to check)
- **MySQL** 8.x (or a compatible fork) running locally, with a user that can create databases
- **Chrome or Edge** (any current Manifest V3–compatible version)

## Setup

### 1. Backend

```bash
cd backend
npm install
cp .env.example .env
```

Edit `.env`:
- Fill in your MySQL credentials.
- **Generate an API token** and set `BRANDSHIELD_API_TOKEN`:
  ```bash
  node -e "console.log(require('crypto').randomBytes(24).toString('hex'))"
  ```
  Paste the same value into `extension/background.js`'s `API_TOKEN` constant
  near the top of the file. **These two values must match exactly** — if
  they don't, every request from the extension gets rejected with `401`
  and the extension shows "OFFLINE" (see [Troubleshooting](#troubleshooting)).
  You *can* leave both blank to skip auth for local single-user testing —
  the server prints a startup warning if you do.
- `VIRUSTOTAL_API_KEY` / `GOOGLE_SAFE_BROWSING_KEY` are optional (both have
  free tiers); leave blank to skip those two checks. Without them, scoring
  relies only on the local heuristics below, which is a much weaker signal
  against real-world malicious URLs — getting these two keys is the single
  highest-leverage improvement you can make.

Create the database:

```bash
mysql -u root -p < src/db/schema.sql
```

> **Windows / PowerShell:** the `<` redirect above doesn't work in
> PowerShell (`The '<' operator is reserved for future use`). Use one of:
> ```powershell
> cmd /c "mysql -u root -p < src\db\schema.sql"
> # or
> Get-Content src\db\schema.sql -Raw | mysql -u root -p
> ```
> Or just open `src/db/schema.sql` in MySQL Workbench and click Execute.

Start it:

```bash
npm run dev
```

You should see `Backend running on http://127.0.0.1:<PORT>` (default 4001).
Verify with:
- `http://127.0.0.1:4001/api/health` → `{"ok":true}`
- `http://127.0.0.1:4001/api/health/db` → `{"ok":true,"db":true}`

(Visiting `http://127.0.0.1:4001/` itself will 404 — that's expected, there's
no route at `/`; only the three routes above and `POST /api/risk/evaluate` exist.)

### 2. Extension

1. If you set `BRANDSHIELD_API_TOKEN`, set the matching value in
   `extension/background.js`'s `API_TOKEN` constant first.
2. Go to `chrome://extensions`, enable **Developer mode**, click
   **Load unpacked**, select the `extension/` folder.
3. Click the extension icon to adjust thresholds (defaults: notify at 70%
   safety, pause overlay at 80%, warn on form focus at 60%).

**Whenever you edit `manifest.json` or `background.js`, click the reload
icon for the extension in `chrome://extensions`** — refreshing a webpage
tab is not enough; the service worker and permissions need a full reload.

## How scoring works

Each URL is run through several independent checks
(`backend/src/services/riskEngine.js`, run concurrently), and their scores
are summed, then normalized to a 0–100 **risk %**:

| Check | Signal |
|---|---|
| Brand authenticity | Domains embedded as a fake subdomain segment (`paypal.com.verify-account.xyz`), Levenshtein lookalikes (`paypa1.com`), brand names used as subdomain labels (`paypal-secure.attacker.com`) — compared against the `TrustedBrands` table |
| Domain age | RDAP lookup (`rdap.org`) — very new domains are riskier |
| TLS certificate | Uses Node's own certificate verification, catching expired/self-signed/hostname-mismatched certs |
| Redirect chain | Long redirect chains; every hop is independently SSRF-validated as it's followed |
| Threat intel | VirusTotal (graduated by engine count) + Google Safe Browsing (a match forces a "dangerous" verdict outright) — only if API keys are configured |
| Static signals | No HTTPS, IP-literal host, punycode, suspicious TLDs, known shorteners, ad/affiliate params |
| Client-side context | Redirect detected, popup/new-tab spam |

**This is a heuristic score, not a calibrated probability** — "43% risk"
means roughly 43% of the tracked point total was triggered, not a 43%
statistical chance the site is malicious. Every signal's contribution is
stored individually in `ThreatReasons.score_added`, so a logged evaluation
can be explained after the fact rather than showing one opaque number.

Result is classified `safe` (≤20% risk) / `suspicious` (21–50%) /
`dangerous` (>50%).

## Testing it

**Brand-impersonation heuristics (no API keys needed):** try a made-up
lookalike of a brand you seeded in `schema.sql`, e.g. anything at a domain
like `paypa1-secure-login.xyz` — it doesn't need to be a real, reachable
site; the similarity/TLD/keyword checks fire before it even tries to connect.

**Threat-intel integration (needs `GOOGLE_SAFE_BROWSING_KEY` set):**
Google publishes official test pages exactly for this purpose — they trigger
real "unsafe" verdicts with zero actual risk:
- `https://testsafebrowsing.appspot.com/s/malware.html`
- `https://testsafebrowsing.appspot.com/s/phishing.html`
- `https://testsafebrowsing.appspot.com/s/unwanted.html`

Don't test against real, currently active phishing/malware URLs — the
backend will actually connect to whatever you give it (TLS handshake,
redirect-following, etc.).

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| Extension badge says **OFFLINE**, terminal shows `POST /api/risk/evaluate 401` | `BRANDSHIELD_API_TOKEN` in `.env` doesn't match `API_TOKEN` in `background.js` | Copy the exact value between both files, then **reload the extension** |
| Browser shows `Cannot GET /` | Normal — there's no route at `/` | Use `/api/health` or `/api/health/db` instead |
| `mysql ... < schema.sql` fails with `'<' operator is reserved` | You're in PowerShell, not bash | See the Windows note under [Setup](#1-backend) |
| Manifest/permission changes don't seem to take effect | Chrome caches the loaded extension | `chrome://extensions` → reload icon (not a page refresh) |
| Every site scores ~100% safety | Expected for non-phishing sites (see the callout at the top); if it's happening even for known test phishing URLs, check that your API keys are actually set and valid | See [Testing it](#testing-it) above |

## Security notes

- **SSRF.** `/api/risk/evaluate` makes outbound requests on behalf of
  whoever calls it (redirect-checking, TLS handshakes, DNS/RDAP lookups) —
  a classic SSRF shape. `src/utils/ssrfGuard.js` validates every
  hostname/IP (via `ipaddr.js`, covering IPv4, IPv6, and their
  private/loopback/link-local/reserved/cloud-metadata ranges, including
  embedded-IPv4 and fully-expanded IPv6 forms) before any request is made —
  and re-applies that check to **every redirect hop**, not just the initial
  URL, via `src/utils/safeFetch.js`.
- **Auth.** The API binds to `127.0.0.1` only and, if
  `BRANDSHIELD_API_TOKEN` is set, requires a matching `Authorization:
  Bearer <token>` header. CORS restricts which browser *origins* may call
  the API, but that's not authentication — a native app or `curl` on the
  same machine ignores CORS entirely.
- **Rate limiting** on both the API as a whole and `/api/risk/evaluate`
  specifically, since each evaluation costs real outbound network work.
- **Logging.** Sensitive query-string values (`token`, `session`,
  `password`, `key`, `code`, etc.) are redacted before a URL is written to
  `URLLogs`.
- **The in-page warning overlay is not a security boundary** — it's a
  `<div>` on the page you're visiting, so that page's own JS can dismiss
  it. A confirmed **"dangerous"** verdict instead hard-redirects the tab to
  `extension/warning.html`, a `chrome-extension://`-origin page the visited
  site's script has no access to. Choosing "Proceed anyway" there records a
  10-minute, per-tab allow-list entry before continuing.
- `TrustedBrands.official_domain` values must be the **registrable domain**
  (eTLD+1) — `example.co.uk`, not `co.uk`. Domain parsing uses `psl` (the
  public suffix list), not a naive "last two labels" split.

## Known limitations

- This is a **phishing/brand-impersonation** detector, not a general
  content/legality/malware scanner. A piracy or ad-heavy site with valid
  HTTPS and no brand impersonation will legitimately score as "safe" here
  unless Google Safe Browsing has it flagged for malware/unwanted software
  — and GSB doesn't flag content for being pirated, only for security threats.
- The extension can only warn *after* a page starts loading (Manifest V3
  removed blocking `webRequest`), so there's a brief window before a
  warning appears on first load.
- Heuristic thresholds (hyphen/digit counts, TLD list, similarity cutoffs)
  are tuned by eye, not against a labelled phishing dataset. A natural next
  step would be training a small classifier on a real phishing-URL dataset,
  layering VirusTotal/Safe Browsing on top as high-confidence external
  evidence — a distinct project from what's here.
- VirusTotal/Google Safe Browsing failures (invalid key, quota exceeded,
  network error) are reported in the API response's `sources` field
  (`{ enabled, available, matched }` per source) but the extension UI
  doesn't currently surface that to the user, only the derived score/status.

## License
