<div align="center">

# SOC Box

**The containerized SOC analyst toolbox: URL/phishing detonation, IP enrichment, and KQL hunting queries.**

[![Docker Image](https://img.shields.io/badge/ghcr.io-fredzirbel%2Fsocbox-blue?logo=docker)](https://ghcr.io/fredzirbel/socbox)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776AB?logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

</div>

---

SOC Box is a containerized toolbox for SOC analysts - a homepage hub of self-hosted apps for the pivots analysts make all day. Its flagship URL scanner detonates suspect links across 8 security dimensions simultaneously - lexical analysis, SSL certificates, WHOIS records, HTTP headers, page content, link discovery, file downloads, and threat intelligence feeds - and gives a verdict with its reason in an interactive results dashboard streamed in real time. Alongside it: multi-source IP enrichment and a KQL hunting-query generator.

SOC Box is an independent open-source project.

## Features

- **URL Scanner** (`/`) - the flagship tool: detonates a suspect link across **8 security analyzers** on the URL, network, and content layers, streams results in real time over SSE, and gives a **verdict with a reason** (Malicious / Uncertain / Nothing Found / Could Not Check)
  - **Takes what you have** - paste a link or a whole alert (text, or JSON from Defender or Sentinel). SOC Box undoes `hxxps://evil[.]com`, unpacks links wrapped by Microsoft Safe Links, Proofpoint, Barracuda, Cisco and Google without opening them, and keeps the affected user, sender, sender IP and subject with the scan. Mimecast links can't be unpacked offline
  - **In-Browser CAPTCHA Solving** - pauses on an un-automatable CAPTCHA and surfaces the live detonation browser to the analyst (CLI on-screen, or transparent self-hosted noVNC takeover in the web UI); asks once per scan, and only when the CAPTCHA hides the page
  - **One visit per scan** - the link is loaded once, in one browser window, and every check reads the recording: redirects, requests, files, copied text. Phishing pages that work only once or block scripts are seen the way a visitor sees them
  - **Walks on like a victim** - types a made-up account or clicks "View document", to reach what is behind the first page. It never types on a known brand's own site. It leaves alone what would do something for a real person: buttons like Approve, Unsubscribe or Pay, a neutral "Continue" whose page, form or address says so, and forms for messages, cards and new accounts
  - **Screenshot of every screen**, with its address and what led to it
  - **File Download Analysis** - keeps the files that the page delivers, looks into archives, PDFs, Office files and shortcuts without running them, computes SHA-1 and SHA-256, queries VirusTotal and URLhaus
  - **Threat Feed Integration** - VirusTotal (counts by number of engines), Google Safe Browsing, AbuseIPDB, URLhaus
  - **OSINT Link Panel** - one-click links to VirusTotal (including redirect hops), URLScan.io, AbuseIPDB, and more
  - **Cloudflare Bypass** - navigates past Cloudflare phishing interstitials for analysis
  - **DNS-over-HTTPS Fallback** - resolves domains blocked by ISP/router DNS filters
- **Bulk Scan** (`/bulk`) - paste any text and scan all its links concurrently (up to 8 parallel workers, default 5) with progress tracking
- **IP Enrichment** (`/tools/ip`) - one paste, concurrent reputation/geo/ASN lookups across VirusTotal, AbuseIPDB, IPinfo, and an optional local MaxMind GeoLite2 database, with copyable OSINT pivot links; sources degrade gracefully when unconfigured
- **KQL Generator** (`/tools/kql`) - turns any indicator (IP, domain, URL, file hash, email) into ready-to-paste Microsoft Defender XDR / Sentinel Advanced Hunting queries via deterministic templates
- **Answer to an Alert** - the result page says in this order: the verdict and the kind of attack, every page that the link leads to, the screens, the indicators to block, KQL queries, and an escalation that one click copies
  - **Indicators** - every domain of the way, who got the made-up password, the file and its hash, the copied command. Known brands are left out, and on shared hosts the note says what to block instead of the domain
  - **Escalation** - a write-up in Markdown after the template in `Phishing Snippet.md`: priority, observations, actions taken, risks and recommendations (with links to Microsoft's guidance). SOC Box can't see what the queries find, so it asks: did the user click, did they enter a password, are there unusual sign-ins? The answers set the priority and are saved with the scan. You can change the text by hand
  - **KQL for the kind of attack** - clicks and email delivery for every link, sign-ins, session reuse, inbox rules and MFA changes for stolen accounts, device code sign-ins, app consent, the Run dialog for ClickFix, file and process events for malware

## Quick Start

### Docker (Recommended)

Pull and run the pre-built image:

```bash
docker run --rm -p 127.0.0.1:8080:8000 --shm-size=2g -e SOCBOX_AUTH_DEV=1 ghcr.io/fredzirbel/socbox:latest
```

Open **http://localhost:8080** and paste a URL to scan.

`SOCBOX_AUTH_DEV=1` turns the sign-in off. That is safe here because `127.0.0.1` lets only
your own computer reach the page. To share SOC Box with others, set up single sign-on first
(see [Security & Hardening](#security--hardening)). Without either, SOC Box refuses to start.

### Docker Compose (with API Keys)

For full threat feed integration:

```bash
git clone https://github.com/fredzirbel/SOCBox.git
cd SOCBox
```

Put the keys that you have into a file named `.env` in this folder. Git ignores it.

```ini
VIRUSTOTAL_API_KEY=your_key
GOOGLE_SAFEBROWSING_API_KEY=your_key
ABUSEIPDB_API_KEY=your_key
URLHAUS_API_KEY=your_key
SOCBOX_CAPTCHA_VIEWER=1
```

`SOCBOX_CAPTCHA_VIEWER=1` is optional: a scan that meets a CAPTCHA waits until you solve it.
Then start it, and check that the keys work:

```bash
docker compose up --build -d
docker compose exec socbox socbox-livetest --check-keys
```

Compose also listens on your own computer only and starts without a sign-in.
`.env` or the shell can change that: `SOCBOX_BIND`, `SOCBOX_AUTH_DEV`.

### Environment Variables

Alternatively, pass API keys as environment variables:

```bash
docker run --rm -p 127.0.0.1:8080:8000 --shm-size=2g \
  -e SOCBOX_AUTH_DEV=1 \
  -e VIRUSTOTAL_API_KEY=your_key \
  -e GOOGLE_SAFEBROWSING_API_KEY=your_key \
  -e ABUSEIPDB_API_KEY=your_key \
  ghcr.io/fredzirbel/socbox:latest
```

### Scan through a VPN

**Scan live links only on an isolated machine**, such as a virtual machine that can't reach the
rest of your network and that you can throw away. A scan opens the page in a real browser.

Without a VPN the scanned site sees your home address. To change that, name the proxy of your
VPN in `SOCBOX_UPSTREAM_PROXY`, or in `config/local.yaml`:

```yaml
egress:
  upstream_proxy: "socks5h://127.0.0.1:1080"   # or socks5h://user:pass@host:1080, http://host:8080
```

- The browser, all requests to the site, the certificate check, the domain age lookups (RDAP, WHOIS) and the DNS lookups of the
  scanned names then take the VPN. The names are looked up over HTTPS at 1.1.1.1 or 8.8.8.8,
  so the VPN has to let these two through. An HTTP proxy must allow CONNECT to ports 80, 443 and 43
- **It fails closed**: if the proxy is down, the scan says so and nothing goes out
- Private addresses stay blocked, also behind the VPN
- Threat feeds, IP enrichment and the webhook of the config are asked directly. They never touch the
  scanned site. A `callback_url` that an API caller sends takes the VPN too
- The home page and each report say which way is in use: "home address" or "VPN"
- In Docker, `127.0.0.1` is the container itself. Use `host.docker.internal` or the name of the
  VPN container

## Analyzers

| Analyzer | What It Checks |
|----------|----------------|
| **URL Lexical Analysis** | Domain age indicators, typosquatting (Levenshtein distance), suspicious TLDs, URL shorteners, excessive subdomains, IP-based URLs, homoglyph characters |
| **WHOIS/DNS Inspection** | Domain registration age (from the registry over RDAP, or WHOIS where a country has no RDAP server), registrar privacy/proxy use, whether the domain resolves (NXDOMAIN), missing MX (email) records |
| **HTTP Response Analysis** | All steps from the link to the landing page, also those made by scripts: redirect chains, missing security headers (CSP, X-Frame-Options), suspicious status codes, cross-domain redirects |
| **Page Content Analysis** | Every screen of the visit as a browser shows it, frames included: login form detection, brand impersonation keywords, hidden form fields, credential harvesting patterns |
| **Download Analysis** | Checks files that start by themselves or after a click: flags suspicious file extensions, computes SHA-1 and SHA-256, queries VirusTotal for file reputation |
| **SSL/TLS Certificate** | Free-CA certificate on a brand-impersonating domain, very recently issued certs, SAN/hostname mismatch, expired certificates (cert parsed from DER so it works even when validation would fail) |
| **Link Discovery** | Judges what was behind the buttons that the visit pressed: credential forms, other domains, and brand spoofing |
| **Threat Feed Integration** | Queries VirusTotal, Google Safe Browsing, AbuseIPDB, and URLhaus |

If the link leads to another domain, the checks of the address (URL, WHOIS/DNS, certificate, threat
feeds) run for that domain too, and each finding names the domain that it is about.

## Verdicts

SOC Box adds up everything that speaks for an attack to one score from 0 to 100. The score and a few
guards make the verdict (`src/socbox/verdict.py`), and it always comes with its reason:

1. **Proof decides.** Some findings have no harmless explanation. One of them means **Malicious**:
   - a page that names a known brand and asks for a password, on a domain that isn't the brand's,
     *and* sends the password to another domain, uses the brand's name in its address, or has a
     suspicious address (new domain, raw IP address, lookalike name, ...)
   - a copy of a known brand's site under the brand's name with another ending (`roblox.com.pt`)
     or a lookalike name (`robiox`)
   - a password request in a normal text field with a misspelled label, or on a free site builder
   - a ClickFix page: a fake check or error that makes the visitor paste and run a command, or a
     copy button that copies another command than the page shows
   - a fake update or a fake download page of a known program
   - a file that hides what it is, such as an archive with `Invoice.js`, or one that a script of the
     page builds and that can run something
   - a file that at least 3 VirusTotal engines or URLhaus know, or a security provider's warning page
2. **Strong hints stop the all-clear.** For example, a password page with a foreign brand but no
   second sign is **Uncertain**. So is a page that presents itself as a known brand on a host
   where anybody can publish, or on a domain that is only days old.
3. **Otherwise the score decides.** Malicious without proof takes a strong threat feed or file clue, or
   clues of at least two different kinds.

| Verdict | Score | Meaning |
|---------|-------|---------|
| **Malicious** | 70-100 | Proof, or strong evidence |
| **Uncertain** | 31-69 | A person should look at it |
| **Nothing Found** | 0-30 | The page was checked and shows no signs of an attack. That is not proof that it is safe |
| **Could Not Check** | 0-30 | SOC Box didn't get to see the page: no answer, an error, a CAPTCHA, an empty page |

Files get their own verdicts: **Malicious File Download** and **Suspicious File Download**.

### The score

Each clue takes away a share of the doubt that is left. A hint about the page takes away 50%, so 50% is
left. If 5 VirusTotal engines (55%) know the page too, 55% of these 50% go as well: 22.5% doubt is left, and the
score is 77.5. So a check without a result never lowers the score, and the order makes no difference.

| Kind | Clues and their weights |
|------|-------------------------|
| Page | Proof 95%, a hint 50% |
| Threat feeds | VirusTotal by engines: 1 = 5%, 2 = 12%, 3 = 35%, 5 = 55%, 7 = 75%, 10 or more = 92%. Google Safe Browsing 92%. URLhaus 92% for the exact address, 45% for its host. AbuseIPDB 15%, or 0% if many sites share the IP address. A provider's warning page 90% |
| File | Proof 95%, a hint 50%, a file that SOC Box can't clear 35% |
| Web address | Lookalike name 25%, raw IP address or @ sign 20%, a brand in the name 15%, others 5 to 10% |
| Domain | Newer than 30 days 20%, newer than 90 days 10%, certificate for another name 20%, others 5 to 10% |
| Way to the page | Link shortener, many redirects, a sign-in form on another site, ...: 10% |

- **Only the strongest clue of each kind counts.** VirusTotal's engines include Google Safe Browsing, so
  two feeds are often the same news twice
- **What honest sites have too weighs nothing** and is only noted: a login form, "login" in the address,
  no mail server, no TLS, a brand in the title of an article
- A threat feed weighs the same no matter which other feeds are set up. One that didn't answer isn't
  counted as "no match"

The weights are in one table in `src/socbox/scoring.py`.

**Confidence** is the score for Malicious, at most 99%. For Nothing Found it says how much SOC Box could
check, at most 85%: it gets lower if a click did nothing, the age of the domain is unknown, or a
threat feed didn't answer, and is at most 65% without any threat feed. The other verdicts have no confidence (0 in the API).

**These percentages are estimates, not measured probabilities.** 95% doesn't mean that 95 of 100 such
pages are attacks. The weights come from the practice pages and three small live tests. In the last one,
all 26 pages with 70 points or more were phishing, and the highest of 80 good sites had 53. The [live test](#live-test) prints how well the score fits.

### Known limits

- Clues of different kinds are treated as independent, which they aren't quite. A new domain with a lookalike
  name counts a bit too much
- A phishing page that no feed knows and that gives the detectors nothing to see is Nothing Found, also on
  a new domain
- A sign-in page drawn as a picture isn't recognized
- The visit goes on for at most four steps. What comes after that is not seen
- **A click can have a real effect.** If a button has a neutral text such as "Continue", a script behind it
  approves or cancels something, and nothing else on the page says so, SOC Box can't know that and may press it.
  Set `interaction.enabled: false` to only look at the first page
- A page that stops answering is ended after about 60 seconds. What was seen until then is judged, and the
  report says so
- When you solve a CAPTCHA in the web viewer, the page opens a second time, in the viewer's own browser
- Link scanners in front of SOC Box can use up a link that works only once
- Only the brands in `config/default.yaml` are known. Add the ones your users see
- A page can show scanners something else than visitors
- RAR and 7z archives and password-protected files can't be looked into. They stay a Suspicious File Download

## Security & Hardening

SOC Box fetches attacker-controlled URLs server-side and renders their content back to analysts, so it is built to sit safely inside a SOC:

- **Authentication** - analysts sign in via **OIDC SSO** (Azure AD / Okta); the AI triage agent / SOAR authenticates with **bearer service tokens**. A fail-closed, SSE-safe ASGI middleware gates every page, `/api/*`, `/stream`, and `/screenshots`. `auth.mode` ∈ {`oidc`, `dev`, `disabled`}; `dev` auto-login requires `SOCBOX_AUTH_DEV=1`.
- **SSRF guard** - a scanned page can't point SOC Box at your internal network. Every connection of a scan, from the browser and from the analyzers, goes through a small proxy inside SOC Box (`src/socbox/egress.py`). It refuses private / loopback / link-local / cloud-metadata addresses, also after a redirect or a DNS change. The async webhook `callback_url` that a caller sends takes the same way. Only the `notifications.webhook_url` of the config may be an internal address.
- **Requests from other websites** - SOC Box refuses a POST that another website makes an analyst's browser send, and API calls that aren't JSON. Behind a reverse proxy, pass on the `Host` or the `X-Forwarded-Host` header (with its port, if it isn't 80 or 443), or SOC Box may take its own pages for foreign ones. API clients don't need to change anything.
- **CAPTCHA viewer** - the noVNC viewer (port 6080) always has a password, by default a random one at every start.
- **Rate limiting** - scan endpoints are capped per service token / client IP.
- **XSS-safe reporting** - the analyst-facing report is rendered safely even when the scanned page's own content (filenames, page text, evidence) is hostile.
- **Secure headers** - CSP (scripts, styles and fonts only from SOC Box itself), `X-Frame-Options`, `nosniff`, and `Referrer-Policy` on every response.
- **Secrets via env only** - `SOCBOX_SESSION_SECRET`, `SOCBOX_OIDC_CLIENT_SECRET`, `SOCBOX_API_TOKENS`; never committed.
- **CI** - `ruff`, `bandit`, `pip-audit`, and `gitleaks` run on every change.

## Architecture

```
                 ┌──────────────────────────────────────────┐
                 │              FastAPI Web UI              │
                 │         (SSE streaming results)          │
                 └─────────────────────┬────────────────────┘
                                       │
                 ┌─────────────────────▼────────────────────┐
                 │          Scanner Orchestrator            │
                 │    (ThreadPoolExecutor + Playwright)     │
                 └─────────────────────┬────────────────────┘
                                       │
                       ┌───────────────┴───────────────┐
              ┌────────▼────────┐             ┌────────▼────────┐
              │  Address checks │             │  One visit      │
              │  (thread pool)  │             │  (Playwright)   │
              ├─────────────────┤             ├─────────────────┤
              │ URL Lexical     │  landing    │ Loads the link  │
              │ WHOIS/DNS       │◄────────────┤ Walks on        │
              │ SSL/TLS         │  domain     │ Records it all  │
              │ Threat Feeds    │             │                 │
              └────────┬────────┘             └────────┬────────┘
                       │                      ┌────────▼────────┐
                       │                      │  Page Content   │
                       │                      │  HTTP Response  │
                       │                      │  Link Discovery │
                       │                      │  Download       │
                       │                      └────────┬────────┘
                       └───────────────┬───────────────┘
                              ┌────────▼────────┐
                              │ Detectors, then │
                              │  the verdict    │
                              └─────────────────┘
```

- **Address checks** run at the same time as the visit, and again for the landing domain if it is another one
- **The visit** (`src/socbox/visit.py`) opens the link once and records screens, redirects, requests, files, copied text and other apps that the page tries to open. Without a browser, one plain request takes its place
- **The other analyzers** read the recording. None of them opens the link again
- **Detectors** (`src/socbox/detectors/`) return evidence: a type of attack, whether it is proof, and one sentence. `verdict.py` decides
- **Browser pool** - each scan worker thread (up to 8, default 5) keeps its own Chromium, so scans can run at the same time

## OSINT Links

Each scan report includes one-click links to external tools for deeper investigation:

- **VirusTotal (URL)** - URL reputation lookup
- **VirusTotal (Domain)** - domain reputation and history
- **VirusTotal (Redirect Hops)** - individual URL and domain lookups for each unique redirect in the chain
- **Google Transparency Report** - Safe Browsing status
- **URLScan.io** - live site scan
- **who.is** - WHOIS registration lookup
- **AbuseIPDB** - IP abuse history (when IP is resolved)

## Configuration

The default configuration (`config/default.yaml`) works out of the box for basic scanning. For threat feed integration, create `config/local.yaml`:

```yaml
api_keys:
  virustotal: "your-api-key"
  google_safebrowsing: "your-api-key"
  abuseipdb: "your-api-key"
  urlhaus: "your-auth-key"
```

`config/local.yaml` is gitignored. Keep real keys only in local/dev secret stores or environment variables.

### Configuration Options

| Section | Key | Description |
|---------|-----|-------------|
| `api_keys` | `virustotal`, `google_safebrowsing`, `abuseipdb`, `urlhaus` | API keys for threat feed integration |
| `scoring.thresholds` | `safe`, `malicious` | Up to `safe` (30) is Nothing Found, from `malicious` (70) on Malicious. Old settings for the score (`weights`, `blend`, `feed_weights`) are ignored with a warning |
| `brands` | List of FQDNs | Brand names to check for impersonation/typosquatting |
| `brand_domains` | Lists of domains per brand | Other domains that belong to the brand, so its real sign-in pages don't count as fake |
| `brand_hosts` | List of hosts | Single hosts that belong to a brand although others publish on the same domain, such as `login.windows.net` |
| `everyday_names` | List of brand names | Brands with an ordinary word as name (Apple, Chase). The word alone says nothing |
| `brand_names` | Names per brand | How the brand writes its name, where that differs from the domain |
| `suspicious_tlds` | List of TLDs | TLDs commonly used in phishing (e.g., `.xyz`, `.top`) |
| `url_shorteners` | List of domains | Known URL shortener services |
| `abused_hosting_domains` | List of domains | CDN/hosting platforms commonly abused for payload delivery |
| `egress` | `upstream_proxy` | Proxy of a VPN for all scan traffic (see [Scan through a VPN](#scan-through-a-vpn)) |
| `interaction` | `enabled`, `email`, `password`, `max_steps` | If and how far a scan walks on after the first page, and the made-up account that it types |
| `suspicious_extensions` | List of extensions | File extensions flagged as potentially malicious |

## CLI Usage

SOC Box also supports command-line scanning:

```bash
# Basic scan
socbox https://example.com

# A whole alert from a file. With several links in it, SOC Box lists them
socbox - < alert.txt

# Verbose output with all findings
socbox -v https://suspicious-site.xyz

# Passive-only mode (lexical-only; no network/browser analyzers)
socbox --no-active https://example.com

# Custom config file
socbox -c config/local.yaml https://example.com
```

### Importing test URLs from threat feeds

Pull recent **live** malicious URLs from public feeds (via their official APIs -
no scraping) to feed into a scan or the Bulk Scan box:

```bash
# 20 recent online malware URLs from URLhaus (needs api_keys.urlhaus)
socbox-feeds --source urlhaus --limit 20

# Filter by URLhaus tag, e.g. ClearFake / Mozi
socbox-feeds --source urlhaus --tag ClearFake --limit 10

# OpenPhish phishing feed (no key required); save to a file
socbox-feeds --source openphish --limit 30 --output urls.txt
```

URLhaus requires a free abuse.ch Auth-Key (https://auth.abuse.ch) in
`api_keys.urlhaus` (config/local.yaml) or the `URLHAUS_AUTH_KEY` env var. Output
is one URL per line on stdout - treat it as live malicious infrastructure.

### Live test

`socbox-livetest` measures SOC Box against real pages: fresh phishing links from the
[OpenPhish community feed](https://github.com/openphish/public_feed) (non-commercial use only),
and 40 well-known sites that must not raise an alarm. It counts hits, misses and false alarms,
and also what SOC Box would have said if no threat feed knew the page.

```bash
docker compose exec socbox socbox-livetest --phishing 30
```

`--good-list FILE` scans your own good sites instead (one URL per line). Small honest sites are the
better test. The summary shows for each band of the score how many of the pages were phishing.

The links are live. Run this in a virtual machine that can't reach the rest of your network and
that you can throw away, not on your everyday PC. A scan opens each page in a real browser.

## API Endpoints

Every endpoint that takes a `url` accepts a defanged or wrapped link or the text of an alert too.
If there is no web link in it, the answer is a 400 with the reason in `error`. A text with several
links also gives a 400, with the list in `links`: send the one you want.

### Web UI

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/` | Home page with URL input form |
| `GET` | `/bulk` | Bulk scan page (accepts `?id=` to restore a cached session) |
| `GET` | `/results/{scan_id}` | Full results page (static mode) |
| `GET` | `/results/{scan_id}?stream=1` | Results page with live SSE streaming |
| `GET` | `/stream/{scan_id}` | SSE event stream for real-time results |
| `GET` | `/tools/ip` | IP enrichment tool |
| `GET` | `/tools/kql` | KQL hunting-query generator |

### REST API

| Method | Endpoint | Description |
|--------|----------|-------------|
| `POST` | `/api/scan` | Start an async scan - returns `{"scan_id": "..."}` for SSE streaming |
| `POST` | `/api/scan/sync` | Run a synchronous scan - blocks and returns complete JSON results |
| `GET` | `/api/results/{scan_id}` | Retrieve completed scan results as JSON (includes defanged URLs) |
| `POST` | `/api/alert` | List the links, user, sender, sender IP and subject of `{"text": "..."}` without scanning |
| `POST` | `/api/hash-lookup` | Manual SHA-256 hash lookup via VirusTotal |
| `POST` | `/api/bulk` | Create or update a bulk scan session |
| `GET` | `/api/bulk/{bulk_id}` | Retrieve a cached bulk scan session |
| `POST` | `/api/enrich/ip` | Multi-source IP enrichment (VirusTotal, AbuseIPDB, IPinfo, optional GeoLite2) |
| `POST` | `/api/tools/kql` | Generate Defender XDR / Sentinel KQL from pasted indicators |
| `GET` | `/api/kql/{scan_id}` | KQL hunting queries that fit the kind of attack (`?user=` fills in the affected user) |
| `POST` | `/api/escalation/{scan_id}` | Save the analyst's `{"answers": {...}}` and get the escalation and priority with them |
| `GET` | `/api/feeds/import` | Pull live malicious test URLs from URLhaus / OpenPhish |

Scan results name the kind of attack in `attack_type` (`phishing`, `aitm`, `device_code`, `consent`, `clickfix`, `malware`, `scam`, or
empty) and list the evidence in `reasons`, strongest first. `indicators` lists what to block or search
for (`kind`, `value`, `note`), `actions` the next steps, `priority` the suggested priority with its `priority_reason`, and `escalation` the write-up in Markdown (`ticket_note` is its old name and holds the same text). `path` lists every page after the link with `url` and `how` SOC Box got there. `final_url` is the landing page, and
`screens` lists the screenshots with the action that led to each. Next to the report, `alert` holds
the fields of the pasted alert, and `route` says "home address" or "VPN".

### v1 TAP API (agent / SOAR)

Stable, machine-friendly URL actions - a SlashNext-style TAP contract. Every
response includes the **final landing URL**. Each action accepts `{"url": ...}`
(runs a scan) or `?scan_id=` (reuses an existing scan).

| Method | Endpoint | Returns |
|--------|----------|---------|
| `POST` | `/api/v1/url/scan` | Full result: verdict, `attack_type`, `reasons`, `suggested_disposition`, `indicators`, `actions`, `priority`, `escalation`, score, `final_url`, `text`, `screenshot_url`, classifications |
| `POST` | `/api/v1/url/text` | `{final_url, text}` - visible text of the final landing page |
| `POST` | `/api/v1/url/screenshot` | `{final_url, screenshot_url}` |
| `POST` | `/api/v1/url/threat-intel` | `{final_url, verdict, attack_type, reasons, indicators, suggested_disposition, score, confidence, classifications}` |
| `POST` | `/api/v1/scan/{id}/disposition` | Record analyst disposition `{"disposition": "TP"\|"BTP"\|"FP", "analyst", "note"}` |
| `POST` | `/api/v1/scan/async` | Queue a scan: `{url, callback_url?}` → `{job_id}`; POSTs the result to the callback on completion |
| `GET`  | `/api/v1/scan/{job_id}` | Poll an async job's status/result |

The machine **verdict** (see [Verdicts](#verdicts)) maps to a `suggested_disposition`
(TP / needs review / FP candidate); analysts confirm the real TP/BTP/FP, which
persists (SQLite) for accuracy reporting. Completion webhooks are configured via
`notifications.webhook_url` (per-request `callback_url` overrides).

```bash
# Full TAP result (final_url + text + verdict)
curl -X POST http://localhost:8080/api/v1/url/scan \
  -H "Content-Type: application/json" -d '{"url":"https://suspicious-site.xyz"}'

# Fire-and-forget with a completion webhook
curl -X POST http://localhost:8080/api/v1/scan/async \
  -H "Content-Type: application/json" \
  -d '{"url":"https://suspicious-site.xyz","callback_url":"https://soar.example.com/socbox-hook"}'
```

### SOAR Integration Example

```bash
# Synchronous scan - blocks until complete (set timeout ≥ 120s)
curl -X POST http://localhost:8080/api/scan/sync \
  -H "Content-Type: application/json" \
  -d '{"url": "https://suspicious-site.xyz"}'

# Retrieve a previous scan
curl http://localhost:8080/api/results/abc123def456
```

## Development

### Local Setup

```bash
git clone https://github.com/fredzirbel/SOCBox.git
cd SOCBox
python -m venv .venv
source .venv/bin/activate  # or .venv\Scripts\activate on Windows
pip install -e ".[dev]"
playwright install chromium
pre-commit install
```

### Running Tests

```bash
pytest
```

### Practice pages

`tests/practice` holds 86 harmless pages: 57 that copy known phishing, AiTM, malware and scam
tricks, and 29 normal pages that look a bit like them. The score card scans all of them offline,
without threat feeds, and counts what SOC Box says:

```bash
python -m tests.practice.run            # all pages, about a minute
python -m tests.practice.run a m05      # only the AiTM pages and m05
```

| Practice pages | Total | Malicious | Needs a look | No warning | Right type |
|---|---|---|---|---|---|
| Phishing | 28 | 18 | 10 | 0 | 28 |
| AiTM | 7 | 7 | 0 | 0 | 7 |
| Malware | 18 | 15 | 3 | 0 | 17 |
| Scams | 4 | 0 | 4 | 0 | 3 |
| Normal pages | 29 | 0 | 0 | 29 |  |

Attacks score 50 to 96, normal pages 0 to 28.

The detectors were written with these pages at hand, so real pages will do worse. The
[live test](#live-test) measures that.

### Linting

```bash
ruff check src/
```

### Secret Scanning

```bash
pre-commit run --all-files
```

## Tech Stack

- **Backend:** Python 3.11, FastAPI, Uvicorn
- **Auth & Crypto:** Authlib (OIDC), itsdangerous (signed sessions), cryptography (certificate parsing), slowapi (rate limiting)
- **Browser Automation:** Playwright (Chromium)
- **Frontend:** Jinja2 templates, vanilla JS, CSS (light and dark), no files from other sites
- **Streaming:** Server-Sent Events (SSE)
- **Container:** Docker, Docker Compose
- **CI/CD:** GitHub Actions (auto-publish to GHCR)

## License

MIT
