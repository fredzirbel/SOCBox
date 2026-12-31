# How SOC Box decides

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
all 26 pages with 70 points or more were phishing, and the highest of 80 good sites had 53. The [live test](api.md#live-test) prints how well the score fits.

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

## Practice pages

`tests/practice` holds 88 harmless pages: 58 that copy known phishing, AiTM, malware and scam
tricks, and 30 normal pages that look a bit like them. The score card scans all of them offline,
without threat feeds, and counts what SOC Box says:

```bash
python -m tests.practice.run            # all pages, about a minute
python -m tests.practice.run a m05      # only the AiTM pages and m05
```

| Practice pages | Total | Malicious | Needs a look | No warning | Right type |
|---|---|---|---|---|---|
| Phishing | 29 | 18 | 11 | 0 | 29 |
| AiTM | 7 | 7 | 0 | 0 | 7 |
| Malware | 18 | 15 | 3 | 0 | 17 |
| Scams | 4 | 0 | 4 | 0 | 3 |
| Normal pages | 30 | 0 | 0 | 30 |  |

Attacks score 50 to 96, normal pages 0 to 28.

The detectors were written with these pages at hand, so real pages will do worse. The
[live test](api.md#live-test) measures that.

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
