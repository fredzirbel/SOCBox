# Command line and API

## Command line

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
| `GET` | `/practice` | The practice cases. `/practice/{case}/report` is an example report |
| `GET` | `/compare` | Your saved conclusions next to the verdicts |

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
| `POST` | `/api/enrich/ip` | Multi-source IP enrichment (VirusTotal, AbuseIPDB, IPinfo) |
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

The machine **verdict** (see [Verdicts](how-it-works.md#verdicts)) maps to a `suggested_disposition`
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
