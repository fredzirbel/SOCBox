# Settings, VPN and security

## Environment Variables

`docker compose` reads them from the file `.env`, see the [README](../README.md). With plain `docker run`:

```bash
docker run --rm -p 127.0.0.1:8080:8000 --shm-size=2g \
  -e SOCBOX_AUTH_DEV=1 \
  -e VIRUSTOTAL_API_KEY=your_key \
  -e GOOGLE_SAFEBROWSING_API_KEY=your_key \
  -e ABUSEIPDB_API_KEY=your_key \
  --security-opt seccomp=docker/seccomp.json \
  ghcr.io/fredzirbel/socbox:latest
```

## Scan through a VPN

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

## Configuration

The default configuration (`config/default.yaml`) works out of the box for basic scanning. For threat feed integration, create `config/local.yaml`:

```yaml
api_keys:
  virustotal: "your-api-key"
  google_safebrowsing: "your-api-key"
  abuseipdb: "your-api-key"
  urlhaus: "your-auth-key"
  ipinfo: "your-token"
```

`config/local.yaml` is gitignored. Keep real keys only in local/dev secret stores or environment variables.

### Configuration Options

| Section | Key | Description |
|---------|-----|-------------|
| `api_keys` | `virustotal`, `google_safebrowsing`, `abuseipdb`, `urlhaus`, `ipinfo` | API keys for threat feed integration |
| `allowed_hosts` | List of names | Names under which you open SOC Box, such as `socbox.lan`. `localhost` and IP addresses always work. Also `SOCBOX_ALLOWED_HOSTS`, separated by commas |
| `storage` | `keep_days` | Scans, their pictures and bulk sessions are deleted after 90 days. 0 = never |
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

## Security & Hardening

SOC Box fetches attacker-controlled URLs server-side and renders their content back to analysts, so it is built to sit safely inside a SOC:

- **Authentication** - analysts sign in via **OIDC SSO** (Azure AD / Okta); the AI triage agent / SOAR authenticates with **bearer service tokens**. A fail-closed, SSE-safe ASGI middleware gates every page, `/api/*`, `/stream`, and `/screenshots`. `auth.mode` ∈ {`oidc`, `dev`, `disabled`}; `dev` auto-login requires `SOCBOX_AUTH_DEV=1`.
- **Chrome's sandbox** - the wall between a web page and the rest of the system is on, and SOC Box doesn't open a page without it. In the container nothing but Docker's small init process runs as root. [docker/README.md](../docker/README.md) explains the seccomp profile. If the host forbids user namespaces, `SOCBOX_CHROME_SANDBOX=0` turns the sandbox off: a hostile page that breaks Chrome is then in the container, so do that only on a machine you can throw away. The data folders `screenshots` and `livetest-results` on the host belong to user 1000 after the first start.
- **Own address only** - SOC Box refuses requests under a foreign name (error 421). Otherwise a hostile website could point its own name at your computer and read your reports through your browser (DNS rebinding).
- **SSRF guard** - a scanned page can't point SOC Box at your internal network. Every connection of a scan, from the browser and from the analyzers, goes through a small proxy inside SOC Box (`src/socbox/egress.py`). It refuses private / loopback / link-local / cloud-metadata addresses, also after a redirect or a DNS change. The async webhook `callback_url` that a caller sends takes the same way. Only the `notifications.webhook_url` of the config may be an internal address.
- **Requests from other websites** - SOC Box refuses a POST that another website makes an analyst's browser send, and API calls that aren't JSON. Behind a reverse proxy, pass on the `Host` or the `X-Forwarded-Host` header (with its port, if it isn't 80 or 443), or SOC Box may take its own pages for foreign ones. API clients don't need to change anything.
- **CAPTCHA viewer** - the noVNC viewer (port 6080) always has a password, by default a random one at every start.
- **Rate limiting** - scan endpoints are capped per service token / client IP.
- **XSS-safe reporting** - the analyst-facing report is rendered safely even when the scanned page's own content (filenames, page text, evidence) is hostile.
- **Secure headers** - CSP (scripts, styles and fonts only from SOC Box itself), `X-Frame-Options`, `nosniff`, and `Referrer-Policy` on every response.
- **Secrets via env only** - `SOCBOX_SESSION_SECRET`, `SOCBOX_OIDC_CLIENT_SECRET`, `SOCBOX_API_TOKENS`; never committed.
- **CI** - `ruff`, `bandit`, `pip-audit`, and `gitleaks` run on every change.
