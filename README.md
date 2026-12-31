# SOC Box

**A toolbox for URL alerts: open a suspicious link safely, get a verdict with its reason, hunt with KQL, and practice.**

[![Docker Image](https://img.shields.io/badge/ghcr.io-fredzirbel%2Fsocbox-blue?logo=docker)](https://ghcr.io/fredzirbel/socbox)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-3776AB?logo=python&logoColor=white)](https://python.org)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

![A report of SOC Box: Malicious, 96% confidence, with the reason and the way of the link](docs/report.webp)

*The report of a made-up practice case. SOC Box is an independent open-source project.*

## Start it

You need [Docker](https://docs.docker.com/get-started/get-docker/). SOC Box opens hostile pages in a real browser, so
**scan live links only on an isolated machine**, such as a virtual machine that can't reach the rest of your
network and that you can throw away.

```bash
git clone https://github.com/fredzirbel/SOCBox.git
cd SOCBox
docker compose up --build -d
```

Open **http://localhost:8080**. No key is needed. To look around first without scanning anything, open
*See an example report* or *Practice* there.

Threat feeds make the verdict much better. Put the keys that you have into a file named `.env` in this folder
(Git ignores it), and run the last command again:

```ini
VIRUSTOTAL_API_KEY=your_key
GOOGLE_SAFEBROWSING_API_KEY=your_key
ABUSEIPDB_API_KEY=your_key
URLHAUS_API_KEY=your_key
IPINFO_API_KEY=your_key
# Optional: a scan that meets a CAPTCHA waits until you solve it
SOCBOX_CAPTCHA_VIEWER=1
```

Check the keys:

```bash
docker compose exec socbox socbox-livetest --check-keys
```

Only your own computer can reach the page, and there is no sign-in. To share SOC Box with others, set up single
sign-on first, see [docs/setup.md](docs/setup.md).

<details>
<summary>Without a clone: the finished image</summary>

Chrome's sandbox needs a few system calls that Docker blocks by default. The small profile allows exactly these.
In PowerShell, write `curl.exe` instead of `curl`.

```bash
curl -fsSLO https://raw.githubusercontent.com/fredzirbel/SOCBox/main/docker/seccomp.json
docker run --rm --security-opt seccomp=seccomp.json -p 127.0.0.1:8080:8000 --shm-size=2g -e SOCBOX_AUTH_DEV=1 ghcr.io/fredzirbel/socbox:latest
```

</details>

## What it does

- **Scan** a link or a whole alert (text, or JSON from Defender or Sentinel). It undoes `hxxps://evil[.]com`, unpacks
  links from Safe Links, Proofpoint, Barracuda and Cisco, opens the page once in a real browser, and walks on
  like a victim with a made-up account. The report holds
  - the verdict with its reason: Malicious, Uncertain, Nothing Found or Could Not Check
  - every page on the way, with a screenshot, and files that the page delivers
  - the indicators to block, KQL queries for the kind of attack, and an escalation text to copy
- **Bulk Scan** checks up to 50 links, several at the same time
- **IP Enrichment** asks VirusTotal, AbuseIPDB and IPinfo about the IP addresses in any text
- **KQL Generator** turns indicators into queries for Defender XDR and Sentinel. Under each query it says what a hit
  means, and gives you a task to change the query yourself
- **Practice** has 12 made-up cases. You look at the clues, choose a verdict and a first action, and compare with SOC Box
- **You vs SOC Box** puts your saved true and false positives next to its verdicts, to see where it is wrong

It recognizes fake sign-in pages, AiTM (a proxy that steals the signed-in session), device code and consent phishing,
ClickFix (a page that makes you paste a command), malware downloads and scams.

**Nothing Found is not proof that a page is safe.** The [known limits](docs/how-it-works.md#known-limits) say what SOC Box misses.

## More to read

- [How SOC Box decides](docs/how-it-works.md): checks, score, limits, test results, architecture
- [Settings, VPN and security](docs/setup.md)
- [Command line and API](docs/api.md), with the live test

## Development

Python 3.11 or newer, FastAPI, Playwright, and plain JavaScript without a framework.

```bash
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
playwright install chromium
pre-commit install

pytest                                  # all tests
ruff check src tests                    # style
python -m tests.practice.run            # score card: scans 88 harmless pages offline, about a minute
python -m tests.practice.save_cases     # scan the cases of the Practice page again
```

Run it as a normal user, because Chrome's sandbox doesn't work as root.

## License

[MIT](LICENSE)
