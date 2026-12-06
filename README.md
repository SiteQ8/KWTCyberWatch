<p align="center">
  <h1 align="center">🛡️ KWTCyberWatch</h1>
  <p align="center">
    <strong>Kuwait Phishing Detection & Brand Protection Suite</strong>
  </p>
  <p align="center">
    Open-source phishing detection and brand protection for Kuwait: live Certificate Transparency monitoring, IDN/Arabic-aware typosquat and brand-impersonation detection for the brands you configure (it ships with fictional demo brands plus the real Kuwait government services), alert triage, threat-intel enrichment and a fully client-side analyst console you can run from GitHub Pages.
  </p>
  <p align="center">
    <a href="#-features"><img src="https://img.shields.io/badge/version-2.5.0-00d4ff?style=flat-square" alt="Version"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License"></a>
    <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.10%2B-blue?style=flat-square" alt="Python"></a>
    <a href="https://github.com/SiteQ8/KWTCyberWatch/actions"><img src="https://img.shields.io/badge/tests-420%2B-brightgreen?style=flat-square" alt="Tests"></a>
    <a href="SECURITY.md"><img src="https://img.shields.io/badge/security-policy-red?style=flat-square" alt="Security"></a>
    <a href="https://github.com/SiteQ8/KWTCyberWatch/issues"><img src="https://img.shields.io/badge/issues-welcome-yellow?style=flat-square" alt="Issues"></a>
  </p>
</p>

---

## Demo data

Demo data: the results shown here are hardcoded samples that only show how the tool works. Every brand, domain and organisation in them is fictional.

The samples are the built-in commercial brand profiles (Demo Bank A to I, Demo Card Switch, Demo Telecom A to C, Demo Airways A and B, Demo Energy Co A and B, Demo Exchange, Demo Delivery App) with their `.example` domains, the example domains in this README, the CLI and the console (including the replay feed), the screenshots, and the attack register on `attacks.html` (`feed/kuwait-attacks.json`). The Kuwait government services in the profiles (CBK, eGov / Sahel, MOI, PACI, MOH, MOE) are real. What runs live: every scan uses the real engine, DNS, RDAP, crt.sh and URLhaus lookups query the real services, and the CT relay feed (`demo/feed/latest.json`) lists real hostnames from public Certificate Transparency logs, with any row that names a real company dropped before it is published. Add your own brands under `brands:` in `config.yaml` or in the console's Settings.

### بيانات تجريبية

بيانات تجريبية: النتائج المعروضة هنا عينات ثابتة مضمّنة في الشيفرة لتوضيح طريقة عمل الأداة فقط، وكل العلامات التجارية والنطاقات والجهات الواردة فيها وهمية.

تشمل العينات ملفات العلامات التجارية المضمّنة ونطاقات الأمثلة وبث الإعادة في الواجهة وسجل الهجمات، بينما الجهات الحكومية الكويتية في الملفات حقيقية، ويعمل الفحص والاستعلامات وبث سجلات الشفافية على بيانات حية بعد حذف أي سطر يذكر شركة حقيقية، ويمكنك إضافة علاماتك التجارية في `config.yaml` أو من إعدادات الواجهة.

---

## What's new in 2.5

- **Shard selection fixed**: both tailers now read every CT shard that new certificates can land in, not only the shard whose expiry window contains today. The old rule missed longer-lived certificates and, from October 2026, would have missed most 90-day ones too.
- **Hosting platforms scored once**: a name on `pages.dev`, `workers.dev` or any other free platform no longer collects TLD points on top of the platform indicator.
- **A leading `www` is neutral**: it no longer counts as an extra subdomain level.

## What's new in 2.4

- **Static CT API logs** are tailed too (tiled `checkpoint` / `tile/data`), next to RFC 6962 logs.
- **Deep match** runs the brand engine on every certificate, catching homoglyphs and typos with no keyword.
- **Custom regex detection rules**, **alert consolidation** per domain and **auto-enrichment** (DNS + RDAP age) of new alerts.

## What's new in 2.3

- **No more CertStream dependency**: the monitor and the browser console tail Certificate Transparency logs directly with their own DER parser, discover current log shards automatically and show per-log coverage. `main.py monitor` works without the `certstream` package.
- **Watchtower**: automatic brand sweeps in the browser that resolve generated look-alikes and raise alerts.
- **84 Kuwait keywords** including Arabic identifiers, merged into existing workspaces.

## What's new in 2.2

- **Real browser console**: the detection engine runs in JavaScript with parity tests against Python; the GitHub Pages demo streams the live CertStream feed, resolves typosquats over DNS-over-HTTPS and enriches with crt.sh, RDAP and URLhaus. No backend.

## What's new in 2.1

- **Registrable-domain aware detection**: `login.paci.gov.kw`, `dba.com.verify-login.tk` and `dba-login.web.app` are all interpreted correctly thanks to a built-in public-suffix layer covering Kuwait, the GCC and free-hosting platforms.
- **IDN homograph, mixed-script and Arabic support**: `dbа.com` (Cyrillic *a*) and `البنك-التجريبي-ب-تحديث.com` are detected; every built-in profile ships with Arabic keywords.
- **Proactive typosquat watcher**: permutations of every protected brand are resolved on a schedule; a look-alike that goes live raises an alert *before* a certificate is ever issued.
- **Alert lifecycle**: persisted alerts with `open → investigating → resolved / false_positive`, assignees, notes, history and one-click allowlisting.
- **Threat intel that works out of the box**: OpenPhish and URLhaus need no key; VirusTotal, URLScan, PhishTank and Google Safe Browsing plug in with one.
- **SIEM-ready outputs**: STIX 2.1 bundles, CSV exports, Syslog/CEF and Microsoft Teams channels, Prometheus metrics.
- **Hardened API**: signed bearer tokens, roles, API keys, rate limiting, OpenAPI docs.
- **A real browser dashboard**: the full detection engine is ported to JavaScript (parity-tested against Python), so the [live console](https://kwtcyberwatch.3li.info/demo/) scans for real, tails Certificate Transparency logs directly, resolves typosquats over DNS-over-HTTPS and enriches with crt.sh, RDAP and URLhaus. No backend, no third-party feed.
- **400+ offline tests** and a green CI (lint + tests + Docker).

---

## Screenshots

### Landing page
<p align="center">
  <img src="docs/screenshots/01-login.png" alt="Landing page" width="900">
</p>

### Dashboard
<p align="center">
  <img src="docs/screenshots/02-dashboard.png" alt="Dashboard" width="900">
</p>

### CertStream Live Feed
<p align="center">
  <img src="docs/screenshots/03-certstream.png" alt="CertStream Monitor" width="900">
</p>

### Domain Scanner
<p align="center">
  <img src="docs/screenshots/04-scanner.png" alt="Domain Scanner" width="900">
</p>

### Brand Protection Monitor
<p align="center">
  <img src="docs/screenshots/05-brands.png" alt="Brand Monitor" width="900">
</p>

### Security Alerts
<p align="center">
  <img src="docs/screenshots/06-alerts.png" alt="Alerts" width="900">
</p>

### Threat Intelligence
<p align="center">
  <img src="docs/screenshots/07-threatintel.png" alt="Threat Intel" width="900">
</p>

### Notification Settings
<p align="center">
  <img src="docs/screenshots/08-notifications.png" alt="Notifications" width="900">
</p>

### Analytics
<p align="center">
  <img src="docs/screenshots/09-analytics.png" alt="Analytics" width="900">
</p>

---

## Features

### Detection engine
- **Domain parsing layer**: eTLD+1 extraction for `com.kw`, `gov.kw`, `edu.kw`, GCC/MENA and global second-level registries, plus 90+ free-hosting / tunnelling platforms (`web.app`, `github.io`, `pages.dev`, `ngrok-free.app`, `duckdns.org` …) that are both parsed as suffixes and flagged as an indicator.
- **Phishing detector**: weighted layers for lure keywords (English and Arabic), brand impersonation, TLD risk tiers, structure (deep subdomains, hyphen/digit padding, embedded `-com`/`-gov` tokens, fake *ministry*/*gov* wording outside `gov.kw`), Shannon entropy, IDN/mixed-script analysis, free hosting and certificate context (free CA + wildcard). Every verdict explains itself (`explanation`, per-indicator weights, matched brands).
- **Squatting analyzer**: typosquats (omission, transposition, repetition, insertion, keyboard, vowel swap, bitsquat), homoglyphs, leetspeak (`dba0nline`), hyphenation (`demo-cardswitch`), combo-squats (`democardswitchpay`, `moi-fines`), TLD swaps and subdomain abuse. Edit-distance thresholds scale with brand length and short-brand matches require context, so `dbase.com`, `debate.com`, `mohammed.com` and `pacific.com` stay clean.
- **Permutation generator**: thousands of technique-tagged candidates per brand across configurable TLDs (`main.py permutations dba.example --tlds com kw com.kw --resolve`).

### Brand protection
- **25 built-in profiles** with aliases, Arabic keywords, industry and priority. The commercial ones are fictional demo brands (see [Demo data](#demo-data)); replace them with your own:

  | Sector | Brands |
  |---|---|
  | Banking & payments | Demo Bank A to I (`dba.example` ... `dbi.example`), CBK (central bank, real), **Demo Card Switch** |
  | Telecom | Demo Telecom A, B, C |
  | Government (real) | eGov / Sahel, MOI, PACI (Civil ID), MOH, MOE |
  | Aviation, energy, markets, e-commerce | Demo Airways A and B, Demo Energy Co A and B, Demo Exchange, Demo Delivery App |

- **Custom profiles** via `brands:` in `config.yaml` (merge with or replace the defaults).
- **Noise control**: legitimate brand infrastructure is never reported, one alert per (brand, domain) per dedupe window, and a strong match against one brand suppresses weak matches against others.
- **Alert lifecycle**: persisted with severity, numeric risk score, status, assignee, notes and change history; resolving as `false_positive` can allowlist the domain in the same call.

### Proactive typosquat watcher
`main.py watch-squats` (or the `kwtcyberwatch-watcher` container) generates permutations of every protected brand, resolves them concurrently and records **sightings** with first/last seen, IPs and a triage status (`new`, `monitoring`, `takedown_requested`, `resolved`, `benign`). New sightings are pushed to the notification channels.

### Threat intelligence & enrichment
| Source | Key needed | What it adds |
|---|---|---|
| OpenPhish feed | no | known phishing URLs (cached locally, refreshed hourly) |
| URLhaus (abuse.ch) | no | malware-distribution hosts |
| VirusTotal v3 | yes | engine verdicts, categories, reputation |
| Google Safe Browsing v4 | yes | SOCIAL_ENGINEERING / MALWARE matches |
| PhishTank | yes | community-verified phish |
| URLScan.io | yes | historical scans and verdicts |

Plus **RDAP** registration data (registrar, creation date, domain age, abuse contact), DNS records and TLS certificate details, `main.py scan <domain> --intel --enrich` or `GET /api/v1/enrich/<domain>`.

### Notifications
| Channel | Notes |
|---|---|
| Email (SMTP) | HTML template |
| Slack | Block Kit |
| Microsoft Teams | MessageCard webhook |
| Telegram | Bot API, Markdown |
| Generic webhook | HMAC-SHA256 signature (`X-KCW-Signature`) |
| Syslog / CEF | UDP or TCP, ArcSight CEF for any SIEM |

Minimum severity, per-domain cooldown de-duplication and delivery statistics are built into the dispatcher (`main.py test-notify` checks every channel).

### Exports & reporting
- **STIX 2.1** indicator bundles with TLP markings and deterministic IDs (`/api/v1/export/stix`, `main.py export-stix`) for MISP, OpenCTI, Splunk ES, Sentinel.
- **CSV / JSON** alert exports, **Markdown / JSON** activity reports, **Prometheus** `/metrics`.

### Web dashboard
The single-page dashboard in `demo/` is a **real client-side analyst console**, not a mock-up.
Try it live at <https://kwtcyberwatch.3li.info/demo/> (project site: <https://kwtcyberwatch.3li.info/>).

- **Browser-native detection engine**: `demo/engine.js` is a line-for-line port of the Python
  phishing detector, brand monitor and domain analyzer (25 brand profiles, IDN/Arabic
  aware, permutation generator). Its data tables are generated from the Python source by
  `scripts/export_engine_data.py`, and `tests/test_js_engine.py` proves both engines return
  identical verdicts on a 90-domain corpus.
- **Direct Certificate Transparency tailing**: the browser reads the public CT logs itself
  (RFC 6962 `get-sth` / `get-entries`), parses every certificate with a built-in DER reader and
  scores each hostname the moment it is logged. No CertStream or other third-party feed is
  involved; logs are discovered from Google's log list with a built-in fallback and the feed
  page shows per-log state, rate and coverage. Both RFC 6962 and Static CT API (tiled) logs
  are supported, and a deep-match mode runs the brand engine on every hostname.
- **Relay feed**: a scheduled GitHub Actions job runs the same tailer and publishes matches to
  the site, so the console shows real Kuwait certificates even if a browser cannot read a log.
- **Watchtower**: a scheduled sweep that generates look-alikes of the protected brands,
  resolves them over DNS-over-HTTPS and records live ones as sightings with alerts.
- **Real enrichment**: DNS via Google DNS-over-HTTPS, Certificate Transparency history via
  crt.sh, registration data via RDAP (`rdap.org`) and URLhaus reputation, all fetched directly
  from the browser.
- **Typosquat Hunter**: generates permutations for any brand domain and resolves them live,
  recording resolving look-alikes as **sightings** with triage status.
- **Analyst console**: `Ctrl+K` command palette (scan / hunt / investigate / allowlist any
  domain, jump to brands, pages, alerts), an alert drawer with evidence, a character-level
  look-alike diff and Unicode inspector, notes, assignee, timeline and printable reports, bulk
  triage, sortable tables, sparklines, deep links (`#scan=…`, `#alert=…`) and a weekly HTML
  summary. Installable as a PWA and works offline once loaded.
- **Alert lifecycle, history, analytics, STIX 2.1 export**: everything persists in IndexedDB,
  so the console keeps state between visits; settings (keywords, allowlist, custom brands) rebuild
  the engine on the fly, and the whole workspace can be exported/imported as JSON.
- When served at `/` by `python main.py api` the dashboard also detects the backend and reports
  its version; scans still run locally, so the demo behaves the same online and offline.

---

## Quick Start

### Demo (no installation)
Visit <https://kwtcyberwatch.3li.info/demo/> or open `demo/index.html` locally, the engine, feed and lookups all run in your browser.

### Installation

```bash
git clone https://github.com/SiteQ8/KWTCyberWatch.git
cd KWTCyberWatch
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt

cp config.yaml config.local.yaml      # git-ignored; put keys and webhooks here
export KCW_ADMIN_PASSWORD='a-strong-password'
export KCW_API_SECRET='a-long-random-secret'
```

### Command line

| Command | Purpose |
|---|---|
| `python main.py api` / `demo` | API server + dashboard on <http://localhost:5000> (docs at `/api/v1/docs`) |
| `python main.py monitor [--source ctlogs\|certstream]` | Live Certificate Transparency monitoring, direct log tailing by default (`--replay capture.jsonl` re-processes a capture) |
| `python main.py scan dba-login.xyz [--json] [--intel] [--enrich]` | Analyse one domain |
| `python main.py bulk domains.txt [--csv out.csv]` | Analyse a list (or `-` for stdin) |
| `python main.py permutations dba.example --tlds com kw com.kw --resolve` | Generate and resolve squatting candidates |
| `python main.py watch-squats [--once] [--brand dba.example]` | Proactive typosquat discovery |
| `python main.py report [--days 7] [--json] [--out report.md]` | Activity report |
| `python main.py allowlist list \| add \| remove <domain>` | Manage the allowlist |
| `python main.py export-stix --out indicators.json` | STIX 2.1 export |
| `python main.py config [--check]` | Show effective configuration and warnings |
| `python main.py test-notify` | Send a test alert to every channel |

```text
$ python main.py --no-banner scan dba-secure-login.xyz

  Scanning: dba-secure-login.xyz
  Registrable: dba-secure-login.xyz   Suffix: xyz   IDN: no

  Phishing Detection:
    Risk Score:  97.0/100 🔴
    Risk Level:  CRITICAL
    Categories:  brand_impersonation, keyword_abuse, suspicious_tld
    Brands:      DBA

  Indicators (7):
    • phishing_keyword: Lure keyword 'login' in registrable label (+12)
    • brand_combo: Brand 'dba' (DBA) combined with secure, login (+35)
    • brand_priority: DBA is a critical-priority protected brand (+10)
    • medium_risk_tld: Medium-risk TLD: .xyz (+10)
    ...
  Brand Alerts (1):
    [CRITICAL] Demo Bank A: Combo-squat targeting ... dba-secure-login.xyz
```

### Docker

```bash
docker compose up -d        # api (:5000) + certstream monitor + squat watcher
```

Secrets are passed through `KCW_*` environment variables (see `docker-compose.yml`).

---

## REST API

Base path `/api/v1`. Read endpoints are open by default (set `api.auth_required: true` to change that); mutating endpoints always need a **bearer token** from `/auth/login` or an `X-API-Key` header.

| Endpoint | Method | Description |
|---|---|---|
| `/auth/login` · `/auth/me` | POST · GET | Obtain / inspect a signed token (roles: admin, analyst) |
| `/scan/domain` | POST | Full analysis; `intel`, `enrich`, `persist` flags |
| `/scan/bulk` | POST | Up to `max_bulk_domains` hostnames |
| `/scans/history` | GET | Recent scans |
| `/brands` · `/brands/permutations` | GET · POST | Profiles with alert counts; technique-tagged permutations |
| `/alerts` · `/alerts/<id>` | GET · GET/PATCH | Filter, paginate, triage (status, assignee, notes, `allowlist`) |
| `/alerts/export?format=csv\|json\|stix` | GET | Alert export |
| `/allowlist` · `/allowlist/<domain>` | GET/POST · DELETE | Allowlist management |
| `/intel/<domain>` | GET | Threat-intel lookup (`?refresh=1`) |
| `/enrich/<domain>` | GET | DNS, RDAP, TLS (`?tls=1&whois=1`) |
| `/squats/sightings` · `/squats/sightings/<domain>` | GET · PATCH | Live typosquats and triage |
| `/squats/check` | POST | Resolve permutations of one brand now |
| `/stats` · `/reports/summary?days=7&format=markdown` | GET | Dashboard statistics, activity report |
| `/export/stix?min_risk=40&tlp=amber` | GET | STIX 2.1 bundle |
| `/certstream/status` · `/certstream/events` | GET | Monitor heartbeat and recent matches |
| `/config` | GET | Effective configuration, secrets masked (admin) |
| `/health` · `/openapi.json` · `/docs` · `/metrics` | GET | Health, OpenAPI 3, Swagger UI, Prometheus |

```bash
TOKEN=$(curl -s -X POST localhost:5000/api/v1/auth/login \
  -H 'Content-Type: application/json' -d '{"username":"admin","password":"..."}' | jq -r .token)

curl -X PATCH localhost:5000/api/v1/alerts/BA-1a2b3c4d5e \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"status":"false_positive","allowlist":true,"notes":"our marketing microsite"}'
```

---

## Configuration

`config.yaml` is fully documented. Resolution order: `--config PATH` → `$KCW_CONFIG` → `config.local.yaml` → `config.yaml`; `KCW_*` environment variables override everything.

```yaml
domain_analysis:
  allowlist: [marketing-dba.example]      # never reported
brands:                                   # extra profiles merged with the built-ins
  - name: My Bank
    domains: [mybank.com.kw]
    keywords: [mybank, my bank kuwait]
    arabic_keywords: [بنكي]
    priority: critical
squat_watcher:
  tlds: [com, net, kw, com.kw, xyz, top]
  interval_seconds: 21600
notifications:
  min_severity: high
  teams_enabled: true
  syslog_enabled: true
  syslog_host: siem.internal
api:
  auth_required: true
  rate_limit: 300/hour
```

| Variable | Overrides |
|---|---|
| `KCW_API_SECRET`, `KCW_API_KEY`, `KCW_ADMIN_PASSWORD`, `KCW_ANALYST_PASSWORD`, `KCW_AUTH_REQUIRED`, `KCW_RATE_LIMIT`, `KCW_API_HOST`, `KCW_API_PORT` | API |
| `KCW_VT_API_KEY`, `KCW_URLSCAN_KEY`, `KCW_GSB_KEY`, `KCW_PHISHTANK_KEY`, `KCW_SHODAN_KEY`, `KCW_ABUSEIPDB_KEY` | Threat intel |
| `KCW_SLACK_WEBHOOK`, `KCW_TEAMS_WEBHOOK`, `KCW_TELEGRAM_TOKEN`, `KCW_TELEGRAM_CHAT`, `KCW_WEBHOOK_URL`, `KCW_WEBHOOK_SECRET`, `KCW_SMTP_PASSWORD`, `KCW_MIN_SEVERITY` | Notifications |
| `KCW_DB_PATH`, `KCW_DATA_DIR`, `KCW_LOG_LEVEL`, `KCW_CERTSTREAM_URL`, `KCW_CONFIG` | Storage, logging, config file |

`python main.py config --check` prints warnings for insecure defaults (default secret, demo password, debug mode, misconfigured channels).

---

## Project Structure

```
KWTCyberWatch/
├── main.py                          # CLI entry point (api, monitor, scan, bulk, watch-squats, report ...)
├── config.yaml                      # Documented configuration
├── pyproject.toml / .flake8         # black (100 cols), pytest, flake8 settings
├── src/
│   ├── __init__.py                  # __version__
│   ├── core/
│   │   ├── constants.py             # keyword lists, TLD risk tiers, Arabic lures
│   │   ├── phishing_detector.py     # multi-layer scoring engine
│   │   ├── domain_analyzer.py       # squatting techniques & permutation generator
│   │   ├── brand_monitor.py         # 25 brand profiles (fictional demo + gov), alerts
│   │   ├── squat_watcher.py         # proactive permutation resolver
│   │   ├── certstream_monitor.py    # live CT monitor (direct logs or CertStream) with heartbeat
│   │   ├── ct_tailer.py             # RFC 6962 log tailer: discovery, polling, coverage
│   │   ├── threat_intel.py          # OpenPhish, URLhaus, VT, GSB, PhishTank, URLScan
│   │   ├── engine.py                # shared wiring + scan pipeline (API & CLI)
│   │   ├── reports.py               # summaries, Markdown, CSV, Prometheus
│   │   └── stix_export.py           # STIX 2.1 bundles
│   ├── api/
│   │   ├── app.py                   # Flask factory & routes
│   │   ├── auth.py                  # signed tokens, users, API keys
│   │   ├── ratelimit.py             # sliding-window limiter
│   │   └── openapi.py               # OpenAPI 3 document + Swagger UI
│   ├── notifications/dispatcher.py  # Email, Slack, Teams, Telegram, Webhook, Syslog/CEF
│   ├── utils/
│   │   ├── domain.py                # parsing, suffixes, IDN, confusables, Arabic
│   │   ├── x509.py                  # dependency-free DER / CT leaf parser
│   │   └── network.py               # DNS, RDAP, WHOIS, TLS enrichment
│   ├── models/database.py           # SQLite storage with migrations
│   └── config/settings.py           # dataclass settings, YAML + env loading, validation
├── index.html · 404.html            # Project website (GitHub Pages root)
├── demo/                            # Browser console: index.html, engine.js (JS port), engine-data.js (generated), app.js, features.js, sw.js
├── tests/                           # 420+ offline tests (incl. Python↔JS engine parity)
├── docs/screenshots/
├── Dockerfile · docker-compose.yml  # api + monitor + watcher
└── .github/workflows/               # CI (tests, lint, Docker) and security scanning
```

---

## Development

```bash
pip install -r requirements.txt
pytest tests/ -v --cov=src            # all tests run offline
flake8 src/ tests/ main.py
black --check src/ tests/ main.py
```

---

## Security

See [SECURITY.md](SECURITY.md) for vulnerability reporting and the security policy.

- No default credentials: the admin and analyst logins stay disabled until `KCW_ADMIN_PASSWORD` and `KCW_ANALYST_PASSWORD` are set, and placeholder values such as `admin` are refused
- Without `KCW_API_SECRET` tokens are signed with a random key that lasts for one process; set it to keep tokens across restarts and workers (`main.py config --check` reports both)
- Automated dependency scanning via Dependabot, CodeQL analysis, Bandit and TruffleHog in CI
- Tokens are HMAC-signed and expire; rate limiting and security headers are on by default

---

## Disclaimer

KWTCyberWatch produces **automated heuristic findings** from public data. A flagged domain is a
candidate for review, not an accusation; verify independently before blocking, reporting or
attributing. Brand names are used for identification only. The software, the hosted console and
the published relay feed are provided as is, without warranty or liability. The console keeps all
data in your browser and the site runs no tracking. Full text: [DISCLAIMER.md](DISCLAIMER.md).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Areas needing help:
- Additional Kuwait and GCC brand profiles (`brands:` in `config.yaml` is a great way to prototype)
- More threat-intelligence feeds
- Machine-learning detection models
- Dashboard polish: charts for the new endpoints, dark/light theme, Arabic UI
- Documentation and translations

---

## License

MIT License, see [LICENSE](LICENSE) for details.

---

## Author

**Ali AlEnezi** ([@SiteQ8](https://github.com/SiteQ8))
- Email: Site@hotmail.com
