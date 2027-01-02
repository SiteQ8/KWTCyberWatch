# <img src="about/mark.svg" width="36" height="36" alt="" align="center"> KWTCyberWatch

<!-- film -->
![Ten seconds of KWTCyberWatch: sample names go by in the live feed with their scores, then one is opened and the reason for every point appears](about/flow.gif)

New domain names that imitate yours, or a government service in Kuwait.

**[Open it](https://kwtcyberwatch.3li.info/)** | [How it works](https://kwtcyberwatch.3li.info/about/en/) | [بالعربية](#بالعربية)
<!-- /film -->

Phishing detection and brand protection for Kuwait. KWTCyberWatch reads the public Certificate Transparency logs as they are written, catches names that imitate the brands you protect, and opens an alert for each one. It works as a console in the browser with nothing to install, or as a Python service with notifications and a REST API.

[![CI](https://github.com/SiteQ8/KWTCyberWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/SiteQ8/KWTCyberWatch/actions/workflows/ci.yml)
![Version 2.6.0](https://img.shields.io/badge/version-2.6.0-17181b)
[![MIT licence](https://img.shields.io/badge/licence-MIT-17181b)](LICENSE)

## Demo data

Demo data: the results shown here are hardcoded samples that only show how the tool works. Every brand, domain and organisation in them is fictional.

The samples are the built-in commercial brand profiles (Demo Bank A to I, Demo Card Switch, Demo Telecom A to C, Demo Airways A and B, Demo Energy Co A and B, Demo Exchange, Demo Delivery App) with their `.example` domains, the example domains in this README, the command line and the console, the sample feed that the console replays, the screenshots, and the attack register on `attacks.html` (`feed/kuwait-attacks.json`). The Kuwait government services in the profiles (CBK, eGov and Sahel, MOI, PACI, MOH, MOE) are real.

The console on the website is a fixed example: its feed and the answers of its lookups are hardcoded samples (`demo/sample.js`), and nothing is looked up.

What runs live in your own copy: every scan uses the real engine, the DNS, RDAP, crt.sh and URLhaus lookups ask the real services, and the relay feed (`demo/feed/latest.json`) lists real hostnames from public certificate logs, after any row that names a real company is dropped. The feed, the relay, `main.py monitor` and the sweeps look for the government services and for the brands you add. They leave the fictional ones out, for no real name can imitate them. Add your own brands under `brands:` in `config.yaml` or in the settings of the console.

<div dir="rtl">

بيانات تجريبية: النتائج المعروضة هنا عينات ثابتة في الشيفرة توضح طريقة عمل الأداة فقط، وكل علامة ونطاق وجهة فيها وهمية.

تشمل العينات ملفات العلامات التجارية المضمنة ونطاقات الأمثلة وبث العينة في الشاشة وسجل الهجمات، أما الجهات الحكومية الكويتية في الملفات فحقيقية. والشاشة في الموقع مثال ثابت لا يجري أي استعلام، أما في نسختك فالفحص والاستعلامات وبث سجلات الشهادات تعمل على بيانات حية بعد حذف كل سطر يذكر شركة حقيقية، ولا يبحث البث الحي إلا عن الجهات الحكومية والعلامات التي تضيفها أنت، ولك أن تضيف علاماتك في `config.yaml` أو في إعدادات الشاشة.

</div>

## The console

<https://kwtcyberwatch.3li.info/demo/> shows a fixed example that explains the console. To use it on real names, download the project and open `demo/index.html` on your own computer, at your own responsibility. It is one page that runs in your browser: it reads the logs from there, keeps its data there in IndexedDB, and opens without a connection once it has loaded. It reads the names of new certificates from two logs, which hold 84 of every hundred, and downloads about 50 MB an hour while the feed is on.

| Page | What you do there |
|---|---|
| Live feed | Watch the certificates that match your words as they are logged, with the state and coverage of each log |
| Domain scanner, bulk scanner | Score one name or a list, with every indicator, a comparison letter by letter and the Unicode of each character |
| Typosquat hunter | Build the likely imitations of a brand and look each one up in DNS. The ones that resolve become sightings |
| Domain intel | See DNS, crt.sh, RDAP and URLhaus for one domain together |
| CT log explorer, DNS, RDAP | Ask each of those sources on its own |
| Alerts | Give each alert a status, an owner and notes, one by one or many at once, and put false positives on the allowlist |
| Sightings | Follow the look-alikes that are in use, and let the Watchtower sweep check your brands on a schedule |
| Analytics, settings | See the week, set watch words, brands and detection rules, and back up or restore the workspace |

`Ctrl+K` searches names, brands and pages. Links such as `#scan=dba-secure-login.xyz` and `#page=alerts` open a page directly.

![A scan of a sample name, with what it was scored for](docs/screenshots/04-scanner.png)

A scheduled job on GitHub Actions also runs the Python tailer several times a day and publishes what it matched to `demo/feed/`, so the console has matches for Kuwait even when a browser cannot read a log. A run reads the logs for about 25 minutes: the one of 23 December 2026 opened 627,822 certificates from 52 logs and kept 20 names. The format is described in [demo/feed/README.md](demo/feed/README.md).

## Run it on a server

Python 3.10 or later.

```bash
git clone https://github.com/SiteQ8/KWTCyberWatch.git
cd KWTCyberWatch
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt

cp config.yaml config.local.yaml      # git-ignored: keys and webhooks go here
export KCW_ADMIN_PASSWORD='a-strong-password'
export KCW_API_SECRET='a-long-random-secret'
```

| Command | What it does |
|---|---|
| `python main.py monitor` | Follows the certificate logs. `--source certstream` uses a CertStream server instead, and `--replay capture.jsonl` reads a saved capture |
| `python main.py scan dba-login.xyz` | Scores one name. Add `--intel` for the threat feeds, `--enrich` for DNS and RDAP, `--json` for JSON |
| `python main.py bulk domains.txt --csv out.csv` | Scores a list, or `-` for standard input |
| `python main.py permutations dba.example --tlds com kw com.kw --resolve` | Builds the imitations of a brand and looks them up |
| `python main.py watch-squats` | Does the same for every protected brand on a schedule. `--once` runs it one time |
| `python main.py api` | REST API and console on <http://localhost:5000>, with its documentation at `/api/v1/docs` |
| `python main.py report --days 7 --out report.md` | Activity report |
| `python main.py allowlist list`, `add`, `remove` | Names that are never reported |
| `python main.py export-stix --out indicators.json` | STIX 2.1 bundle |
| `python main.py config --check` | Lists unsafe or missing settings |
| `python main.py test-notify` | Sends a test to every channel |

```text
$ python main.py --no-banner scan dba-secure-login.xyz

  Registrable: dba-secure-login.xyz   Suffix: xyz   IDN: no

  Phishing Detection:
    Risk Score:  97 of 100
    Risk Level:  critical
    Phishing:    likely
    Categories:  brand_impersonation, keyword_abuse, suspicious_tld
    Brands:      DBA

  Indicators (7):
     +12  phishing_keyword: Lure keyword 'login' in registrable label
     +12  phishing_keyword: Lure keyword 'secure' in registrable label
     +35  brand_combo: Brand 'dba' (DBA) combined with secure, login
     +10  brand_priority: DBA is a critical-priority protected brand
     ...
```

With Docker, `docker compose up -d` starts the API, the monitor and the watcher. Pass secrets as `KCW_*` variables, as `docker-compose.yml` shows.

## Check what is exposed about an organisation

```bash
python3 exposure/monitor.py --domain example.com
```

The script runs on your computer and at your own responsibility, only for a domain you own or have permission to check. It needs Python 3.10 or later and nothing else. [This page](https://kwtcyberwatch.3li.info/exposure.html) explains it in Arabic and English.

[`exposure/`](exposure/README.md) watches the organisations you list. It asks public sources about fake sites, stolen logins, email spoofing gaps, servers, GitHub and Postman, and writes a report where each finding links to its source. The list and the results stay on your computer.

## What the engine looks at

- **The name someone registered.** `login.paci.gov.kw`, `paci.gov.kw.verify-login.tk` and `paci-login.web.app` are three different things. The engine knows the suffixes of Kuwait, the Gulf and the wider region, and 77 free hosting platforms.
- **Imitation of a brand.** Misspellings (letters left out, added, swapped, repeated or mistyped), look-alike letters, digits in place of letters, hyphens, added words, other endings, and a brand name placed in front of another domain. The distance it allows depends on the length of the name, so `debate.com` and `pacific.com` stay clean. World brands are matched more closely and everyday words are left alone, so `finance` is not taken for a slip of a brand one letter away from it.
- **Other alphabets.** Names written with Cyrillic, Greek or mixed letters, and Arabic brand names such as `البنك-التجريبي-ب-تحديث.com`.
- **The rest of the name.** Lure words in English and Arabic, endings that are often abused, government wording outside `gov.kw`, unusual length, digits or randomness, and free or wildcard certificates.

Each finding carries its points and its reason, and scores run from 0 to 100. There are 25 built-in brand profiles: 19 fictional ones to replace with your own, and the central bank and government services of Kuwait. The engine exists in Python and in JavaScript (`demo/engine.js`), and `tests/test_js_engine.py` compares the two on the same names.

## Threat feeds and lookups

| Source | Key | What it adds |
|---|---|---|
| OpenPhish | no | Known phishing addresses, refreshed every hour |
| URLhaus | no | Hosts that spread malware |
| VirusTotal | yes | Engine verdicts and reputation |
| Google Safe Browsing | yes | Matches for phishing and malware |
| PhishTank | yes | Phishing addresses confirmed by its community |
| URLScan.io | yes | Earlier scans and verdicts |

RDAP adds the registrar, the dates and the abuse contact. DNS records and the TLS certificate are read when you ask for them.

## Notifications and exports

Alerts can go to email, Slack, Microsoft Teams, Telegram, a webhook signed with HMAC-SHA256 (`X-KCW-Signature`) and Syslog in CEF. A minimum severity and a quiet period for each domain keep the noise down.

Findings leave as STIX 2.1 with TLP markings, CSV, JSON or Markdown reports, and Prometheus metrics at `/metrics`.

## REST API

The base path is `/api/v1`. Reading is open unless `api.auth_required` is true. Changing anything needs a bearer token from `/auth/login` or an `X-API-Key` header.

| Endpoint | Method | What it does |
|---|---|---|
| `/auth/login`, `/auth/me` | POST, GET | Get a signed token, see who it belongs to |
| `/scan/domain`, `/scan/bulk` | POST | Score one name or many. Options: `intel`, `enrich`, `persist` |
| `/scans/history` | GET | Recent scans |
| `/brands`, `/brands/permutations` | GET, POST | Brand profiles, imitations of one brand |
| `/alerts`, `/alerts/<id>` | GET, PATCH | List, read and update alerts |
| `/alerts/export?format=csv` | GET | Export as `csv`, `json` or `stix` |
| `/allowlist`, `/allowlist/<domain>` | GET, POST, DELETE | Names that are never reported |
| `/intel/<domain>`, `/enrich/<domain>` | GET | Threat feeds, DNS and RDAP. Add `?tls=1` for the certificate |
| `/squats/sightings`, `/squats/sightings/<domain>` | GET, PATCH | Look-alikes in use |
| `/squats/check` | POST | Check one brand now |
| `/stats`, `/reports/summary` | GET | Figures and the activity report |
| `/export/stix` | GET | STIX 2.1 bundle |
| `/certstream/status`, `/certstream/events` | GET | State of the monitor and its latest matches |
| `/config` | GET | The settings in force with secrets hidden, for the admin |
| `/health`, `/openapi.json`, `/docs` | GET | Health and documentation |

```bash
TOKEN=$(curl -s -X POST localhost:5000/api/v1/auth/login \
  -H 'Content-Type: application/json' -d '{"username":"admin","password":"..."}' | jq -r .token)

curl -X PATCH localhost:5000/api/v1/alerts/BA-1a2b3c4d5e \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"status":"false_positive","allowlist":true,"notes":"our own campaign page"}'
```

## Configuration

`config.yaml` explains every setting. The file is taken from `--config`, then `$KCW_CONFIG`, then `config.local.yaml`, then `config.yaml`, and `KCW_*` variables come before all of them.

```yaml
domain_analysis:
  allowlist: [marketing-dba.example]
brands:                                   # added to the built-in profiles
  - name: My Bank
    domains: [mybank.example]
    keywords: [mybank, my bank kuwait]
    arabic_keywords: [بنكي]
    priority: critical
squat_watcher:
  tlds: [com, net, kw, com.kw, xyz, top]
  interval_seconds: 21600
notifications:
  min_severity: high
  teams_enabled: true
api:
  auth_required: true
  rate_limit: 300/hour
```

| Variables | For |
|---|---|
| `KCW_API_SECRET`, `KCW_API_KEY`, `KCW_ADMIN_PASSWORD`, `KCW_ANALYST_PASSWORD`, `KCW_AUTH_REQUIRED`, `KCW_RATE_LIMIT`, `KCW_API_HOST`, `KCW_API_PORT` | API |
| `KCW_VT_API_KEY`, `KCW_URLSCAN_KEY`, `KCW_GSB_KEY`, `KCW_PHISHTANK_KEY`, `KCW_SHODAN_KEY`, `KCW_ABUSEIPDB_KEY` | Threat feeds |
| `KCW_SLACK_WEBHOOK`, `KCW_TEAMS_WEBHOOK`, `KCW_TELEGRAM_TOKEN`, `KCW_TELEGRAM_CHAT`, `KCW_WEBHOOK_URL`, `KCW_WEBHOOK_SECRET`, `KCW_SMTP_PASSWORD`, `KCW_MIN_SEVERITY` | Notifications |
| `KCW_DB_PATH`, `KCW_DATA_DIR`, `KCW_LOG_LEVEL`, `KCW_CERTSTREAM_URL`, `KCW_CONFIG` | Storage, log and configuration file |

There are no default logins. The admin and analyst accounts stay off until their passwords are set, and values such as `admin` are refused. Without `KCW_API_SECRET` the tokens are signed with a key that lasts until the process stops.

## Development

```bash
pytest tests/ -v                      # the tests need no network
flake8 src/ tests/ main.py
black --check src/ tests/ main.py
python scripts/export_engine_data.py  # after changing the tables of the engine
```

`src/core` holds the engine, the log tailer, the watcher and the exports, `src/api` the REST API, `src/notifications` the channels, `src/utils` the domain and certificate parsing, and `demo` the console. How to contribute is in [CONTRIBUTING.md](CONTRIBUTING.md), and how to report a vulnerability in [SECURITY.md](SECURITY.md).

## Limits

The findings are automatic estimates from public data. A flagged name is a candidate for review, not an accusation, and honest sites do appear among the results. Verify before you block, report or name anyone.

A reading does not cover every certificate. When the logs grow faster than it can read, the tailer skips entries to keep up with the new ones, and both the console and `demo/feed/latest.json` show the share that was read (`coverage`, 11.7% on 23 December 2026). A name that was not flagged has not been cleared.

The tool only reads public sources and never connects to the names it flags, except for the TLS details you ask for with `?tls=1`. The full terms are in [DISCLAIMER.md](DISCLAIMER.md).

<!-- about -->
## In my textbook

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="280" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

Chapter 7 of my textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/), explains why these logs often give the first sign of a phishing campaign. This tool puts that to work for names in Kuwait.

KWTCyberWatch is the work of [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait. [My other tools](https://github.3li.info/)

<br clear="both">

<div dir="rtl">

## بالعربية

<!-- film-ar -->
أسماء المواقع الجديدة التي تقلد اسمك أو الجهات الحكومية في الكويت.

**[افتحها](https://kwtcyberwatch.3li.info/)** | [شرحها](https://kwtcyberwatch.3li.info/about/)
<!-- /film-ar -->

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="280" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

في الفصل الخامس من كتابي [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/) أن سجلات الشهادات من أنفع ما يكشف التصيد مبكرا، وهذه الأداة تطبيق لذلك على أسماء الكويت.

&rlm;KWTCyberWatch من عمل [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات في الكويت، و[هذه بقية أدواتي](https://github.3li.info/ar/).

<br clear="both">

</div>
<!-- /about -->

## Licence

MIT, see [LICENSE](LICENSE).
