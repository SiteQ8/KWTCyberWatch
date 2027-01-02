# Changelog

All notable changes to KWTCyberWatch will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- A page, `exposure.html`, that explains the exposure script, how to download and run it, and who is responsible for a check, with a fixed example of a fictional company. The home page opens with it. The website itself runs no exposure check.
- `exposure/monitor.py --domain example.com` checks one domain without a list.
- `exposure/monitor.py` checks what public sources say about the organisations you list and links every finding to its source. Real names and results are left out of the repository.

### Changed
- The console on the website is a fixed example. Its feed and the answers of its lookups are hardcoded samples, and it asks no outside source. A copy that you run yourself works as before.

### Removed
- The relay feed. The project no longer publishes names from the certificate logs, and its scheduled job is off.

### Fixed
- The typosquat hunter and the Watchtower stopped at the first name in use that they had not seen before.

## [2.6.0] - 2026-12-24

### Changed
- The console reads the names of new certificates from two logs (Gouda and Eszigno, with Tuscolo and Trastevere in reserve), in the light files that these logs publish for the purpose, and opens a certificate only for a name that imitates a brand. It used to download the certificates of every log that lets a page in, about 100 MB a minute. It now takes less than 1 MB a minute, counts a certificate once when both logs hold it, and downloads nothing while the feed is paused.
- The coverage in the console counts the entries that a refusing log still holds back as missed.
- The tailer gives the logs its name, its version and the address of this site. Two of the logs refuse most of what a reader without an address asks for.
- The CertStream address in the settings and in `config.yaml` is now that of a server on your own computer, such as [Tayyar](https://github.com/SiteQ8/Tayyar). The public server that stood there sends nothing any more.
- The built-in addresses of the logs, for the time when Google's list cannot be read, follow the date and need no renewal at each half of a year.
- The website, the attack register and the console have a new look and a new mark. The website and the register are in Arabic and English, and the website checks a name with the engine of the console. There is a notice on the first visit and a tour.
- The website, the register and the page about the tool now share the navy and the typeface of the console. The check begins in the first screen and shows the score on its scale. The page about the tool runs a reading of the log at its true speed, then lets a visitor try four tricks on a name of their own.
- Critical findings are orange in the dark theme of the console, and the marks beside a name are quieter in both themes.
- On a phone the tables of the console are read from top to bottom, with the name and the score first, and the search shows what each command does.
- The console and its reports use one word for one thing (sample, feed, false positive), write numbers and nouns that agree, and say "not known" where a lookup gave no answer. The advice under a scan is in plain sentences.
- The website says how much of the logs the last published reading covered.
- The console says plainly that scans run in the browser even when a backend address is set.
- The built-in commercial brand profiles, keywords, examples, tests and screenshots now use fictional demo brands (Demo Bank A to I, Demo Card Switch, Demo Telecom A to C, Demo Airways A and B, Demo Energy Co A and B, Demo Exchange, Demo Delivery App) on `.example` domains. The Kuwait government services stay. Add your own brands in `config.yaml`.
- The attack register (`feed/kuwait-attacks.json`) now holds fictional sample entries and its scheduled refresh is off. The CT relay feed drops any row that names a real company before publishing (`scripts/brand_scrub.py`). The console, the attack register and the README label the sample data.

### Fixed
- Nine of every ten names in the live feed and in the relay feed were there because of the fictional brands: a word such as `dbe` is inside thousands of machine names. The feed, the relay, `main.py monitor`, `main.py watch-squats` and the Watchtower now leave these brands out. They look for the government services and for the brands you add.
- `main.py monitor` and the published feed never found an Arabic watch word, because a certificate writes an Arabic name in its `xn--` form. The console did find it. A word with a letter of another alphabet in it, such as a Cyrillic а, is found in both now.
- A watch word of five letters counts only at the start or the end of a word, as shorter ones did, so `visahelp` is no longer taken for `sahel`.
- The addresses that the large clouds give to their own machines are left out of the feed and of the relay.
- An address under gov.kw, edu.kw, mil.kw or emb.kw is no longer taken for an imitation of another official body, as `paci.kdipa.gov.kw` was.
- The feed no longer shows a name of three or four letters as an imitation of another because one letter differs, as in `paca` and `paci`, unless a word such as login stands beside it.
- The index of the feed archive listed itself as a day.
- An everyday word was taken for a slip of a world brand, "finance" for Binance and "apply" for Apple, and the reason printed beside such a name was wrong. World brands are now matched closely and everyday words are left alone, so the brand that is really in the name is the one reported.
- The console told people on a phone to press Ctrl+K.
- A slip in a short brand name that holds a digit, such as `3ll-login` for `3li`, was never caught, because the digits were read as letters on one side only.
- Arabic typed into the fields of the console and of the register lost the dots and tails of its letters.
- The typosquat hunter counted no name as "not known" when DNS was switched off, although every row said so.
- When a certificate held two names of one domain, the alert could lose its DNS and RDAP answers, or the second name. Both are kept now.
- An alert carries the abuse mailbox of the registrar, which its own advice asks you to write to, and shows the day of registration in the same form as every other time.

### Security
- **Placeholder credentials are no longer honoured.** The API used to start with the admin login `admin` / `admin`, the analyst login `analyst` / `analyst` and the token signing key `change-me-in-production`, and only logged a warning, so a deployment left on its defaults accepted a public password and tokens anyone could forge. Now an account whose password is empty or a published placeholder cannot sign in, and a missing or placeholder signing key is replaced by a random key that lasts for one process. `config.yaml` and `docker-compose.yml` ship with no credentials. Set `KCW_ADMIN_PASSWORD`, `KCW_ANALYST_PASSWORD` and `KCW_API_SECRET` to enable the logins and keep tokens across restarts.
- The relay workflow passes its manual `seconds` input through an environment variable instead of expanding it inside the shell command.

## [2.5.0] - 2026-10-03

### Fixed
- **Shard selection read the wrong logs.** A CT shard's temporal interval is the range of
  certificate *expiry* dates it accepts, so a certificate issued today lands in the shard that
  covers today plus its lifetime. Both tailers kept only the shards whose interval contained the
  current date, which meant they never read the shards where longer-lived certificates land and,
  from early October 2026, would have missed most 90-day certificates as well. They now keep every
  shard that has not ended and starts within 200 days (`MAX_CERT_LIFETIME_DAYS`). Measured on
  3 October 2026, the shards the old rule ignored were growing 2.2 times faster than the ones it read.
- **Hosting platforms were scored three times.** A hostname on a free hosting platform was charged
  for the platform (`free_hosting_platform`), for the platform's TLD (`medium_risk_tld`, because
  `workers.dev` and `pages.dev` end in `.dev`) and for a brand on that TLD (`brand_on_risky_tld`):
  38 points before the name itself was examined. The TLD layer now skips hosting platforms, so the
  platform is scored once, in both engines.
- **A leading `www` counted as a subdomain level.** `www.a.example.top` scored 12 points more than
  `a.example.top` for "excessive subdomains" and could cross from high to critical on that alone.
  The structure layer now ignores a leading `www` in both engines.

### Added
- Tests for the three fixes, including a shard chooser test with a 2027h1 shard and a shard that
  starts beyond one certificate lifetime, and two parity corpus entries for the scoring changes.

## [2.4.0] - 2026-09-24

### Fixed
- Short keywords (3 to 4 characters) now only match at the edge of a hostname label, so random
  strings such as `...jskuw` or `cbkfmcdt...` no longer show up; `kwi` was retired as too noisy.
  Mid-label brand names are still caught by deep match.
- The 404 page and canonical links work on the custom domain (kwtcyberwatch.3li.info).
- The relay job crashed on its final summary line after 25 minutes of tailing; rate-limited
  logs (HTTP 429) now back off from 20 s instead of retrying every few seconds, and per-log
  polling is paced at about two requests per second.

### Added
- **Relay feed**: `.github/workflows/ct-relay.yml` runs `scripts/ct_snapshot.py` (the project's own
  tailer) several times a day, for about 25 minutes each, and publishes Kuwait keyword matches to
  `demo/feed/latest.json` plus a 14-day archive. The console loads this same-origin feed next to
  direct tailing, so real matches arrive even where a browser cannot read a CT log directly.
- **Disclaimer and terms** (`DISCLAIMER.md`), surfaced on the website, the console landing page
  and sidebar, in saved reports and inside the published feed: findings are automated
  heuristics from public data, not accusations; brand names are used for identification only;
  no warranty; local-only data, no tracking.
- **Project website** at the GitHub Pages root (`index.html`, `404.html`, `.nojekyll`): features,
  how it works, screenshots, self-hosting quickstart and links to the live console.
- **Static CT API (tiled logs)** support in both tailers: `checkpoint` + `tile/data/...`
  (including partial `.p/W` tiles) with the `TileLeaf` format, tile-path encoding and
  discovery of `tiled_logs` from the log list. Newer logs from Let's Encrypt, Geomys and others
  are therefore covered alongside classic RFC 6962 logs; the feed table labels each kind.
- **Deep match**: the live feed now runs the brand engine on every certificate hostname, not
  only keyword hits, using a cheap skeleton prefilter (edit distance ≤ 1 or label containment)
  before the full monitor. Catches homoglyphs (`dbа.com`) and typos (`demoexchnge.com`) that
  contain no keyword. Toggle under Settings → Engine & feed.
- **Custom detection rules**: regular expressions with a severity, managed under Settings,
  tested inline, applied to every feed hostname and every scan. Matches raise `custom_rule`
  alerts and add a scored indicator to scan results.
- **Alert consolidation**: a new alert for the same brand and registrable domain while one is
  already open increments an occurrence counter and records the extra hostnames (e.g. `www.`)
  instead of creating a duplicate; the alerts table shows `×N`.
- **Auto-enrichment**: new feed alerts are resolved over DoH and looked up via RDAP in the
  background; IPs, registrar and age land in the evidence and a `new` badge flags domains
  registered less than 30 days ago.

## [2.3.0] - 2026-09-24

### Added
- **Direct Certificate Transparency tailing, no third-party feed.** The public CertStream
  server (`certstream.calidog.io`) is no longer available, so the live feed was empty. Both the
  browser console (`demo/discovery.js`) and the backend (`src/core/ct_tailer.py`) now read the
  public CT logs themselves over RFC 6962 (`get-sth` / `get-entries`), discover current shards
  from Google's log list with a built-in fallback, skip logs that are offline or block
  cross-origin requests, and parse every DER certificate / pre-certificate with a small
  dependency-free X.509 reader (`src/utils/x509.py`, mirrored in JavaScript and parity-tested).
  The feed page shows each log's state, tree size, read rate and skipped entries, plus the
  session coverage. `main.py monitor` defaults to `--source ctlogs`; the CertStream WebSocket
  remains available as `--source certstream` / `certstream.source: certstream`.
- **Watchtower**: an automatic, scheduled brand sweep in the browser that generates look-alike
  domains for the protected brands (critical first, round-robin), resolves them over
  DNS-over-HTTPS (Google, Cloudflare fallback), records live ones as sightings and raises alerts.
  Toggle and "Sweep now" on the Sightings page; interval under Settings.
- **Expanded Kuwait keyword set** (84 keywords): `kuwait`, `kuwaiti`, `kw`, `kwt`, `kwi`, `q8`,
  `kuw`, Arabic `الكويت`, bank, payment (`q8pay` …), telecom
  (`dta`, `dtb` …), government (`moi-kw`, `paci-kw`, `sahel`, `civilid`, `egov-kw` …),
  aviation, energy and commerce identifiers. Existing browser workspaces merge the new defaults
  automatically; Arabic keywords match the Unicode form of IDN hostnames.
- DNS-over-HTTPS falls back to Cloudflare when Google's resolver is unreachable.

### Changed
- `demo/index.html`: the feed page is now "Certificate Transparency Live Feed" with a CT log
  table; Settings gain a feed source selector, extra CT log URLs and Watchtower controls.
- `certstream` (the Python package) is optional; it is only needed for the legacy WebSocket source.

## [2.2.0] - 2026-09-24

### Added
- **Browser-native detection engine** (`demo/engine.js`): a JavaScript port of the phishing
  detector, brand monitor and domain analyzer, registrable-domain parsing, IDN/punycode,
  mixed-script and Arabic handling, confusable skeletons, leet folding, technique detection,
  brand ranking, scoring and the permutation generator. `scripts/export_engine_data.py` generates
  `demo/engine-data.js` from the Python tables and `tests/test_js_engine.py` asserts verdict
  parity on a 90-domain corpus (fails when the generated file is stale).
- **Real GitHub Pages demo** (`demo/app.js`): the dashboard no longer uses sample data. It
  streams the live CertStream WebSocket feed and scores every certificate, scans with the local
  engine plus live DNS-over-HTTPS / crt.sh / RDAP / URLhaus enrichment, hunts typosquats by
  resolving generated permutations and records sightings, keeps alerts with a full triage
  lifecycle, and computes dashboard/analytics figures from what it has actually seen.
  Everything persists in IndexedDB; workspaces can be exported and imported as JSON; alerts export
  as CSV and STIX 2.1 bundles built in the browser; desktop notifications are optional.
- Settings for feed keywords, allowlist and custom brand profiles rebuild the browser engine
  immediately.

- **Redesigned look and feel**: a hero landing page with live engine figures, SVG icon
  navigation, light/dark themes (toggle in the top bar, remembered per browser), a risk gauge on
  scan results, refreshed cards, tables, feed rows and toasts, an off-canvas sidebar and tuned
  layouts for phones, plus keyboard shortcuts (`/` focuses the scanner, `g` then a letter jumps
  between views).
- **Analyst tooling** (`demo/features.js`): a command palette (`Ctrl/Cmd+K`) that scans, hunts,
  investigates or allowlists any typed domain and jumps to brands, pages, open alerts and recent
  scans; deep links (`#scan=`, `#hunt=`, `#intel=`, `#alert=`, `#page=`); an alert drawer with the
  full evidence, a character-level look-alike diff, a Unicode character inspector, related scans /
  certificates / sightings, notes, assignee, timeline, single-alert STIX and a printable HTML
  report; bulk triage of selected alerts; sortable tables; a brand filter and optional sound on
  the live feed; 24-hour sparklines on the dashboard and a certs/second sparkline on the feed;
  file import for the bulk scanner; a weekly HTML summary report; storage usage, retention purge
  and an installable PWA (manifest + service worker so the console opens offline).

### Changed
- `demo/index.html` was rebuilt around the new engine and application; the login/demo-account
  flow was replaced by an analyst landing page.
- README screenshots regenerated; `scripts/screenshots.py` follows the new landing flow and
  honours `CHROME_PATH` for a system Chromium.

## [2.1.0] - 2026-09-24

### Added
- **Domain parsing layer** (`src/utils/domain.py`): registrable-domain (eTLD+1) extraction
  with Kuwait (`com.kw`, `gov.kw`, ...), GCC/MENA and global second-level suffixes, free-hosting
  platforms treated as suffixes (`web.app`, `github.io`, `pages.dev` ...), punycode decoding,
  Unicode script detection, confusable-character skeletons, leetspeak folding and Arabic
  normalisation.
- **IDN homograph & mixed-script detection** (`dbа.com` → DBA) across the detector, analyzer
  and brand monitor.
- **Arabic language support**: Arabic brand keywords and Arabic lure
  words (تحديث, تفعيل, بطاقة ...) are detected inside IDN domains.
- **26 brand profiles** (previously 10) covering banks, payments, telecoms, government
  services (PACI, MOH, MOE), airlines, energy, the stock exchange and delivery, with
  aliases, Arabic keywords and priorities. Custom profiles can be added via `brands:` in
  `config.yaml`.
- **Proactive typosquat watcher** (`main.py watch-squats`, `/api/v1/squats/*`): generates
  permutations of every protected brand across configurable TLDs, resolves them concurrently,
  persists sightings with first/last seen and triage status, and alerts when a new look-alike
  goes live.
- **Persisted alerts with a lifecycle**: `open → investigating → resolved / false_positive`,
  assignee, notes and a change history (`PATCH /api/v1/alerts/<id>`); resolving as a false
  positive can allowlist the domain in one call.
- **Allowlist** shared by every engine (`/api/v1/allowlist`, `main.py allowlist`).
- **Threat intelligence**: real OpenPhish feed matching (cached on disk), URLhaus host lookups,
  PhishTank, Google Safe Browsing v4, VirusTotal v3 and URLScan with an injectable fetcher,
  TTL cache, per-source error reporting and a synchronous wrapper.
- **Enrichment**: RDAP registration data (registrar, creation date, age, abuse contact),
  DNS and TLS certificate lookups (`/api/v1/enrich/<domain>`, `main.py scan --enrich`).
- **Notifications**: Microsoft Teams and Syslog/CEF channels, minimum-severity filtering,
  per-domain cooldown de-duplication and delivery statistics (`main.py test-notify`).
- **Exports & reporting**: STIX 2.1 bundles (`/api/v1/export/stix`, `main.py export-stix`),
  CSV/JSON alert exports, Markdown/JSON activity reports (`/api/v1/reports/summary`,
  `main.py report`) and a Prometheus `/metrics` endpoint.
- **API hardening**: HMAC-signed bearer tokens with expiry, optional static API key, roles
  (admin/analyst), sliding-window rate limiting with `X-RateLimit-*` headers, JSON error
  handlers, security headers, OpenAPI 3 document (`/api/v1/openapi.json`) and Swagger UI
  (`/api/v1/docs`).
- **CLI**: `bulk`, `permutations --resolve`, `watch-squats`, `report`, `allowlist`,
  `export-stix`, `config --check`, `test-notify`, `monitor --replay`, `scan --json/--intel/--enrich`,
  global `--config` and `--version`.
- **CertStream monitor**: per-certificate de-duplication of SANs and wildcards, token matching for
  short keywords (`kw`, `q8`), event persistence and a database heartbeat surfaced by
  `/api/v1/certstream/status`.
- **Configuration**: `config.local.yaml` / `KCW_CONFIG` resolution, every section (including
  `domain_analysis` and `database`, previously ignored) loaded with type coercion, many new
  `KCW_*` environment overrides, `validate()` warnings for insecure defaults.
- **Database**: schema versioning with automatic migration from 2.0.0 databases, scan history,
  allowlist, squat sightings, key/value state, alert history, daily time series, indicator export
  and retention purge.
- **Dashboard API mode**: when served by `main.py api` the dashboard detects the backend and uses
  it for sign-in (server credentials), scans with enrichment, alert triage buttons (investigate,
  resolve, false-positive + allowlist), a new **Typosquat Sightings** view with triage and
  on-demand brand checks, live statistics/charts, the stored CertStream feed and CSV/STIX export
  links. Demo mode (file:// or the demo button) is unchanged.
- `scripts/screenshots.py` now resolves paths relative to the repository and accepts a base URL.
- Test suite grew from 14 to 400+ offline tests; `pyproject.toml` / `.flake8` configure black
  (line length 100) and flake8; CI now lints `main.py` and runs a CLI smoke test.

### Changed
- Detection is performed on the registrable label instead of the first label, so
  `login.paci.gov.kw` and `dba.com.verify-login.tk` are interpreted correctly.
- Typosquat thresholds scale with brand length: `dba.example` is no longer reported as a typo of
  `cbk.gov.kw`, and single-bit "bitsquats" of three-letter brands (`dbq.com`, `abc.com`) require
  contextual signals.
- Brand alerts now carry a numeric risk score, a per-(brand, domain) de-duplication window and
  deterministic descriptions; the strongest match per brand wins and weaker matches against
  other brands are dropped as noise.
- Phishing scores were recalibrated: brand priority bonus, brand + lure keyword synergy, brand
  on risky TLD synergy, free-hosting platform indicator, fake `gov`/`ministry` wording and
  embedded `-com`/`-net` tokens.
- `PhishingVerdict`, `DomainAnalysisResult` and `BrandAlert` gained `to_dict()` and extra fields;
  API responses keep the 2.0.0 field names for compatibility.
- `Dockerfile` runs as a non-root user and its health check no longer depends on `curl`
  (which is absent from `python:slim`, so the old check never passed).
- `docker-compose.yml` adds the `kwtcyberwatch-watcher` service and secret-bearing env vars.

### Fixed
- `BrandMonitor` flagged every domain containing the letter `e` (from `e.gov.kw`) or `kw`.
- `DomainAnalyzer` reported protected brands as typosquats of each other.
- `load_config()` silently ignored the `domain_analysis` and `database` sections and never read
  `config.local.yaml` despite the README instructions.
- `main.py monitor` created a `DomainAnalyzer` it never used and alerted once per SAN.
- flake8 (unused imports) and black checks in CI were failing on `main`.

## [2.0.0] - 2026-03-08

### Added
- **Complete rewrite** with modular architecture
- **Interactive Web Dashboard** with real-time monitoring UI
  - Login authentication (demo: admin/admin)
  - Live CertStream feed visualization
  - Domain scanner with risk scoring
  - Brand protection alerts panel
  - Threat intelligence integration panel
  - Notification configuration panel
  - Geographic threat map
  - Analytics and statistics dashboard
- **Phishing Detection Engine** with multi-layered heuristic scoring
  - Keyword analysis (30+ phishing indicators)
  - Brand impersonation detection (Kuwait banks, telecom, government)
  - TLD risk assessment
  - Domain structure analysis
  - Shannon entropy calculation
  - IDN/Punycode attack detection
- **Domain Squatting Analyzer**
  - Typosquatting (Levenshtein distance)
  - Homoglyph attack detection (Unicode confusables)
  - Combo-squatting detection
  - Bitsquatting detection
  - Vowel swap detection
  - TLD swap detection
  - Subdomain abuse detection
  - Domain permutation generator
- **Brand Protection Monitor**
  - Pre-configured brand profiles (ten banks, telecoms and government services including CBK, eGov and MOI)
  - Real-time brand alert generation
  - Alert lifecycle management
- **Notification System**
  - Email (SMTP) notifications with HTML templates
  - Slack webhook integration
  - Telegram Bot API integration
  - Generic webhook support with HMAC signing
  - Central dispatcher with severity routing
- **REST API** (Flask-based)
  - `/api/v1/scan/domain`: Single domain analysis
  - `/api/v1/scan/bulk`: Bulk domain scanning (up to 100)
  - `/api/v1/brands`: List monitored brands
  - `/api/v1/brands/permutations`: Generate squatting permutations
  - `/api/v1/alerts`: Retrieve and filter alerts
  - `/api/v1/stats`: Dashboard statistics
  - `/api/v1/certstream/status`: Monitor status
  - `/api/v1/health`: Health check
- **Threat Intelligence Integration** framework
  - VirusTotal API v3
  - URLScan.io
  - PhishTank
  - Google Safe Browsing
  - OpenPhish
- **Database** (SQLite) for persistent storage
- **Docker** support with docker-compose (API + Monitor services)
- **Configuration** via YAML with environment variable overrides
- **CLI** interface (`monitor`, `api`, `demo`, `scan <domain>`)
- **Community files**: CODEOWNERS, CODE_OF_CONDUCT, CONTRIBUTING, SUPPORT, SECURITY, issue/PR templates
- **CI/CD**: GitHub Actions for security scanning, linting, testing
- **Dependabot** configuration for automated dependency updates

### Changed
- Migrated from single-script to full modular Python package
- Enhanced keyword list with Kuwait-specific financial and government terms
- Improved CertStream reconnection with configurable exponential backoff

### Removed
- Legacy `code` and `code-sleep` scripts (preserved in v1.0.0 release)

## [1.0.0] - 2024-01-01

### Added
- Initial CertStream monitoring script
- Basic keyword filtering (kuwait, kw, kwt, kwi, q8)
- Domain logging to text file
- Exponential backoff retry logic

[2.6.0]: https://github.com/SiteQ8/KWTCyberWatch/compare/v2.5.0...v2.6.0
[2.5.0]: https://github.com/SiteQ8/KWTCyberWatch/compare/v2.4.0...v2.5.0
[2.4.0]: https://github.com/SiteQ8/KWTCyberWatch/compare/v2.3.0...v2.4.0
[2.3.0]: https://github.com/SiteQ8/KWTCyberWatch/compare/v2.2.0...v2.3.0
[2.2.0]: https://github.com/SiteQ8/KWTCyberWatch/compare/v2.1.0...v2.2.0
[2.1.0]: https://github.com/SiteQ8/KWTCyberWatch/compare/v2.0.0...v2.1.0
[2.0.0]: https://github.com/SiteQ8/KWTCyberWatch/compare/v1.0.0...v2.0.0
[1.0.0]: https://github.com/SiteQ8/KWTCyberWatch/releases/tag/v1.0.0
