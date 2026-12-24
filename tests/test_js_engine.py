#!/usr/bin/env python3
"""
Parity tests between the Python engine and its browser port (demo/engine.js).

Requires Node.js; the comparison tests are skipped when ``node`` is missing.
"""

import base64
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from src.config.settings import DomainAnalysisConfig
from src.core.brand_monitor import BrandMonitor
from src.core.domain_analyzer import DomainAnalyzer
from src.core.phishing_detector import PhishingDetector

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")

CORPUS = [
    # scoring rules fixed in 2.5.0: hosting scored once, leading www ignored
    "verify-account-portal.pages.dev",
    "www.portal.secure-update.xyz",
    # legitimate
    "dba.example",
    "login.dba.example",
    "www.dba.example",
    "dbb.example",
    "e.gov.kw",
    "paci.kdipa.gov.kw",
    "dta.example",
    "google.com",
    "paypal.com",
    "github.com",
    "bbc.co.uk",
    "kuwaitnews.com",
    # traps
    "kibana.io",
    "mohammed.com",
    "pacific.com",
    "moisture.com",
    "stcoupon.com",
    "zainab.com",
    "knetwork.com",
    "nbc.com",
    "abc.com",
    "mom.com",
    "kuwait.com",
    "kuwait-jobs.com",
    "q8car.com",
    "steampowered.com",
    "purchase.com",
    "gulf-finance.com",
    "sample-store.com",
    "dream-online.com",
    "email-support.com",
    "dba-credit-card-apply.xyz",
    "binnance-login.com",
    "mircosoft-support.com",
    # squats
    "dba.xyz",
    "dbaa.com",
    "bda.com",
    "dba-login.com",
    "dbalogin.com",
    "dba0nline.com",
    "dbа.com",
    "xn--db-8kc.com",
    "dba.example.verify-login.tk",
    "dba.evil.com",
    "login-dba-kw.top",
    "dbb-online.xyz",
    "card-switch-demo.com",
    "demobankb-update.com",
    "democardswitchpay.info",
    "democardswitch-secure.xyz",
    "demo-cardswitch.com",
    "dcspay-kw.com",
    "moilogin.com",
    "moi-kw.com",
    "moi-fines.top",
    "moi-gov-kw.com",
    "paci-civilid.com",
    "sahel-app.com",
    "egov-kw.com",
    "demoexchnge.com",
    "demoexchangebank.com",
    "dbe-login.com",
    "dbf-verify.com",
    "dbg.xyz",
    "dta-kw.com",
    "dtapay.com",
    "dtb-kw.top",
    "dtc-kw.com",
    "dtckw.com",
    "dtconline.com",
    "daa-booking.com",
    "demodelivery-offers.com",
    "cbk-secure.com",
    "dbc-online.com",
    "xn------8yerbfcru0alv1wnaejw5c7ab.com",
    "البنك-التجريبي-ب-تحديث.com",
    "dba-secure-login.web.app",
    "dba.com-secure.icu",
    "secure-dba-com.ga",
    "demo-stock-exchange.com",
    "wwwdba.com",
    "dbabank.com",
    "dbbh.com",
    "dbbbank.com",
    "dba2024.com",
    "dbq-kuwait-login.top",
    "cbk-dba-login.com",
    "dbh-login.tk",
    "dbi-secure.com",
    "dba-xyzzy.com",
    "paypal-account-verify.com",
    "secure-update.ga",
    "x9q2z8k1m3w7v5p4.com",
    "a.b.c.d.this-is-a-very-long-suspicious-domain-name-targeting-kuwait123456.xyz",
    "http://192.168.1.10/login",
    "https://DBA-Login.xyz/verify",
    "*.dba-verify.top",
    "bank.com",
    "kuwait-bank.tk",
]

NODE_HARNESS = r"""
const path = require("path");
require(path.join(process.argv[1], "demo", "engine-data.js"));
const KCW = require(path.join(process.argv[1], "demo", "engine.js"));
const corpus = JSON.parse(require("fs").readFileSync(0, "utf8"));
const detector = new KCW.PhishingDetector();
const analyzer = new KCW.DomainAnalyzer({ legitimateDomains: new KCW.BrandMonitor().protectedDomains() });
const monitor = new KCW.BrandMonitor({ dedupeWindowSeconds: 0 });
const out = {};
for (const d of corpus) {
  const v = detector.analyze(d);
  const parsed = KCW.parseDomain(d);
  out[d] = {
    parsed: { hostname: parsed.hostname, registrable: parsed.registrable, label: parsed.label, suffix: parsed.suffix,
              unicode_label: parsed.unicode_label, is_idn: parsed.is_idn, hosting_platform: parsed.hosting_platform, valid: parsed.valid },
    risk_score: v.risk_score, risk_level: v.risk_level, is_phishing: v.is_phishing,
    categories: v.categories, matched_brands: v.matched_brands,
    indicator_types: v.indicators.map((i) => i.type).sort(),
    analyzer: analyzer.analyze(d).map((r) => [r.target, r.attack_types.slice().sort(), r.risk_level]),
    monitor: monitor.checkDomain(d, "scan", false).map((a) => [a.brand_name, a.alert_type, a.severity]).sort(),
  };
}
process.stdout.write(JSON.stringify(out));
"""


def run_js(corpus):
    proc = subprocess.run(
        [NODE, "-e", NODE_HARNESS, str(ROOT)],
        input=json.dumps(corpus),
        capture_output=True,
        text=True,
        check=True,
        cwd=str(ROOT),
    )
    return json.loads(proc.stdout)


def python_results(corpus):
    from src.utils.domain import parse_domain

    detector = PhishingDetector()
    monitor = BrandMonitor(dedupe_window_seconds=0)
    analyzer = DomainAnalyzer(
        DomainAnalysisConfig(), legitimate_domains=monitor.protected_domains()
    )
    out = {}
    for d in corpus:
        v = detector.analyze(d)
        p = parse_domain(d)
        out[d] = {
            "parsed": {
                "hostname": p.hostname,
                "registrable": p.registrable,
                "label": p.label,
                "suffix": p.suffix,
                "unicode_label": p.unicode_label,
                "is_idn": p.is_idn,
                "hosting_platform": p.hosting_platform,
                "valid": p.valid,
            },
            "risk_score": v.risk_score,
            "risk_level": v.risk_level,
            "is_phishing": v.is_phishing,
            "categories": v.categories,
            "matched_brands": v.matched_brands,
            "indicator_types": sorted(i["type"] for i in v.indicators),
            "analyzer": [
                [r.target_domain, sorted(r.attack_types), r.risk_level] for r in analyzer.analyze(d)
            ],
            "monitor": sorted(
                [a.brand_name, a.alert_type, a.severity]
                for a in monitor.check_domain(d, record=False)
            ),
        }
    return out


def test_engine_data_is_current():
    """demo/engine-data.js must be regenerated whenever the Python tables change."""
    proc = subprocess.run(
        [sys.executable, "scripts/export_engine_data.py", "--check"],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


@pytest.mark.skipif(NODE is None, reason="node is not installed")
class TestParity:
    @pytest.fixture(scope="class")
    def results(self):
        return python_results(CORPUS), run_js(CORPUS)

    def test_parsing(self, results):
        py, js = results
        mismatches = {
            d: (py[d]["parsed"], js[d]["parsed"])
            for d in CORPUS
            if py[d]["parsed"] != js[d]["parsed"]
        }
        assert not mismatches, json.dumps(mismatches, ensure_ascii=False, indent=1)

    def test_phishing_verdicts(self, results):
        py, js = results
        keys = (
            "risk_score",
            "risk_level",
            "is_phishing",
            "categories",
            "matched_brands",
            "indicator_types",
        )
        mismatches = {}
        for d in CORPUS:
            diff = {k: (py[d][k], js[d][k]) for k in keys if py[d][k] != js[d][k]}
            if diff:
                mismatches[d] = diff
        assert not mismatches, json.dumps(mismatches, ensure_ascii=False, indent=1)

    def test_analyzer(self, results):
        py, js = results
        mismatches = {
            d: (py[d]["analyzer"], js[d]["analyzer"])
            for d in CORPUS
            if py[d]["analyzer"] != js[d]["analyzer"]
        }
        assert not mismatches, json.dumps(mismatches, ensure_ascii=False, indent=1)

    def test_brand_monitor(self, results):
        py, js = results
        mismatches = {
            d: (py[d]["monitor"], js[d]["monitor"])
            for d in CORPUS
            if py[d]["monitor"] != js[d]["monitor"]
        }
        assert not mismatches, json.dumps(mismatches, ensure_ascii=False, indent=1)

    def test_permutations_match(self):
        analyzer = DomainAnalyzer(DomainAnalysisConfig())
        py = analyzer.generate_permutations_detailed(
            "dba.example", tlds=["com", "kw", "com.kw"], max_results=400
        )
        script = (
            'const path=require("path");require(path.join(process.argv[1],"demo","engine-data.js"));'
            'const KCW=require(path.join(process.argv[1],"demo","engine.js"));'
            "const a=new KCW.DomainAnalyzer();"
            'process.stdout.write(JSON.stringify(a.generatePermutationsDetailed("dba.example",{tlds:["com","kw","com.kw"],maxResults:400})));'
        )
        js = json.loads(
            subprocess.run(
                [NODE, "-e", script, str(ROOT)], capture_output=True, text=True, check=True
            ).stdout
        )
        assert [(p["domain"], p["technique"]) for p in py] == [
            (p["domain"], p["technique"]) for p in js
        ]


X509_HARNESS = r"""
globalThis.window = globalThis; window.KCW_APP = { esc: (s) => s, setText() {}, db: {}, settings: {}, engine() {}, saveSetting() {} };
window.addEventListener = () => {}; globalThis.document = { getElementById: () => null };
const path = require("path");
require(path.join(process.argv[1], "demo", "engine-data.js"));
require(path.join(process.argv[1], "demo", "engine.js"));
require(path.join(process.argv[1], "demo", "discovery.js"));
const leaves = JSON.parse(require("fs").readFileSync(0, "utf8"));
const pick = (p) => ({ all_domains: p.all_domains, issuer: p.issuer, entry_type: p.entry_type, not_before: p.not_before, serial: p.serial_number });
const out = leaves.map((item) => { try { if (item.tile) { const u8 = Uint8Array.from(Buffer.from(item.tile, "base64")); return { tile: window.KCW_X509.parseDataTile(u8).map(pick), path: window.KCW_X509.tilePath(item.index) }; } return pick(window.KCW_X509.parseLeafInput(item)); } catch (e) { return { error: e.message }; } });
process.stdout.write(JSON.stringify(out), () => process.exit(0));
"""


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_browser_x509_parser_matches_python():
    """demo/discovery.js must extract the same certificate fields as src/utils/x509.py."""
    from src.utils import x509
    from tests.test_ct_tailer import certificate, leaf_input, tbs

    leaves = [
        leaf_input(
            certificate("login.dba-secure.xyz", ["login.dba-secure.xyz", "www.dba-secure.xyz"]), 0
        ),
        leaf_input(tbs("dbb-verify.top", ["dbb-verify.top"], poison=True), 1),
        leaf_input(
            certificate("host.kuwait-example.com", [f"h{i}.kuwait-example.com" for i in range(40)]),
            0,
        ),
        leaf_input(
            certificate("xn--mgbaa0aog6m.com", ["xn--mgbaa0aog6m.com"], issuer_org="ZeroSSL"), 0
        ),
    ]
    from tests.test_ct_tailer import tile_leaf

    tile = tile_leaf(certificate("a.kuwait-example.com", ["a.kuwait-example.com"]), 0) + tile_leaf(
        tbs("b.kuwait-example.com", ["b.kuwait-example.com"], poison=True), 1
    )
    payload = leaves + [{"tile": base64.b64encode(tile).decode(), "index": 1234567}]
    js = json.loads(
        subprocess.run(
            [NODE, "-e", X509_HARNESS, str(ROOT)],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            check=True,
            cwd=str(ROOT),
        ).stdout
    )
    tile_js = js.pop()
    assert tile_js["path"] == x509.tile_path(1234567) == "x001/x234/567"
    assert [t["all_domains"] for t in tile_js["tile"]] == [
        p["all_domains"] for p in x509.parse_data_tile(tile)
    ]
    assert [t["entry_type"] for t in tile_js["tile"]] == ["x509", "precert"]
    for b64, got in zip(leaves, js):
        want = x509.parse_leaf_input(b64)
        assert got == {
            "all_domains": want["all_domains"],
            "issuer": want["issuer"],
            "entry_type": want["entry_type"],
            "not_before": want["not_before"].replace("+00:00", ".000Z"),
            "serial": want["serial_number"],
        }


TECHNIQUES_HARNESS = r"""
const path = require("path");
require(path.join(process.argv[1], "demo", "engine-data.js"));
const KCW = require(path.join(process.argv[1], "demo", "engine.js"));
const pairs = JSON.parse(require("fs").readFileSync(0, "utf8"));
const out = pairs.map(([label, brand]) => {
  const info = KCW.detectTechniques(label, brand);
  return [info.techniques, info.distance, info.weak];
});
process.stdout.write(JSON.stringify(out));
"""


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_short_brand_with_a_digit_agrees_in_both_engines():
    from src.core.domain_analyzer import detect_techniques

    pairs = [
        ["3ll", "3li"],
        ["3ll-login", "3li"],
        ["31i", "3li"],
        ["q8pau", "q8pay"],
        ["abc", "3li"],
    ]
    proc = subprocess.run(
        [NODE, "-e", TECHNIQUES_HARNESS, str(ROOT)],
        input=json.dumps(pairs),
        capture_output=True,
        text=True,
        check=True,
        cwd=str(ROOT),
    )
    want = [detect_techniques(label, brand) for label, brand in pairs]
    assert json.loads(proc.stdout) == [[i["techniques"], i["distance"], i["weak"]] for i in want]


FEED_HARNESS = r"""
globalThis.window = globalThis; window.KCW_APP = { esc: (s) => s, many: (n) => n, setText() {}, db: {}, settings: {}, engine() {}, saveSetting() {} };
window.addEventListener = () => {}; globalThis.document = { getElementById: () => null };
globalThis.location = { protocol: "file:" };
const path = require("path");
for (const name of ["engine-data.js", "engine.js", "discovery.js"]) require(path.join(process.argv[1], "demo", name));
const files = JSON.parse(require("fs").readFileSync(0, "utf8")), asked = [], given = [];
globalThis.fetch = async (url) => {
  asked.push(url);
  const body = files[url], ok = body !== undefined;
  return { ok, status: ok ? 200 : 404, json: async () => body, text: async () => body, arrayBuffer: async () => Uint8Array.from(Buffer.from(body, "base64")).buffer };
};
const feed = { running: true, keywords: [], setState() {}, startRate() {}, async handle(m) { given.push(m); } };
(async () => {
  await window.KCW_CT.start(feed);
  await new Promise((r) => setTimeout(r, 500));
  const before = asked.slice(), issuer = (await given[7].certificate()).issuer;
  const last = asked[asked.length - 1], ct = window.KCW_CT, coverage = [ct.coverage()];
  Object.assign(ct.logs[0], { status: "rate-limited", tree_size: ct.logs[0].cursor + ct.stats.entries }); // it refuses, with as much waiting as was read
  coverage.push(ct.coverage());
  const out = { before, last, coverage, issuer, given: given.map((m) => m.data.leaf_cert.all_domains), logs: window.KCW_CT.logs.map((l) => l.name), known: window.KCW_X509.knownLogs(Date.UTC(2026, 11, 23)).map((l) => l.url) };
  process.stdout.write(JSON.stringify(out), () => process.exit(0));
})();
"""


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_console_reads_the_files_of_names():
    """Names come from the light files, each once, and a certificate is opened only when asked for."""
    from datetime import datetime, timedelta, timezone

    from tests.test_ct_tailer import certificate, tile_leaf

    now = datetime.now(timezone.utc)
    span = {
        "start_inclusive": (now - timedelta(days=9)).isoformat(),
        "end_exclusive": (now + timedelta(days=99)).isoformat(),
    }
    hosts = [f"h{i}.kuwait-example.com" for i in range(256)]
    lines = [{"Timestamp": 1, "Subject": {"CommonName": h}, "DNS": [h, "WWW." + h]} for h in hosts]
    names = "\n".join(json.dumps(line) for line in lines) + "\n"
    data = base64.b64encode(b"".join(tile_leaf(certificate(h, [h]), 0) for h in hosts)).decode()
    files, tiled = {}, []
    for name in (
        "Tuscolo2030h1",
        "Gouda2030h1",
        "Trastevere2030h1",
        "Statue2030h1",
        "Another2030h1",
    ):
        url = f"https://{name.lower()}.example/"
        tiled.append(
            {
                "description": name,
                "monitoring_url": url,
                "state": {"usable": {}},
                "temporal_interval": span,
            }
        )
        files[url + "checkpoint"] = "origin\n515\nhash\n"
        files[url + "tile/data/001"] = data
        if not name.startswith(("Tuscolo", "Statue")):  # a log without files of names is not read
            files[url + "tile/names/001"] = names
    who = ("Geomys", "IPng Networks", "Geomys", "Sectigo", "Somebody")
    operators = [{"name": name, "tiled_logs": [log]} for name, log in zip(who, tiled)]
    files["https://www.gstatic.com/ct/log_list/v3/log_list.json"] = {"operators": operators}

    out = json.loads(
        subprocess.run(
            [NODE, "-e", FEED_HARNESS, str(ROOT)],
            input=json.dumps(files),
            capture_output=True,
            text=True,
            check=True,
            cwd=str(ROOT),
        ).stdout
    )
    assert out["logs"] == [
        "IPng Networks Gouda2030h1",
        "Geomys Trastevere2030h1",
    ]  # two are enough, so the last in the list is not asked
    assert out["given"] == [
        [h, "www." + h] for h in hosts
    ]  # both logs hold them, and each comes once
    assert out["coverage"] == [100, 50]
    assert not [u for u in out["before"] if "/tile/data/" in u]
    assert out["last"].endswith("/tile/data/001") and out["issuer"]["O"] == "Let's Encrypt"
    assert "https://tuscolo2026h2.skylight.geomys.org/" in out["known"] and len(out["known"]) == 12
