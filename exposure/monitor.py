#!/usr/bin/env python3
"""Exposure monitor. Passive public sources only.

  python3 monitor.py --domain example.com   one domain, no list needed
  python3 monitor.py                    every organisation in your list
  python3 monitor.py --org org-a org-b   chosen ones
  python3 monitor.py --skip github      leave a source out

For research and defence. Use it only for a domain you own or have permission to check. You run
it at your own responsibility: see DISCLAIMER.md.

Needs Python 3.10+, nothing to install. For more than one organisation, list them in
organisations.json. Set GITHUB_TOKEN for the GitHub check.
It never connects to an organisation's systems or to a suspicious site: it asks third
parties what they have already recorded. It never saves a password or a key.
"""

import argparse
import concurrent.futures as cf
import datetime as dt
import hashlib
import html
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
NOW = dt.datetime.now(dt.timezone.utc)
UA = "exposure-monitor/1.0"
Q = urllib.parse.quote
TLDS = "com net org online live top shop click app site info xyz store vip cc co me".split()
WORDS = "kw kuwait online login bank app pay secure verify update card support".split()
PARKED = re.compile(
    r"sedo|parking|bodis|afternic|dan\.com|above\.com|hugedomains|undeveloped|namebright|atom\.com",
    re.I,
)
TESTY = re.compile(
    r"(^|[.-])(test|uat|dev|stg|staging|sit|preprod|demo|sandbox)\d*([.-]|$)|test\.", re.I
)
PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    445: "SMB",
    1433: "SQL Server",
    1521: "Oracle",
    3306: "MySQL",
    3389: "Remote Desktop",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    9200: "Elasticsearch",
    27017: "MongoDB",
}
SECRET = re.compile(
    r"(pass(word|wd)?|secret|api[_-]?key|token|pwd)[\"']?\s*[:=]\s*[\"']?[^\s\"'<>{}$]{4,}", re.I
)
CODE_EXT = re.compile(
    r"\.(env|ya?ml|json|properties|xml|config|conf|ini|js|ts|tsx|py|java|kt|cs|php|ps1|sh|sql|postman_collection)$|(^|/)\.env",
    re.I,
)
LISTS = re.compile(
    r"domain|blocklist|blacklist|phish|password.?(rule|manager)|wordlist|tranco|majestic|alexa|top-?1m|public.?suffix|hosts|swift|iban|bin.?list|exclusion|autofill|disposable",
    re.I,
)


def get(url, headers=None, body=None, timeout=45, tries=3):
    for n in range(tries):
        try:
            req = urllib.request.Request(
                url, data=body, headers={"User-Agent": UA, **(headers or {})}
            )
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return None
            if e.code not in (403, 429, 500, 502, 503, 504) or n == tries - 1:
                raise RuntimeError(f"HTTP {e.code}")
            time.sleep(min(int(e.headers.get("Retry-After") or 0) or 5 * (n + 1), 60))
        except (OSError, TimeoutError) as e:
            if n == tries - 1:
                raise RuntimeError(type(e).__name__)
            time.sleep(3 * (n + 1))


def js(url, **k):
    t = get(url, **k)
    return json.loads(t) if t else None


def pmap(fn, items, workers=20):
    """Results in order; a failed item becomes the exception, so it is counted, not hidden."""

    def one(x):
        try:
            return fn(x)
        except Exception as e:
            return e

    with cf.ThreadPoolExecutor(workers) as ex:
        return list(ex.map(one, items))


def dns(name, typ):
    d = js(f"https://dns.google/resolve?name={Q(name)}&type={typ}", timeout=15)
    num = {"A": 1, "NS": 2, "TXT": 16}[typ]
    return [a["data"].strip('"').rstrip(".") for a in d.get("Answer", []) if a["type"] == num]


def days_since(s):
    return (NOW - dt.datetime.fromisoformat(s[:10]).replace(tzinfo=dt.timezone.utc)).days


class Run:
    def __init__(self):
        self.findings, self.sources = {}, []

    def add(self, org, source, sev, title, detail, action, query, links, key=None):
        fid = hashlib.sha1(f"{org['id']}|{source}|{key or title}".encode()).hexdigest()[:12]
        self.findings[fid] = dict(
            id=fid,
            org=org["id"],
            source=source,
            sev=sev,
            title=title,
            detail=detail,
            action=action,
            query=query,
            links=links,
            checked=dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
        )


# ---- checks. Each returns (items checked, items that failed) -----------------


def email(run, org):
    bad = 0
    for d in org["domains"]:
        try:
            spf = [t for t in dns(d, "TXT") if t.lower().startswith("v=spf1")]
            dm = [t for t in dns("_dmarc." + d, "TXT") if t.lower().startswith("v=dmarc1")]
        except Exception:
            bad += 1
            continue
        pol = re.search(r"\bp=(\w+)", dm[0]) if dm else None
        gaps = ([] if spf else ["no SPF record"]) + (
            ["no DMARC record"]
            if not dm
            else ["DMARC only monitors (p=none)"] if pol and pol[1].lower() == "none" else []
        )
        if gaps:
            run.add(
                org,
                "email",
                "high" if not dm else "review",
                f"{d}: {' and '.join(gaps)}",
                "Receiving mail servers are not told to reject mail that fakes this domain.",
                "Publish the missing record, then move DMARC to quarantine and reject.",
                f"TXT records of {d} and _dmarc.{d}",
                [
                    ["DMARC record", f"https://dns.google/query?name=_dmarc.{d}&type=TXT"],
                    ["SPF record", f"https://dns.google/query?name={d}&type=TXT"],
                ],
                key=d,
            )
    return len(org["domains"]), bad


def stolen(run, org):
    bad = 0
    for d in org["domains"]:
        api = f"https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain={d}"
        try:
            r = js(api) or {}
        except Exception:
            bad += 1
            continue
        emp, usr = r.get("employees") or 0, r.get("users") or 0
        last = (r.get("last_employee_compromised") or "")[:10]
        ulast = (r.get("last_user_compromised") or "")[:10]
        hosts = sorted(
            {
                urllib.parse.urlsplit(u["url"]).hostname or ""
                for u in (r.get("data") or {}).get("employees_urls", [])
                if "•" not in u["url"] and "*" not in u["url"]
            }
            - {""}
        )[:5]
        links = [["Hudson Rock record", api]]
        if emp:
            recent = last and days_since(last) <= 180
            run.add(
                org,
                "stolen",
                "high" if recent else "review",
                f"{d}: {emp} infected devices tagged as staff",
                f"Latest: {last or 'no date given'}."
                + (f" Login pages seen: {', '.join(hosts)}." if hosts else "")
                + " The source guesses who is staff, so corporate customers can be counted.",
                "Ask the organisation to match these in Hudson Rock, reset the accounts and end open sessions.",
                f"Domain lookup for {d}",
                links,
                key=d + "|staff",
            )
        if usr:
            run.add(
                org,
                "stolen",
                "info",
                f"{d}: {usr:,} infected customer devices",
                f"Latest: {ulast or 'no date given'}. This is malware on customers' own devices, not a breach of the organisation.",
                "Use for fraud monitoring and customer awareness.",
                f"Domain lookup for {d}",
                links,
                key=d + "|users",
            )
    return len(org["domains"]), bad


def servers(run, org):
    names, bad = set(), 0
    for d in org["domains"]:
        try:
            for c in (
                js(f"https://crt.sh/?q={Q(d)}&output=json&exclude=expired", timeout=90, tries=4)
                or []
            ):
                names |= {n.strip().lower().lstrip("*.") for n in c["name_value"].split("\n")}
        except Exception:
            bad += 1
    names = sorted(n for n in names if any(n == d or n.endswith("." + d) for d in org["domains"]))
    if bad == len(org["domains"]):
        return bad, bad
    ips = {}
    for n, r in zip(names, pmap(lambda n: dns(n, "A"), names)):
        if isinstance(r, Exception):
            bad += 1
            continue
        for ip in r:
            if not re.match(r"10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.", ip):
                ips.setdefault(ip, []).append(n)
    live = sorted({n for v in ips.values() for n in v})
    crt = [["Certificates", f"https://crt.sh/?q={org['domains'][0]}"]]
    test = [n for n in live if TESTY.search(n)]
    if test:
        run.add(
            org,
            "servers",
            "review",
            f"{len(test)} test or development names resolve publicly",
            ", ".join(test[:25]) + (f" and {len(test) - 25} more" if len(test) > 25 else ""),
            "Confirm each is needed; otherwise put it behind VPN or remove it.",
            "Names in unexpired public certificates, then a DNS lookup",
            crt,
            key="test-hosts",
        )
    hosts = list(ips)
    for ip, r in zip(
        hosts, pmap(lambda ip: js(f"https://internetdb.shodan.io/{ip}", timeout=20), hosts, 8)
    ):
        if isinstance(r, Exception):
            bad += 1
            continue
        if not r:
            continue
        on = ", ".join(ips[ip][:4])
        kev = sorted(set(r.get("vulns", [])) & KEV)
        risky = [f"{p} ({PORTS[p]})" for p in r.get("ports", []) if p in PORTS]
        links = [
            ["Shodan InternetDB", f"https://internetdb.shodan.io/{ip}"],
            ["Shodan host page", f"https://www.shodan.io/host/{ip}"],
        ]
        if kev:
            run.add(
                org,
                "servers",
                "high",
                f"{on}: {len(kev)} flaw{'s' * (len(kev) > 1)} known to be exploited",
                f"{', '.join(kev[:8])} at {ip}. Shodan infers this from the version it saw, so a patched server can still be listed.",
                "Ask the organisation to confirm the patch level, then review logs if it was late.",
                f"IP {ip} in Shodan, matched with CISA's exploited list",
                links
                + [
                    [
                        kev[0] + " at CISA",
                        f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={kev[0]}",
                    ]
                ],
                key=ip + "|kev",
            )
        # an address with everything open is a shield in front of the site, not a server
        if risky and len(risky) < 5:
            run.add(
                org,
                "servers",
                "review",
                f"{on}: {', '.join(risky)} open to the internet",
                f"Recorded by Shodan at {ip}. The address may belong to a hosting provider.",
                "Confirm it is intended and limit it to known addresses.",
                f"IP {ip} in Shodan",
                links,
                key=ip + "|ports",
            )
    return len(names) + len(hosts), bad


def status(d):
    """What the two public blocklists say, without visiting the site."""
    g = json.loads(
        get(
            f"https://transparencyreport.google.com/transparencyreport/api/v3/safebrowsing/status?site={Q(d)}"
        ).split("\n", 1)[1]
    )[0][1]
    c = js(
        f"https://security.cloudflare-dns.com/dns-query?name={Q(d)}&type=A",
        headers={"accept": "application/dns-json"},
    )
    return g == 2, any(a.get("data") == "0.0.0.0" for a in c.get("Answer", []))


def registered(d):
    try:
        ev = {
            e["eventAction"]: e["eventDate"]
            for e in (js(f"https://rdap.org/domain/{d}", timeout=20, tries=2) or {}).get(
                "events", []
            )
        }
        return ev.get("registration", "")[:10]
    except Exception:
        return ""


def site_links(d):
    return [
        ["Google status", f"https://transparencyreport.google.com/safe-browsing/search?url={d}"],
        ["urlscan", f"https://urlscan.io/search/#domain%3A{d}"],
        ["Registration", f"https://lookup.icann.org/en/lookup?name={d}"],
    ]


def describe(d):
    reg = registered(d)
    try:
        g, c = status(d)
        flag = " and ".join(n for n, x in (("Google", g), ("Cloudflare", c)) if x)
        flag = f"Flagged by {flag}." if flag else "Not flagged by Google or Cloudflare."
    except Exception:
        flag = "Blocklist status could not be read."
    return reg, flag


def candidates(org):
    out = set()
    for b in org["brands"]:
        stems = (
            {b + w for w in WORDS}
            | {b + "-" + w for w in WORDS}
            | {w + "-" + b for w in ("my", "secure", "login", "kuwait")}
        )
        if len(b) > 4:  # short names have too many unrelated owners
            stems |= (
                {b}
                | {b[:i] + b[i + 1 :] for i in range(1, len(b))}
                | {b[:i] + b[i] + b[i:] for i in range(len(b))}
            )
        out |= {f"{s}.{t}" for s in stems for t in TLDS}
    return sorted(out - set(org["domains"]) - set(org["own"]))


def lookalikes(run, org):
    names = candidates(org)
    res = pmap(lambda n: dns(n, "A"), names, 32)
    bad = sum(isinstance(r, Exception) for r in res)
    live = [n for n, r in zip(names, res) if r and not isinstance(r, Exception)]
    ns = dict(zip(live, pmap(lambda n: dns(n, "NS"), live)))
    own = set()
    for d in org["domains"]:
        try:
            own |= set(dns(d, "NS"))
        except Exception:
            pass
    generic = re.compile(r"cloudflare|awsdns|azure-dns|googledomains|domaincontrol", re.I)
    own = {n for n in own if not generic.search(n)}
    keep = [
        n
        for n in live
        if isinstance(ns[n], Exception) or not (PARKED.search(" ".join(ns[n])) or own & set(ns[n]))
    ]
    for n, r in zip(keep, pmap(describe, keep, 6)):
        if isinstance(r, Exception):
            bad += 1
            continue
        reg, flag = r
        age = days_since(reg) if reg else None
        if age is not None and age > 730 and flag.startswith("Not"):
            continue
        sev = "high" if (age is not None and age <= 90) or flag.startswith("Flagged") else "review"
        run.add(
            org,
            "lookalikes",
            sev,
            n,
            f"Registered {reg or 'on an unknown date'}. {flag} The name alone does not prove fraud.",
            "Check the urlscan picture; if it copies the organisation, ask the registrar to take it down.",
            "Generated look-alike names, kept if they resolve in DNS",
            site_links(n),
        )
    return len(names), bad


def watch(run, orgs, shared, cfg):
    byid = {b["id"]: b for b in orgs + [shared]}
    todo = [
        (d, byid[cfg["watch_org"].get(d, "all")])
        for d in cfg["watch"]
        if cfg["watch_org"].get(d, "all") in byid
    ]

    def one(x):
        return dns(x[0], "A"), describe(x[0])

    bad = 0
    for (d, org), r in zip(todo, pmap(one, todo, 6)):
        if isinstance(r, Exception):
            bad += 1
            continue
        up, (reg, flag) = bool(r[0]), r[1]
        run.add(
            org,
            "watchlist",
            (
                "info"
                if not up
                else (
                    "review"
                    if d in cfg["watch_unsure"]
                    else "urgent" if flag.startswith("Not") else "high"
                )
            ),
            f"{d} {'still resolves' if up else 'no longer resolves'}",
            (
                "Ownership is not settled; it may be legitimate. "
                if d in cfg["watch_unsure"]
                else "Recorded as fraudulent in an earlier manual check. "
            )
            + f"Registered {reg or 'on an unknown date'}. {flag}",
            (
                "Report it to the registrar and to Google Safe Browsing."
                if up
                else "Keep on the watchlist; it can return."
            ),
            f"DNS and blocklist status of {d}",
            site_links(d),
            key=d,
        )
    return len(todo), bad


def urlscan(run, org):
    bad, seen = 0, set()
    official = org["domains"] + org["own"]
    for t in org["titles"]:
        q = f'page.title:"{t}"'
        try:
            res = js(f"https://urlscan.io/api/v1/search/?q={Q(q)}&size=100")["results"]
        except Exception:
            bad += 1
            continue
        time.sleep(1)
        for r in res:
            p = r["page"]
            d = (p.get("domain") or "").lower()
            apex = p.get("apexDomain") or d
            if not d or apex in seen or any(d == o or d.endswith("." + o) for o in official):
                continue
            seen.add(apex)
            age = p.get("apexDomainAgeDays")
            fresh = age is not None and age <= 180
            run.add(
                org,
                "urlscan",
                "high" if fresh else "info" if (age or 0) > 730 else "review",
                f"{d} shows the organisation's name in its title",
                f"Title: {p.get('title', '')[:120]}. Scanned {r['task']['time'][:10]}."
                + (f" The domain was {age} days old at the scan." if age is not None else "")
                + " News, directory and partner pages also match.",
                "Open the saved picture; if it copies the organisation, start a takedown.",
                q,
                [["Saved scan", f"https://urlscan.io/result/{r['_id']}/"], *site_links(d)[:1]],
                key=apex,
            )
    return len(org["titles"]), bad


def github(run, org):
    bad = 0
    tok = os.environ.get("GITHUB_TOKEN")
    h = {
        "Accept": "application/vnd.github.text-match+json",
        **({"Authorization": "Bearer " + tok} if tok else {}),
    }
    for d in org["domains"]:
        q = f'"{d}" password'
        try:
            res = js(f"https://api.github.com/search/code?q={Q(q)}&per_page=100", headers=h)[
                "items"
            ]
        except Exception as e:
            if "401" in str(e):
                raise RuntimeError("needs GITHUB_TOKEN")
            bad += 1
            continue
        finally:
            time.sleep(7)  # GitHub allows about ten code searches a minute
        repos = {}
        for it in res:
            repo = it["repository"]["full_name"]
            if not CODE_EXT.search(it["path"]) or LISTS.search(repo + "/" + it["path"]):
                continue
            # the domain must stand alone: notexample.com is not example.com
            hit = [
                m["fragment"]
                for m in it.get("text_matches", [])
                if re.search(r"(?<![\w-])" + re.escape(d), m["fragment"], re.I)
                and (
                    SECRET.search(m["fragment"])
                    or re.search(r"(?!www\.)[\w-]+[.@]" + re.escape(d), m["fragment"], re.I)
                )
            ]
            if hit:
                repos.setdefault(repo, []).append(
                    (any(SECRET.search(f) for f in hit), it["path"], it["html_url"])
                )
        for repo, fs in sorted(repos.items(), key=lambda x: -any(f[0] for f in x[1]))[:25]:
            fs.sort(reverse=True)
            sec = fs[0][0] and not re.search(
                r"(^|[/._-])(tests?|specs?|mocks?|examples?)([/._-]|$)", fs[0][1], re.I
            )
            run.add(
                org,
                "github",
                "high" if sec else "review",
                f"{repo}: {'a possible password beside ' + d if sec else d + ' address or server in code'}",
                f"{len(fs)} matching file{'s' * (len(fs) > 1)}: {', '.join(f[1] for f in fs[:3])}. Test values and public sample code also match. No value was saved or tried.",
                "Ask the organisation whether the repository is theirs or a vendor's, then remove it and change the secret.",
                q,
                [
                    ["Open the file", fs[0][2]],
                    ["Same search", f"https://github.com/search?q={Q(q)}&type=code"],
                ],
                key=f"{repo}|{d}",
            )
    return len(org["domains"]), bad


def postman(run, org):
    bad, terms = 0, org["domains"] + ([org["short"]] if org["id"] != "all" else [])
    for t in terms:
        body = json.dumps(
            {
                "service": "search",
                "method": "POST",
                "path": "/search-all",
                "body": {
                    "queryIndices": ["collaboration.workspace", "runtime.collection"],
                    "queryText": t,
                    "size": 20,
                    "from": 0,
                    "domain": "public",
                },
            }
        ).encode()
        try:
            data = js(
                "https://www.postman.com/_api/ws/proxy",
                headers={"Content-Type": "application/json"},
                body=body,
            )["data"]
        except Exception:
            bad += 1
            continue
        for kind, items in data.items():
            if kind not in ("workspace", "collection"):
                continue
            for x in items:
                o = {
                    k: html.unescape(v) if isinstance(v, str) else v
                    for k, v in x["document"].items()
                }
                text = f"{o.get('name', '')} {o.get('description', '')} {o.get('summary', '')}"
                if not re.search(r"(?<![a-z0-9])" + re.escape(t) + r"(?![a-z0-9])", text, re.I):
                    continue
                ws = o.get("slug") or next((w.get("slug") for w in o.get("workspaces", [])), "")
                base = f"https://www.postman.com/{o.get('publisherHandle')}/{ws}"
                url = f"{base}/overview" if kind == "workspace" else f"{base}/collection/{o['id']}"
                run.add(
                    org,
                    "postman",
                    "review",
                    f"Public {kind}: {o['name'][:80]}",
                    f"By {o.get('publisherName') or 'unknown'}, updated {(o.get('updatedAt') or 'unknown')[:10]}. Short names can match unrelated work.",
                    "Ask the organisation if it or a vendor made this; if so make it private and change any keys in it.",
                    f"Postman public search: {t}",
                    [
                        ["Open in Postman", url],
                        [
                            "Same search",
                            f"https://www.postman.com/search?q={Q(t)}&scope=public&type=all",
                        ],
                    ],
                    key=o["id"],
                )
    return len(terms), bad


def ransom(run, orgs):
    vs = js("https://api.ransomware.live/v2/countryvictims/KW")
    for b in orgs:
        keys = b["domains"] + [b["name"]]
        for v in vs:
            if any(
                k.lower() in (v["post_title"] + " " + (v.get("website") or "")).lower()
                for k in keys
            ):
                run.add(
                    b,
                    "ransom",
                    "urgent",
                    f"{v['group_name']} claims {v['post_title']}",
                    f"Listed {v['discovered'][:10]}. This is the attacker's claim, not a confirmed breach.",
                    "Call the organisation's security head before anything is shared.",
                    "Victims listed for Kuwait",
                    [["Kuwait victims", "https://www.ransomware.live/map/KW"]],
                )
    return len(vs), 0


# ---- run --------------------------------------------------------------------

SOURCES = {  # id: (shown name, tool behind it)
    "ransom": ("Ransomware claims", "ransomware.live"),
    "watchlist": ("Known fake sites", "DNS, Google Safe Browsing, Cloudflare"),
    "email": ("Email spoofing", "Google Public DNS"),
    "stolen": ("Stolen logins", "Hudson Rock"),
    "urlscan": ("Pages using the name", "urlscan.io"),
    "postman": ("Postman", "Postman public search"),
    "lookalikes": ("Look-alike domains", "Google Public DNS, RDAP"),
    "servers": ("Servers", "crt.sh, Shodan InternetDB, CISA KEV"),
    "github": ("GitHub", "GitHub code search"),
}
PER_ORG = dict(
    email=email,
    stolen=stolen,
    urlscan=urlscan,
    postman=postman,
    lookalikes=lookalikes,
    servers=servers,
    github=github,
)
KEV = set()


def summary(data):
    """Short Markdown version, readable on a phone."""

    def md(t):
        return re.sub(r"([\\`*_\[\]<>|#@])", r"\\\1", t)

    short, src = {b["id"]: b["short"] for b in data["orgs"]}, {s["id"]: s for s in data["sources"]}
    fs = data["findings"]
    top = [f for f in fs if f["sev"] in ("urgent", "high")]
    out = [f"# {len(top)} urgent or high findings, {len(fs)} in all", ""]
    for f in top[:80]:
        links = ", ".join(f"[{n}]({u})" for n, u in f["links"])
        out.append(
            f"- **{f['sev'].title()}, {short[f['org']]}{', new' if f['new'] else ''}:** {md(f['title'])}. {md(f['detail'])} Found with {src[f['source']]['tool']}: {links}"
        )
    out += ["", "## Sources", ""] + [
        f"- {s['name']} ({s['tool']}): {s['checked']} lookups, {s['failed']} failed{'. ' + md('; '.join(s['notes'])) if s['notes'] else ''}"
        for s in data["sources"]
    ]
    return "\n".join(out) + "\n"


def single(name):
    """The settings for one domain, for a run without a list."""
    org = dict(id=name, name=name, short=name, domains=[name], titles=[], own=[])
    org["brands"] = [name.split(".")[0]]
    none = dict(id="all", name="", short="", domains=[], brands=[], titles=[], own=[])
    return dict(organisations=[org], shared=none, watch=[], watch_unsure=[], watch_org={})


def main(argv=None):
    a = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    a.add_argument("--domain", help="check this domain without a list")
    a.add_argument("--org", nargs="+", metavar="ID")
    a.add_argument("--skip", nargs="+", default=[], choices=list(SOURCES))
    a.add_argument("--only", nargs="+", choices=list(SOURCES))
    a.add_argument("--list", type=Path, default=HERE / "organisations.json")
    a.add_argument("--out", type=Path)
    o = a.parse_args(argv)
    if o.domain:
        name = o.domain.lower().removeprefix("www.")
        if not re.fullmatch(r"([a-z0-9_-]+\.)+[a-z][a-z0-9-]+", name):
            a.error(f"{o.domain} is not a domain. Write it like example.com.")
        if o.org:
            a.error("use --domain or --org, not both")
        print(
            f"Checking {name}. Only for a domain you own or have permission to check.",
            file=sys.stderr,
        )
        o.out = o.out or HERE / "results" / name
        if not os.environ.get("GITHUB_TOKEN"):
            o.skip = [*o.skip, "github"]
        cfg = single(name)
    elif not o.list.exists():
        a.error(
            f"{o.list} not found. Use --domain example.com, or copy organisations.example.json to organisations.json and list your organisations."
        )
    else:
        cfg = json.loads(o.list.read_text("utf-8"))
    o.out = o.out or HERE / "results"
    shared = cfg["shared"]
    allb = cfg["organisations"] + ([] if o.domain else [shared])
    if o.org and (wrong := set(o.org) - {b["id"] for b in allb}):
        a.error(f"unknown organisation {', '.join(wrong)}. Use: {', '.join(b['id'] for b in allb)}")
    orgs = [b for b in allb if not o.org or b["id"] in o.org]
    if o.domain:  # these need the names and sites of a list
        o.skip = [*o.skip, "watchlist", "urlscan"]
    srcs = [s for s in SOURCES if s not in o.skip and (not o.only or s in o.only)]
    run = Run()
    if "servers" in srcs:
        KEV.update(
            v["cveID"]
            for v in js(
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
            )["vulnerabilities"]
        )
    for s in srcs:
        t, n, bad, notes = time.time(), 0, 0, []
        jobs = [(None, None)] if s in ("ransom", "watchlist") else [(PER_ORG[s], b) for b in orgs]
        for fn, b in jobs:
            try:
                x, y = (
                    ransom(run, [b for b in orgs if b is not shared])
                    if s == "ransom"
                    else (
                        watch(run, cfg["organisations"], shared, cfg)
                        if s == "watchlist"
                        else fn(run, b)
                    )
                )
                n, bad = n + x, bad + y
                if y:
                    notes.append(f"{b['short'] if b else 'list'}: {y} of {x} lookups failed")
            except Exception as e:
                bad += 1
                notes.append(f"{b['short'] if b else 'source'}: {e}")
                if "GITHUB_TOKEN" in str(e):
                    break
        found = sum(f["source"] == s for f in run.findings.values())
        run.sources.append(
            dict(id=s, name=SOURCES[s][0], tool=SOURCES[s][1], checked=n, failed=bad, notes=notes)
        )
        print(
            f"{SOURCES[s][0]:22} {found:4} findings, {n} lookups, {bad} failed, {time.time() - t:.0f}s",
            *notes,
            sep="\n    ",
            file=sys.stderr,
        )
    ids = {b["id"] for b in orgs}
    fs = [f for f in run.findings.values() if f["org"] in ids]
    o.out.mkdir(parents=True, exist_ok=True)
    st = o.out / "seen.json"
    seen = json.loads(st.read_text()) if st.exists() else {}
    first = not seen
    today = NOW.date().isoformat()
    for f in fs:
        f["new"] = not first and f["id"] not in seen
        f["first"] = seen.setdefault(f["id"], today)
    st.write_text(json.dumps(seen, indent=0))
    order = ["urgent", "high", "review", "info"]
    fs.sort(key=lambda f: (order.index(f["sev"]), not f["new"], f["org"], f["title"]))
    data = dict(
        run=NOW.isoformat(timespec="seconds"),
        orgs=[{k: b[k] for k in ("id", "name", "short", "domains")} for b in orgs],
        sources=run.sources,
        findings=fs,
    )
    (o.out / "findings.json").write_text(json.dumps(data, ensure_ascii=False, indent=1), "utf-8")
    safe = (
        json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        .replace("<", "\\u003c")
        .replace('{"id":', '\n{"id":')
    )
    page = (HERE / "template.html").read_text("utf-8").replace("/*DATA*/null", safe)
    (o.out / "report.html").write_text(page, "utf-8")
    (o.out / "summary.md").write_text(summary(data), "utf-8")
    print(f"{len(fs)} findings. Open {o.out / 'report.html'}", file=sys.stderr)


if __name__ == "__main__":
    main()
