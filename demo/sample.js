/*
 * The fixed example of the public website.
 *
 * On kwtcyberwatch.3li.info the console explains the tool and looks nothing up: the feed and every DNS, crt.sh, RDAP
 * and URLhaus answer come from this file, and the names in it are fictional. A copy that you run yourself asks the real
 * sources. Add ?example to the address of your copy to see what the website shows.
 */
(function () {
  "use strict";
  if (location.hostname !== "kwtcyberwatch.3li.info" && !/[?&]example\b/.test(location.search)) return;

  const DAY = 864e5, day = (n) => new Date(Date.now() - n * DAY).toISOString().slice(0, 19) + "Z";
  // name: [address, days since registration, name servers, mail server, addresses on URLhaus, other names on its certificates]
  const NAMES = {
    "dba.example": ["192.0.2.10", 5200, "ns.dba.example", "mail.dba.example", 0, ["www.dba.example", "login.dba.example"]],
    "login.dba.example": ["192.0.2.11", 5200, "ns.dba.example", "", 0, []],
    "dba-secure-login.xyz": ["198.51.100.23", 6, "ns.cheaphost.example", "", 2, ["www.dba-secure-login.xyz"]],
    "dbb-verify.top": ["198.51.100.24", 11, "ns.cheaphost.example", "", 1, []],
    "dta-rewards.club": ["198.51.100.40", 19, "ns.cheaphost.example", "", 0, ["www.dta-rewards.club"]],
    "democardswitchpay.info": ["203.0.113.8", 3, "ns.otherhost.example", "mail.democardswitchpay.info", 0, []],
    "dba-online.example": ["198.51.100.25", 9, "ns.cheaphost.example", "", 1, []],
    "update-dba.example": ["198.51.100.26", 14, "ns.cheaphost.example", "", 0, []],
    "dbaotp.example": ["203.0.113.9", 4, "ns.otherhost.example", "", 0, []],
    "dbaq.example": ["203.0.113.77", 2100, "ns.otherhost.example", "mail.dbaq.example", 0, []],
  };
  const TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28 };
  const has = (name) => Object.prototype.hasOwnProperty.call(NAMES, name);
  const NOTE = `This site shows a fixed example and looks nothing up. Try ${["dba-secure-login.xyz", "dbb-verify.top", "dba.example"].join(", ")}, or run your own copy to look up other names.`;
  const need = (name) => { if (!has(name)) { const e = new Error(NOTE); e.example = true; throw e; } return NAMES[name]; };

  window.KCW_EXAMPLE = {
    NOTE, has, names: Object.keys(NAMES),
    dns(name, type) {
      const [ip, , ns, mx] = need(name);
      const data = { A: ip, NS: ns + ".", SOA: `${ns}. admin.${ns}. 1 7200 3600 1209600 3600`, MX: mx && `10 ${mx}.`, TXT: mx && "v=spf1 mx -all" }[type];
      return { status: 0, answers: data ? [{ type: TYPES[type], data, ttl: 3600 }] : [] };
    },
    // no name that ends in .example can be registered, so the other ones have no record
    resolves(name) { return has(name) ? { resolves: true, ips: [NAMES[name][0]] } : { resolves: name.endsWith(".example") ? false : null, ips: [] }; },
    certificates(query) {
      const name = query.replace(/^%\./, ""), [, age, , , , others] = need(name);
      return [Math.min(age, 70), Math.min(age, 5)].filter((n, i, all) => all.indexOf(n) === i).map((n, i) => ({
        id: 1000 + i, common_name: name, name_value: [name, ...others].join("\n"), issuer_name: "C=XX, O=Example CA, CN=Example CA 1",
        entry_timestamp: day(n).slice(0, 19), not_before: day(n).slice(0, 19), not_after: day(n - 90).slice(0, 19),
      }));
    },
    registration(name) {
      const [, age, ns] = need(name);
      return {
        objectClassName: "domain", ldhName: name, status: ["active"], nameservers: [{ ldhName: ns }], secureDNS: { delegationSigned: false },
        events: [{ eventAction: "registration", eventDate: day(age) }, { eventAction: "expiration", eventDate: day(age % 365 - 365) }],
        entities: [{ roles: ["registrar"], vcardArray: ["vcard", [["fn", {}, "text", "Example Registrar"]]], entities: [{ roles: ["abuse"], vcardArray: ["vcard", [["email", {}, "text", "abuse@registrar.example"]]] }] }],
      };
    },
    urlhaus(name) { const n = need(name)[4]; return n ? { query_status: "ok", url_count: n, blacklists: {} } : { query_status: "no_results" }; },

    // what the pages say on the website, where the text for a copy of your own would not be true
    words() {
      const set = (selector, html) => document.querySelectorAll(selector).forEach((el) => { el.innerHTML = html; });
      const value = (id, v) => { const el = document.getElementById(id); if (el && !el.value.trim()) el.value = v; };
      const zip = "https://github.com/SiteQ8/KWTCyberWatch/archive/refs/heads/main.zip";
      set(".demo-note", `<strong>Demo data:</strong> this is a fixed example that only shows how the tool works. The feed and the answers of every lookup are hardcoded samples, the commercial brands are fictional, and nothing is looked up. To check real names, <a href="${zip}">download the tool</a> and run it on your own computer, at your own responsibility.
        <span lang="ar" dir="rtl" style="display:block;margin-top:8px"><strong>بيانات تجريبية:</strong> هذا مثال ثابت للشرح فقط. البث ونتائج كل استعلام عينات ثابتة في الشيفرة، والعلامات التجارية وهمية، ولا يجري أي استعلام. ولفحص أسماء حقيقية <a href="${zip}">نزل الأداة</a> وشغلها على جهازك وعلى مسؤوليتك.</span>`);
      set("#lsLookups", "none, the answers are fixed samples");
      set("#page-certstream .page-desc", "A fixed list of made-up names goes by, as new certificates do in the public logs. Your own copy reads the logs themselves. Each name is compared with the watch words and scored by the engine.");
      set("#page-threatintel .page-desc", "What DNS, crt.sh, RDAP and URLhaus would say about a name. Here the answers are fixed samples. Your own copy asks the sources.");
      set("#page-ctlog .page-desc", "The certificates of a domain. Here they are fixed samples. Your own copy asks crt.sh.");
      set("#page-dnslookup .page-desc", "The DNS records of a domain. Here they are fixed samples. Your own copy asks Google DNS.");
      set("#page-rdap .page-desc", "Registrar, dates, name servers, status and abuse contact of a domain. Here they are fixed samples. Your own copy asks the registry through rdap.org.");
      document.querySelectorAll("[data-live]").forEach((el) => { el.hidden = true; });
      value("scanInput", "dba-secure-login.xyz"); value("intelInput", "dba-secure-login.xyz"); value("ctInput", "dba-secure-login.xyz");
      value("dnsInput", "dba.example"); value("rdapInput", "dba-secure-login.xyz"); value("squatInput", "dba.example");
      document.getElementById("squatTlds").value = "example";
    },
  };
})();
