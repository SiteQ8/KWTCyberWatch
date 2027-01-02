# Exposure monitor

Checks what public sources already say about the organisations you list. Every finding names the tool and the search behind it and links to the record.

## Run it

Python 3.10 or later, nothing to install. To check one domain:

```bash
python3 exposure/monitor.py --domain example.com
```

The report is `exposure/results/example.com/report.html`. Without `GITHUB_TOKEN` the GitHub check is left out. To watch several organisations, list them first:

```bash
cp exposure/organisations.example.json exposure/organisations.json   # then put your organisations in it
export GITHUB_TOKEN=...                              # only for the GitHub check
python3 exposure/monitor.py                          # every organisation
python3 exposure/monitor.py --org org-a            # one of them
python3 exposure/monitor.py --only github postman    # some sources
```

Open `exposure/results/report.html`. `summary.md` is a short version and `findings.json` the data. Later runs mark what is new.

**Keep results private.** They name weaknesses at organisations that may not have been told. Git ignores `organisations.json` and `results/`. Do not run this in a workflow of a public repository, because anyone can read its logs and downloads.

## The list

| Field | Meaning |
|---|---|
| `domains` | The organisation's own domains, checked for mail, servers, stolen logins, GitHub and Postman |
| `own` | Other domains of the group, left out of the look-alikes |
| `brands` | Short names used to make look-alike names |
| `titles` | Names searched for in page titles |
| `watch` | Fake sites already known, checked again in each run |
| `watch_org` | Which organisation a watched site imitates |
| `watch_unsure` | Watched sites whose owner is not settled |

## Sources

| Check | Tool |
|---|---|
| Ransomware claims | ransomware.live |
| Known fake sites | DNS, Google Safe Browsing, Cloudflare |
| Email spoofing (SPF, DMARC) | Google Public DNS |
| Stolen logins, counts only | Hudson Rock |
| Pages using an organisation's name | urlscan.io |
| Look-alike domains | Generated names, DNS, RDAP |
| Servers | crt.sh, Shodan InternetDB, CISA exploited list |
| GitHub | Code search |
| Postman | Public search |

## Limits

- It is for research and defence, and you run it at your own responsibility. Use it only for organisations you work for or have permission to check. The [terms of use](../DISCLAIMER.md) apply.
- It never connects to an organisation's systems or to a suspicious site, and never tries or saves a password.
- A finding is a lead for the organisation to confirm. Shodan infers flaws from versions, Hudson Rock guesses who is staff, and short names match unrelated work.
- No finding means nothing in these sources. Lookups that failed are listed in the report.
