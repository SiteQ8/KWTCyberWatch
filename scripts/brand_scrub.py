#!/usr/bin/env python3
"""
Keep real Kuwaiti company names out of the published relay feed.

The project ships with fictional demo brands only. The CT relay workflow tails
live public logs, so a hostname that happens to carry a real company's name
could otherwise land in ``demo/feed``. ``scrub_rows`` drops every row whose
hostname, matched keywords or brands look like one of the names below before
the feed is written.

This is a block list: the names here are never monitored or published. Keep it
in sync if you notice a real company name in the feed.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List

#: Blocked anywhere inside a hostname or keyword (lowercase, ASCII).
BLOCKED_SUBSTRINGS = (
    "nbk", "kfh", "watani", "baitak", "boubyan", "burgan", "gulfbank", "gulf-bank",
    "warbabank", "warba-bank", "eahli", "ahliunited", "ahli-united", "tijari",
    "cbkonline", "knet", "kpay", "zain", "ooredoo", "vivakw", "viva-kw", "stckw",
    "stc-kw", "kuwaitairways", "kuwait-airways", "jazeera", "knpc", "kipic", "equate",
    "kuwaitoil", "kuwait-oil", "kuwaitpetroleum", "kuwait-petroleum", "boursa",
    "talabat", "alshaya", "xcite", "alghanim", "sultancenter", "sultan-center",
    "mabanee", "theavenues", "the-avenues", "humansoft", "kamco", "gulfinsurance",
    "gulf-insurance", "agility", "kgl",
)

#: Blocked only as a whole token (short codes that also occur inside random labels).
BLOCKED_TOKENS = ("kib", "abk", "koc", "kpc", "stc", "gig", "viva", "warba", "aub")

#: Blocked inside decoded IDN hostnames.
BLOCKED_ARABIC = (
    "الوطني", "بيتك", "بيت التمويل", "بوبيان", "برقان", "بنك الخليج", "وربة", "التجاري",
    "الأهلي", "كي نت", "كي-نت", "كينت", "زين", "أوريدو", "اوريدو", "طلبات", "الجزيرة",
    "الكويتية", "البترول", "نفط الكويت", "بورصة", "الشايع",
)

#: Hostnames that are exactly a blocked company domain.
BLOCKED_DOMAINS = re.compile(r"(^|\.)cbk\.com$")

_TOKEN_SPLIT = re.compile(r"[^a-z0-9]+")


def _decode(host: str) -> str:
    if "xn--" not in host:
        return host
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def is_blocked(text: str) -> bool:
    """True when ``text`` (a hostname, keyword or brand) names a blocked company."""
    lowered = str(text or "").lower().strip()
    if not lowered:
        return False
    if BLOCKED_DOMAINS.search(lowered):
        return True
    if any(s in lowered for s in BLOCKED_SUBSTRINGS):
        return True
    tokens = set(t for t in _TOKEN_SPLIT.split(lowered) if t)
    if tokens.intersection(BLOCKED_TOKENS):
        return True
    decoded = _decode(lowered).replace("-", " ")
    return any(word in decoded for word in BLOCKED_ARABIC)


def row_is_blocked(row: Dict[str, Any]) -> bool:
    fields: List[str] = [str(row.get("domain", ""))]
    fields.extend(str(k) for k in row.get("keywords", []) or [])
    fields.extend(str(b) for b in row.get("brands", []) or [])
    return any(is_blocked(f) for f in fields)


def scrub_rows(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Rows with every blocked company name removed."""
    return [r for r in rows if not row_is_blocked(r)]


__all__ = ["is_blocked", "row_is_blocked", "scrub_rows"]
