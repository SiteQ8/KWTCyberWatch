#!/usr/bin/env python3
"""Tests for scripts/brand_scrub.py (keeps real company names out of the relay feed)."""

from scripts.brand_scrub import (
    BLOCKED_ARABIC,
    BLOCKED_SUBSTRINGS,
    BLOCKED_TOKENS,
    is_blocked,
    scrub_rows,
)


def test_blocked_substrings_anywhere_in_a_hostname():
    for name in BLOCKED_SUBSTRINGS:
        assert is_blocked(f"secure-{name}-login.example"), name
        assert is_blocked(f"my{name}online.example"), name


def test_blocked_tokens_only_as_whole_tokens():
    for name in BLOCKED_TOKENS:
        assert is_blocked(f"login.{name}-verify.example"), name
        assert not is_blocked(f"q{name}z.example"), name


def test_blocked_arabic_in_idn_hostnames():
    for word in BLOCKED_ARABIC:
        label = word.replace(" ", "-") + "-x"
        host = "xn--" + label.encode("punycode").decode("ascii") + ".com"
        assert is_blocked(host), word


def test_fictional_demo_brands_pass_through():
    rows = [
        {"domain": "dba-secure-login.xyz", "keywords": ["dba"], "brands": ["DBA"]},
        {"domain": "democardswitchpay.info", "keywords": ["democardswitch"], "brands": []},
        {"domain": "moi-kw-fines.online", "keywords": ["moi-kw"], "brands": ["MOI"]},
    ]
    assert scrub_rows(rows) == rows


def test_rows_are_checked_on_keywords_and_brands_too():
    name = BLOCKED_SUBSTRINGS[1]
    rows = [
        {"domain": "kuwait-visa.online", "keywords": [name], "brands": []},
        {"domain": "kuwait-visa.online", "keywords": ["kuwait"], "brands": [name.upper()]},
        {"domain": "kuwait-visa.online", "keywords": ["kuwait"], "brands": []},
    ]
    assert len(scrub_rows(rows)) == 1
    assert not is_blocked("") and not is_blocked(None)
