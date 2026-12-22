#!/usr/bin/env python3
"""Tests for src/utils/domain.py."""

import pytest

from src.utils.domain import (
    brand_skeleton,
    confusable_skeleton,
    contains_arabic,
    is_mixed_script,
    is_subdomain_of,
    leet_normalize,
    levenshtein,
    matches_any,
    normalize_arabic,
    normalize_domain,
    parse_domain,
    registrable_domain,
    scripts_in,
    shannon_entropy,
    similarity,
    split_suffix,
    to_ascii,
    to_unicode,
    tokens_of,
    typo_threshold,
)


class TestNormalize:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("DBA.Example", "dba.example"),
            ("https://Login.PACI.gov.kw:443/path?x=1#f", "login.paci.gov.kw"),
            ("  *.dba-secure.xyz  ", "dba-secure.xyz"),
            ("user:pass@evil.example/login", "evil.example"),
            ("evil.example.", "evil.example"),
            ("http://EVIL.example\\admin", "evil.example"),
            ("", ""),
            (None, ""),
            ("dbа.com", "xn--db-8kc.com"),
        ],
    )
    def test_normalize(self, raw, expected):
        assert normalize_domain(raw) == expected

    def test_roundtrip_unicode(self):
        ascii_form = to_ascii("البنك-التجريبي-أ.com")
        assert ascii_form.startswith("xn--")
        assert to_unicode(ascii_form) == "البنك-التجريبي-أ.com"

    def test_to_unicode_keeps_invalid_labels(self):
        assert to_unicode("xn--$$$.com") == "xn--$$$.com"


class TestParse:
    def test_kuwait_second_level(self):
        p = parse_domain("login.paci.gov.kw")
        assert p.label == "paci"
        assert p.suffix == "gov.kw"
        assert p.registrable == "paci.gov.kw"
        assert p.subdomain == "login"
        assert p.tld == "kw"
        assert p.searchable_labels == ["login", "paci"]

    def test_gov_kw(self):
        p = parse_domain("www.e.gov.kw")
        assert p.label == "e"
        assert p.registrable == "e.gov.kw"

    def test_plain_com(self):
        p = parse_domain("kw.dta.com")
        assert p.label == "dta"
        assert p.subdomain == "kw"
        assert p.registrable == "dta.com"

    def test_free_hosting_platform(self):
        p = parse_domain("dba-login.web.app")
        assert p.hosting_platform == "web.app"
        assert p.label == "dba-login"
        assert p.registrable == "dba-login.web.app"

    def test_wildcard_flag(self):
        p = parse_domain("*.dba-secure.xyz")
        assert p.is_wildcard is True
        assert p.hostname == "dba-secure.xyz"

    def test_idn_decoding(self):
        p = parse_domain("dbа.com")
        assert p.is_idn is True
        assert p.hostname == "xn--db-8kc.com"
        assert p.unicode_hostname == "dbа.com"
        assert p.unicode_label == "dbа"

    def test_punycode_input(self):
        p = parse_domain("xn--nb-fma.com")
        assert p.is_idn
        assert p.unicode_label == "nbč"

    def test_ipv4(self):
        p = parse_domain("http://192.168.1.10/login")
        assert p.is_ip is True
        assert p.registrable == "192.168.1.10"
        assert p.unicode_label == "192.168.1.10"

    def test_deep_subdomain_abuse(self):
        p = parse_domain("moi.gov.kw.verify-account.tk")
        assert p.label == "verify-account"
        assert p.suffix == "tk"
        assert p.subdomain == "moi.gov.kw"
        assert p.depth == 5

    def test_empty(self):
        p = parse_domain("")
        assert p.valid is False
        assert p.registrable == ""

    def test_invalid_label_marks_invalid(self):
        assert parse_domain("bad domain.com").valid is False
        assert parse_domain("ok-domain.com").valid is True

    def test_to_dict(self):
        d = parse_domain("dba.example").to_dict()
        assert d["registrable"] == "dba.example"
        assert "depth" in d

    def test_registrable_helper(self):
        assert registrable_domain("a.b.c.dba.example") == "dba.example"

    def test_split_suffix_prefers_longest(self):
        assert split_suffix(["bucket", "s3", "amazonaws", "com"]) == (
            ["bucket"],
            "s3.amazonaws.com",
        )
        assert split_suffix(["dba", "com"]) == (["dba"], "com")
        assert split_suffix(["com"]) == ([], "com")


class TestRelationships:
    def test_subdomain_of(self):
        assert is_subdomain_of("login.dba.example", "dba.example")
        assert is_subdomain_of("dba.example", "DBA.Example")
        assert not is_subdomain_of("dba.example.evil.com", "dba.example")
        assert not is_subdomain_of("notdba.example", "dba.example")

    def test_matches_any(self):
        assert matches_any("m.dbb.example", ["dba.example", "dbb.example"]) == "dbb.example"
        assert matches_any("dbb-login.com", ["dba.example", "dbb.example"]) is None


class TestScripts:
    def test_scripts_detection(self):
        assert scripts_in("dba") == {"LATIN"}
        assert scripts_in("dbа") == {"LATIN", "CYRILLIC"}
        assert is_mixed_script("dbа") is True
        assert is_mixed_script("dba-123") is False

    def test_confusable_skeleton(self):
        assert confusable_skeleton("dbа") == "dba"
        assert confusable_skeleton("pаypаl") == "paypal"
        assert confusable_skeleton("αpple") == "apple"
        assert confusable_skeleton("ﬁnance") == "finance"
        assert confusable_skeleton("café") == "cafe"

    def test_leet_and_visual(self):
        assert leet_normalize("dba0nline") == "dbaonline"
        assert leet_normalize("g00gle") == "google"
        assert leet_normalize("rnicrosoft") == "microsoft"
        assert brand_skeleton("d-b-a") == "dba"
        assert brand_skeleton("DВВ") == "dbb"

    def test_arabic(self):
        assert contains_arabic("بنك") is True
        assert contains_arabic("bank") is False
        assert normalize_arabic("الْبَنْكُ التَّجْرِيبِيّ") == "البنك التجريبي"
        assert normalize_arabic("أحمد") == "احمد"


class TestMetrics:
    def test_levenshtein(self):
        assert levenshtein("kitten", "sitting") == 3
        assert levenshtein("dba", "dba") == 0
        assert levenshtein("dba", "cbk", max_distance=1) > 1
        assert levenshtein("", "abc") == 3

    def test_similarity(self):
        assert similarity("dba", "dba") == 1.0
        assert 0.7 < similarity("dba", "dbaa") < 0.8

    def test_typo_threshold(self):
        assert typo_threshold(3) == 1
        assert typo_threshold(6) == 2
        assert typo_threshold(12) == 3

    def test_entropy(self):
        assert shannon_entropy("") == 0.0
        assert shannon_entropy("aaaa") == 0.0
        assert shannon_entropy("x9q2z8k1m3") > 3.0

    def test_tokens(self):
        assert tokens_of("dba-secure-login2") == ["dba", "secure", "login"]
