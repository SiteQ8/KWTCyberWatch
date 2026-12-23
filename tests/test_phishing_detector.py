#!/usr/bin/env python3
"""Tests for src/core/phishing_detector.py."""

import json

import pytest

from src.config.settings import Settings
from src.core.brand_monitor import BrandMonitor
from src.core.phishing_detector import PhishingDetector


@pytest.fixture
def detector():
    return PhishingDetector()


def types(verdict):
    return {i["type"] for i in verdict.indicators}


class TestCleanAndLegit:
    @pytest.mark.parametrize(
        "domain",
        ["google.com", "paypal.com", "github.com", "kuwaitnews.com", "example.org", "bbc.co.uk"],
    )
    def test_clean(self, detector, domain):
        v = detector.analyze(domain)
        assert v.risk_level == "clean", v.indicators
        assert v.is_phishing is False
        assert v.parsed["registrable"]

    @pytest.mark.parametrize(
        "domain", ["dba.example", "login.dba.example", "www.dbb.example", "e.gov.kw"]
    )
    def test_protected_brand_domains_are_clean(self, detector, domain):
        v = detector.analyze(domain)
        assert v.risk_score == 0 and v.risk_level == "clean"
        assert "protected_brand_domain" in types(v)

    def test_allowlist_from_config_and_argument(self):
        settings = Settings()
        settings.domain_analysis.allowlist = ["dba-login.com"]
        d = PhishingDetector(settings, allowlist=["dbb-login.com"])
        assert "allowlisted" in types(d.analyze("www.dba-login.com"))
        assert "allowlisted" in types(d.analyze("dbb-login.com"))

    def test_official_address_imitates_nobody(self, detector):
        for name in ("paci.kdipa.gov.kw", "cbk.auk.edu.kw"):
            assert detector.analyze(name).matched_brands == []
            assert BrandMonitor().check_domain(name) == []
        assert detector.analyze("paci.gov.kw.verify.xyz").matched_brands

    def test_made_up_brands_stay_out_of_live_names(self, detector):
        live = PhishingDetector(Settings(), samples=False)
        assert detector.analyze("dba-login.xyz").matched_brands == ["DBA"]
        assert live.analyze("dba-login.xyz").matched_brands == []
        assert live.analyze("cbk-login.xyz").matched_brands == ["CBK"]

    def test_false_positive_override(self, detector):
        assert detector.analyze("dba-login.com").is_phishing
        detector.mark_false_positive("dba-login.com")
        v = detector.analyze("dba-login.com")
        assert v.risk_score == 0 and "false_positive_override" in types(v)

    def test_empty_input(self, detector):
        v = detector.analyze("")
        assert v.risk_level == "clean" and v.indicators == []


class TestLayers:
    def test_keywords_score_by_position(self, detector):
        v = detector.analyze("secure-login-verify.example")
        kws = [i for i in v.indicators if i["type"] == "phishing_keyword"]
        assert {i["keyword"] for i in kws} == {"secure", "login", "verify"}
        assert all(i["weight"] == 12.0 for i in kws)
        sub = detector.analyze("login.example.com")
        assert [i["weight"] for i in sub.indicators if i["type"] == "phishing_keyword"] == [8.0]

    def test_brand_combo_is_phishing(self, detector):
        v = detector.analyze("dba-login-verify-secure.xyz")
        assert v.is_phishing and v.risk_score > 50
        assert "brand_impersonation" in v.categories
        assert v.matched_brands[0] == "DBA"
        assert "brand_combo" in types(v)

    def test_homograph_is_critical(self, detector):
        v = detector.analyze("dbа.com")
        assert "idn_homograph" in types(v)
        assert "mixed_script" in types(v)
        assert "punycode_idn" in types(v)
        assert v.risk_level in ("high", "critical")
        assert v.parsed["unicode_hostname"] == "dbа.com"

    def test_legacy_punycode_indicator(self, detector):
        v = detector.analyze("xn--dba-fma.com")
        assert any(i["type"] == "punycode_idn" for i in v.indicators)

    def test_arabic_lure_and_brand(self, detector):
        v = detector.analyze("البنك-التجريبي-ب-تحديث.com")
        kinds = types(v)
        assert "arabic_brand_keyword" in kinds
        assert "arabic_lure_keyword" in kinds
        assert "DBB" in v.matched_brands
        assert v.is_phishing

    def test_leet_brand(self, detector):
        v = detector.analyze("dba0nline.com")
        assert v.matched_brands[0] == "DBA"
        assert v.risk_score >= 25

    @pytest.mark.parametrize(
        "domain",
        [
            "gulf-finance.com",
            "apply-now.com",
            "sample-store.com",
            "dream-online.com",
            "email-support.com",
            "phase-group.com",
            "small-cloud.com",
            "notify.com",
            "noodle-shop.com",
        ],
    )
    def test_an_everyday_word_is_not_a_slip_of_a_world_brand(self, detector, domain):
        assert detector.analyze(domain).matched_brands == []

    @pytest.mark.parametrize(
        "domain,brand",
        [
            ("binnance-login.com", "Binance"),
            ("appel-support.com", "Apple"),
            ("gmial.com", "Gmail"),
            ("netflx-online.com", "Netflix"),
            ("mircosoft-support.com", "Microsoft"),
            ("facebok-login.com", "Facebook"),
        ],
    )
    def test_a_slip_of_a_world_brand_is_still_caught(self, detector, domain, brand):
        assert detector.analyze(domain).matched_brands == [brand]

    def test_a_lure_beside_a_brand_is_not_read_as_another_brand(self, detector):
        assert detector.analyze("dba-credit-card-apply.xyz").matched_brands == ["DBA"]

    def test_typosquat_and_weak_typo_needs_context(self, detector):
        assert "brand_typosquat" in types(detector.analyze("demoexchnge.com"))
        assert "brand_typosquat" not in types(detector.analyze("dbq.com"))
        assert types(detector.analyze("dbq-kuwait-login.top")) & {"brand_typosquat", "brand_combo"}

    def test_brand_in_subdomain(self, detector):
        v = detector.analyze("dba.example.verify-account.tk")
        assert "brand_in_subdomain" in types(v)
        assert "subdomain_abuse" in v.categories
        assert v.risk_level == "critical"

    def test_tld_risk_and_synergy(self, detector):
        plain = detector.analyze("kuwait-bank.tk")
        assert plain.risk_score > 20
        assert "high_risk_tld" in types(plain)
        brand = detector.analyze("dba-login.tk")
        assert "brand_on_risky_tld" in types(brand)
        assert brand.risk_score > plain.risk_score
        assert "medium_risk_tld" in types(detector.analyze("random-shop.xyz"))

    def test_structure_indicators(self, detector):
        v = detector.analyze(
            "a.b.c.d.this-is-a-very-long-suspicious-domain-name-targeting-kuwait123456.xyz"
        )
        kinds = types(v)
        assert {
            "excessive_subdomains",
            "excessive_hyphens",
            "long_domain",
            "numeric_padding",
        } <= kinds
        assert v.risk_score > 30

    def test_embedded_tld_and_fake_official(self, detector):
        v = detector.analyze("moi-gov-kw.com")
        kinds = types(v)
        assert "embedded_tld_token" in kinds
        assert "fake_official" in kinds
        assert "MOI" in v.matched_brands
        assert v.is_phishing
        assert "fake_official" not in types(detector.analyze("moi.gov.kw"))

    def test_entropy(self, detector):
        assert "high_entropy" in types(detector.analyze("x9q2z8k1m3w7v5p4.com"))
        assert "high_entropy" not in types(detector.analyze("aaaaaaaaaaaa.com"))

    def test_free_hosting(self, detector):
        v = detector.analyze("dba-secure-login.web.app")
        assert "free_hosting_platform" in types(v)
        assert v.parsed["hosting_platform"] == "web.app"
        assert v.risk_level == "critical"

    def test_ip_host(self, detector):
        v = detector.analyze("http://192.168.1.10/login")
        assert "ip_address_host" in types(v)
        assert v.parsed["is_ip"] is True

    def test_certificate_context(self, detector):
        base = detector.analyze("dba-login.com")
        ctx = detector.analyze(
            "dba-login.com", {"issuer": "C=US, O=Let's Encrypt, CN=R3", "is_wildcard": True}
        )
        assert ctx.risk_score > base.risk_score
        assert {"free_certificate", "wildcard_certificate"} <= types(ctx)

    def test_global_brand(self, detector):
        v = detector.analyze("paypal-account-verify.com")
        assert "Paypal" in v.matched_brands
        assert v.is_phishing

    def test_second_brand_adds_little(self, detector):
        v = detector.analyze("cbk-dba-login.com")
        assert len(v.matched_brands) >= 2
        assert v.risk_score <= 100


class TestVerdict:
    def test_to_dict_serializable(self, detector):
        v = detector.analyze("dba-login.xyz")
        data = json.loads(json.dumps(v.to_dict()))
        assert data["risk_level"] in ("high", "critical")
        assert data["explanation"].startswith(data["risk_level"].upper())
        assert data["parsed"]["suffix"] == "xyz"
        assert "DBA" in data["recommendation"]

    def test_score_capped_and_levels(self, detector):
        v = detector.analyze("dba-login-verify-secure-update-account-otp.tk")
        assert v.risk_score <= 100 and v.risk_level == "critical"
        assert v.confidence <= 0.99
        assert detector._score_to_level(75) == "high"
        assert detector._score_to_level(45) == "medium"

    def test_detection_count_and_many(self, detector):
        verdicts = detector.analyze_many(["dba.example", "dba-login.com"])
        assert len(verdicts) == 2
        assert detector.detection_count == 2


def test_hosting_platform_is_scored_once():
    """The platform indicator stands alone: no TLD points for a hosting platform's own suffix."""
    v = PhishingDetector().analyze("verify-account-portal.pages.dev")
    kinds = {i["type"] for i in v.indicators}
    assert "free_hosting_platform" in kinds
    assert not {"medium_risk_tld", "high_risk_tld", "brand_on_risky_tld"} & kinds


def test_leading_www_does_not_add_structure():
    """A leading www must not push a name across a score threshold."""
    det = PhishingDetector()
    plain = det.analyze("portal.secure-update.xyz")
    www = det.analyze("www.portal.secure-update.xyz")
    assert www.risk_score == plain.risk_score
    assert "excessive_subdomains" not in {i["type"] for i in www.indicators}
