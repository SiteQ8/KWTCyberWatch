#!/usr/bin/env python3
"""Tests for src/core/brand_monitor.py."""

import pytest

from src.config.settings import Settings
from src.core.brand_monitor import KUWAIT_BRANDS, BrandMonitor, BrandProfile


@pytest.fixture
def monitor():
    return BrandMonitor(dedupe_window_seconds=0)


def alert_types(monitor, domain):
    return {(a.brand_name, a.alert_type, a.severity) for a in monitor.check_domain(domain)}


class TestProfiles:
    def test_default_brand_count_and_shape(self):
        assert len(KUWAIT_BRANDS) >= 25
        names = {b.short_name for b in KUWAIT_BRANDS}
        assert {"DBA", "DBB", "DCS", "PACI", "MOI", "DTA", "DAA"} <= names
        for b in KUWAIT_BRANDS:
            assert b.domains and b.keywords
            assert b.priority in ("critical", "high", "medium", "low")

    def test_short_labels_are_excluded(self):
        egov = next(b for b in KUWAIT_BRANDS if b.short_name == "eGov")
        assert "e" not in egov.primary_labels()
        assert "sahel" in egov.alias_labels()

    def test_labels_split_primary_and_alias(self):
        dba = next(b for b in KUWAIT_BRANDS if b.short_name == "DBA")
        assert dba.primary_labels() == {"dba", "dbacapital"}
        assert "dbaonline" in dba.alias_labels()
        assert "demobanka" in dba.alias_labels()
        assert dba.labels() == dba.primary_labels() | dba.alias_labels()

    def test_phrases(self):
        dcs = next(b for b in KUWAIT_BRANDS if b.short_name == "DCS")
        assert ["demo", "card", "switch"] in dcs.phrases()

    def test_from_dict_and_to_dict_roundtrip(self):
        data = {
            "name": "Test Bank",
            "domains": ["TestBank.com"],
            "keywords": ["testbank", "test bank"],
            "aliases": ["tbank"],
            "arabic_keywords": ["تست"],
            "industry": "banking",
            "priority": "critical",
        }
        profile = BrandProfile.from_dict(data)
        assert profile.domains == ["testbank.com"]
        assert profile.to_dict()["priority"] == "critical"
        assert profile.is_legitimate("login.testbank.com")


class TestLegitimateAndTraps:
    @pytest.mark.parametrize(
        "domain",
        [
            "dba.example",
            "login.dba.example",
            "www.dba.example",
            "dbb.example",
            "e.gov.kw",
            "sahel.paci.gov.kw",
            "dta.example",
            "google.com",
            "example.com",
            "kibana.io",
            "mohammed.com",
            "pacific.com",
            "moisture.com",
            "stcoupon.com",
            "zainab.com",
            "knetwork.com",
            "nbc.com",
            "dbase.com",
            "debate.com",
            "dexter.com",
            "dtaxi.com",
            "kfc.com",
            "abc.com",
            "mom.com",
            "kuwait.com",
            "kuwait-jobs.com",
            "q8car.com",
            "10.0.0.1",
            "",
        ],
    )
    def test_no_alert(self, monitor, domain):
        assert monitor.check_domain(domain) == []

    def test_allowlist(self):
        m = BrandMonitor(dedupe_window_seconds=0, allowlist=["dba-login.com"])
        assert m.check_domain("dba-login.com") == []
        assert m.check_domain("www.dba-login.com") == []
        assert m.get_stats()["allowlisted"] == 2
        m.remove_allowlist("dba-login.com")
        assert m.check_domain("dba-login.com")


class TestDetections:
    @pytest.mark.parametrize(
        "domain,short,alert_type,severity",
        [
            ("dba.xyz", "DBA", "domain_squat", "critical"),
            ("dba-login.com", "DBA", "combo_squat", "critical"),
            ("dbа.com", "DBA", "idn_homograph", "critical"),
            ("dba0nline.com", "DBA", "domain_squat", "critical"),
            ("dbaa.com", "DBA", "typosquat", "high"),
            ("dba.example.verify-login.tk", "DBA", "subdomain_abuse", "critical"),
            ("demo-stock-exchange.com", "DEX", "brand_keyword_abuse", "medium"),
            ("xn------8yerbfcru0alv1wnaejw5c7ab.com", "DBA", "arabic_brand_keyword", "high"),
            ("البنك-التجريبي-ب-تحديث.com", "DBB", "arabic_brand_keyword", "high"),
            ("card-switch-demo.com", "DCS", "brand_keyword_abuse", "medium"),
            ("democardswitchpay.info", "DCS", "domain_squat", "critical"),
            ("demo-cardswitch.com", "DCS", "domain_squat", "high"),
            ("moi-fines.top", "MOI", "combo_squat", "critical"),
            ("paci-civilid.com", "PACI", "combo_squat", "critical"),
            ("sahel-app.com", "eGov", "combo_squat", "critical"),
            ("demoexchnge.com", "DEX", "typosquat", "medium"),
            ("dtapay.com", "DTA", "combo_squat", "high"),
            ("dtconline.com", "DTC", "domain_squat", "high"),
            ("demodelivery-offers.com", "Demo Delivery", "combo_squat", "high"),
            ("daa-booking.com", "DAA", "combo_squat", "high"),
            ("dba-secure-login.web.app", "DBA", "combo_squat", "critical"),
        ],
    )
    def test_detection(self, monitor, domain, short, alert_type, severity):
        brand = monitor.get_brand(short)
        alerts = [a for a in monitor.check_domain(domain) if a.brand_name == brand.name]
        assert alerts, f"{domain} should alert for {short}"
        assert alerts[0].alert_type == alert_type
        assert alerts[0].severity == severity

    def test_strong_match_suppresses_noise_for_other_brands(self, monitor):
        alerts = monitor.check_domain("dba.xyz")
        assert {a.brand_name for a in alerts} == {"Demo Bank A"}

    def test_ambiguous_typo_reports_both(self, monitor):
        brands = {a.brand_name for a in monitor.check_domain("dax.tk")}
        assert {"Demo Airways A", "Demo Airways B"} == brands

    def test_evidence_contents(self, monitor):
        alert = monitor.check_domain("dba-login.tk")[0]
        ev = alert.evidence
        assert ev["suspicious_domain"] == "dba-login.tk"
        assert ev["registrable_domain"] == "dba-login.tk"
        assert ev["tld_risk"] == "high"
        assert "login" in ev["phishing_keywords"]
        assert ev["combo_keywords"] == ["login"]
        assert alert.risk_score == 90.0
        assert alert.domain == "dba-login.tk"
        assert alert.alert_id.startswith("BA-")
        assert alert.to_dict()["brand"] == alert.brand_name

    def test_wildcard_and_url_inputs(self, monitor):
        assert monitor.check_domain("*.dba-login.com")
        assert monitor.check_domain("https://DBA-login.com/verify")

    def test_source_recorded(self, monitor):
        alert = monitor.check_domain("dba-login.com", source="certstream")[0]
        assert alert.evidence["source"] == "certstream"


class TestDedupeAndState:
    def test_dedupe_window(self):
        clock = {"t": 1000.0}
        m = BrandMonitor(dedupe_window_seconds=60, now=lambda: clock["t"])
        assert len(m.check_domain("dba-login.com")) == 1
        assert m.check_domain("dba-login.com") == []
        assert m.check_domain("www.dba-login.com")  # different hostname
        clock["t"] += 61
        assert len(m.check_domain("dba-login.com")) == 1
        assert m.get_stats()["deduplicated"] == 1

    def test_record_false_skips_state(self, monitor):
        alerts = monitor.check_domain("dba-login.com", record=False)
        assert alerts and monitor.alerts == []

    def test_alert_management(self, monitor):
        monitor.check_domain("dba-login.com")
        monitor.check_domain("dbb-login.com")
        alert = monitor.alerts[0]
        assert monitor.get_alerts(severity="critical")
        assert monitor.get_alerts(brand="demo bank b")
        updated = monitor.update_alert_status(alert.alert_id, "resolved", assignee="ali")
        assert updated.status == "resolved" and updated.assignee == "ali"
        assert monitor.get_alerts(status="open")
        assert monitor.update_alert_status("missing", "resolved") is None
        stats = monitor.get_stats()
        assert stats["total_alerts"] == 2
        assert stats["by_industry"]["banking"] == 2
        assert stats["by_type"]["combo_squat"] == 2
        monitor.clear_alerts()
        assert monitor.alerts == []

    def test_add_remove_get_brand(self, monitor):
        monitor.add_brand(
            BrandProfile(name="Acme Kuwait", domains=["acmekw.com"], keywords=["acmekw"])
        )
        assert monitor.get_brand("acme kuwait")
        assert monitor.check_domain("acmekw-login.com")
        assert monitor.find_brand_by_domain("shop.acmekw.com").name == "Acme Kuwait"
        assert monitor.remove_brand("Acme Kuwait") is True
        assert monitor.remove_brand("Acme Kuwait") is False
        assert "dba.example" in monitor.protected_domains()

    def test_from_settings_merges_custom_brands(self):
        settings = Settings()
        settings.brands = [
            {"name": "Test Bank", "domains": ["testbank.com"], "keywords": ["testbank"]},
            {"name": "Broken", "domains": [], "keywords": []},
        ]
        settings.domain_analysis.allowlist = ["dba-login.com"]
        m = BrandMonitor.from_settings(settings)
        assert m.get_brand("Test Bank")
        assert len(m.brands) == len(KUWAIT_BRANDS) + 1
        assert m.check_domain("dba-login.com") == []
        settings.brands_replace_defaults = True
        only = BrandMonitor.from_settings(settings)
        assert [b.name for b in only.brands] == ["Test Bank"]
