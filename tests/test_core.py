#!/usr/bin/env python3
"""
KWTCyberWatch - Test Suite
"""

import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


class TestPhishingDetector:
    """Tests for the phishing detection engine."""

    def setup_method(self):
        from src.core.phishing_detector import PhishingDetector

        self.detector = PhishingDetector()

    def test_clean_domain(self):
        result = self.detector.analyze("google.com")
        assert result.risk_level in ("clean", "low")

    def test_suspicious_keywords(self):
        result = self.detector.analyze("dba-login-verify-secure.xyz")
        assert result.is_phishing is True
        assert result.risk_score > 50

    def test_high_risk_tld(self):
        result = self.detector.analyze("kuwait-bank.tk")
        assert result.risk_score > 20

    def test_brand_impersonation(self):
        result = self.detector.analyze("dba-secure-login.com")
        assert "brand_impersonation" in result.categories or result.risk_score > 30

    def test_idn_detection(self):
        result = self.detector.analyze("xn--dba-fma.com")
        assert any(i["type"] == "punycode_idn" for i in result.indicators)

    def test_long_domain(self):
        result = self.detector.analyze(
            "this-is-a-very-long-suspicious-domain-name-targeting-kuwait.xyz"
        )
        assert result.risk_score > 30


class TestDomainAnalyzer:
    """Tests for the domain squatting analyzer."""

    def setup_method(self):
        from src.core.domain_analyzer import DomainAnalyzer
        from src.config.settings import DomainAnalysisConfig

        self.analyzer = DomainAnalyzer(DomainAnalysisConfig())

    def test_typosquatting(self):
        results = self.analyzer.analyze("dba.xyz")
        # Should detect TLD swap for dba.example
        assert len(results) > 0

    def test_exact_match_ignored(self):
        results = self.analyzer.analyze("dba.example")
        # Exact match should be ignored
        assert len(results) == 0

    def test_levenshtein(self):
        dist = self.analyzer._levenshtein("kitten", "sitting")
        assert dist == 3

    def test_bitsquat(self):
        assert self.analyzer._check_bitsquat("dba", "dbb") is False
        # 'a' (0x61) and 'q' (0x71) differ by 1 bit
        assert self.analyzer._check_bitsquat("dbq", "dba") is True

    def test_permutation_generation(self):
        perms = self.analyzer.generate_permutations("dba.example")
        assert len(perms) > 10
        assert "ba" in perms  # character omission
        assert "bda" in perms  # character swap


class TestBrandMonitor:
    """Tests for the brand protection monitor."""

    def setup_method(self):
        from src.core.brand_monitor import BrandMonitor

        self.monitor = BrandMonitor()

    def test_brand_detection(self):
        alerts = self.monitor.check_domain("dba-secure-login.com")
        assert len(alerts) > 0
        assert alerts[0].brand_name == "Demo Bank A"

    def test_legitimate_domain_ignored(self):
        alerts = self.monitor.check_domain("example.com")
        assert len(alerts) == 0

    def test_stats(self):
        self.monitor.check_domain("dba-phish.com")
        stats = self.monitor.get_stats()
        assert stats["total_alerts"] > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])


def test_allowlist_reaches_the_live_side(tmp_path):
    from src.config.settings import Settings
    from src.core.engine import build_engines
    from src.models.database import Database

    state = build_engines(Settings(), db=Database(str(tmp_path / "k.db")), notifier=object())
    assert not [b for b in state.live.brand_monitor.brands if b.is_sample]
    assert state.live.brand_monitor.check_domain("cbk-partner.com")
    state.add_allowlist("cbk-partner.com")
    assert state.live.brand_monitor.check_domain("cbk-partner.com") == []
    assert state.live.detector.analyze("cbk-partner.com").risk_score == 0
    state.remove_allowlist("cbk-partner.com")
    assert state.live.detector.analyze("cbk-partner.com").matched_brands == ["CBK"]
