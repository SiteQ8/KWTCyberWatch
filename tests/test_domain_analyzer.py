#!/usr/bin/env python3
"""Tests for src/core/domain_analyzer.py."""

import pytest

from src.config.settings import DomainAnalysisConfig
from src.core.domain_analyzer import DomainAnalyzer, detect_techniques


@pytest.fixture
def analyzer():
    return DomainAnalyzer(DomainAnalysisConfig())


def techniques(domain_label, brand_label, **kw):
    return detect_techniques(domain_label, brand_label, **kw)["techniques"]


class TestDetectTechniques:
    def test_identical_is_not_an_attack(self):
        info = detect_techniques("dba", "dba")
        assert info["techniques"] == [] and info["similarity"] == 1.0

    def test_homoglyph(self):
        assert "homoglyph" in techniques("xn--db-8kc", "dba", unicode_label="dbа")

    def test_leet(self):
        assert techniques("dba0nline", "dba") == ["combo_squat"]
        assert techniques("dem0exchange", "demoexchange") == ["leet_substitution"]

    def test_hyphenation(self):
        assert techniques("demo-exchange", "demoexchange") == ["hyphenation"]

    @pytest.mark.parametrize(
        "label,brand,keyword",
        [
            ("dba-login", "dba", "login"),
            ("dbalogin", "dba", "login"),
            ("login-dba-kw", "dba", "login"),
            ("democardswitchpay", "democardswitch", "pay"),
            ("wwwdba", "dba", "www"),
            ("mydbabank", "dba", "bank"),
            ("daa-booking", "daa", "booking"),
        ],
    )
    def test_combo_squat(self, label, brand, keyword):
        info = detect_techniques(label, brand)
        assert "combo_squat" in info["techniques"]
        assert keyword in info["combo_keywords"]

    def test_addition_of_digits(self):
        assert techniques("dba2024", "dba") == ["addition"]

    def test_brand_embedding_requires_token_or_long_brand(self):
        assert techniques("dba-xyzzy", "dba") == ["brand_embedding"]
        assert techniques("demoexchangexyz", "demoexchange") == ["brand_embedding"]
        assert techniques("dbase", "dba") == []
        assert techniques("debate", "deb") == []
        assert techniques("pacific", "paci") == []
        assert techniques("mohammed", "moh") == []

    def test_typos_scaled_to_length(self):
        assert "typosquat" in techniques("dbaa", "dba")
        assert "repetition" in techniques("dbaa", "dba")
        assert "transposition" in techniques("dab", "dba")
        assert techniques("cbk", "dba") == []  # 3 edits on a 3-char brand
        assert "insertion" in techniques("demoexchxange", "demoexchange")
        assert "omission" in techniques("demoexchnge", "demoexchange")
        assert "vowel_swap" in techniques("demoexchenge", "demoexchange")

    def test_short_brand_single_edits_are_weak(self):
        info = detect_techniques("dbq", "dba")
        assert "bitsquat" in info["techniques"] and info["weak"] is True
        info = detect_techniques("dbz", "dba")
        assert info["weak"] is True
        assert detect_techniques("dab", "dba")["weak"] is False

    def test_a_short_brand_with_a_digit_is_compared_letter_for_letter(self):
        # "3li" is read as "eli", and its slip "3ll" as "ell": one edit apart, not two
        info = detect_techniques("3ll", "3li")
        assert "typosquat" in info["techniques"]
        assert info["distance"] == 1 and info["weak"] is True
        assert "combo_squat" in techniques("3ll-login", "3li")
        assert techniques("3li", "3li") == []
        assert techniques("abc", "3li") == []

    def test_generic_word_inside_long_brand_is_ignored(self):
        assert techniques("kuwait", "dbaauwait") == []

    def test_allow_typo_false(self):
        assert techniques("dbaa", "dba", allow_typo=False) == []


class TestAnalyzer:
    def test_exact_and_legit_subdomains_ignored(self, analyzer):
        assert analyzer.analyze("dba.example") == []
        assert analyzer.analyze("login.dba.example") == []
        assert analyzer.analyze("https://www.dbb.example/login") == []

    def test_other_protected_brand_is_not_a_typo(self, analyzer):
        results = analyzer.analyze("dba.xyz")
        assert [r.target_domain for r in results] == ["dba.example"]
        assert results[0].attack_types == ["tld_swap"]
        assert results[0].risk_level == "high"

    def test_legitimate_domains_extension(self):
        a = DomainAnalyzer(DomainAnalysisConfig(), legitimate_domains=["dba.example"])
        assert a.analyze("www.dba.example") == []

    def test_allowlist(self):
        cfg = DomainAnalysisConfig(allowlist=["dba-login.com"])
        assert DomainAnalyzer(cfg).analyze("www.dba-login.com") == []

    @pytest.mark.parametrize(
        "domain,brand,attack",
        [
            ("dba-login.com", "dba.example", "combo_squat"),
            ("dbа.com", "dba.example", "homoglyph"),
            ("xn--db-8kc.com", "dba.example", "homoglyph"),
            ("dba.example.verify-login.tk", "dba.example", "subdomain_abuse"),
            ("dba.evil.com", "dba.example", "subdomain_abuse"),
            ("dba-secure-login.web.app", "dba.example", "combo_squat"),
            ("democardswitchpay.info", "democardswitch.example", "combo_squat"),
            ("moilogin.com", "moi.gov.kw", "combo_squat"),
            ("demoexchnge.com", "demoexchange.example", "typosquat"),
            ("dbg.xyz", "dbg.example", "tld_swap"),
            ("demo-cardswitch.com", "democardswitch.example", "hyphenation"),
            ("dba0nline.com", "dba.example", "combo_squat"),
        ],
    )
    def test_detections(self, analyzer, domain, brand, attack):
        results = analyzer.analyze(domain)
        match = [r for r in results if r.target_domain == brand]
        assert match, f"{domain} should match {brand}: {results}"
        assert attack in match[0].attack_types

    @pytest.mark.parametrize(
        "domain",
        [
            "google.com",
            "example.com",
            "kibana.io",
            "mohammed.com",
            "pacific.com",
            "nbc.com",
            "abc.com",
            "mom.com",
            "kuwait.com",
            "kuwait-jobs.com",
            "zainab.com",
            "dbase.com",
            "debate.com",
            "192.168.1.1",
            "",
        ],
    )
    def test_no_false_positives(self, analyzer, domain):
        assert analyzer.analyze(domain) == []

    def test_weak_match_with_context_is_reported(self, analyzer):
        results = analyzer.analyze("dbq-kuwait-login.top")
        assert any(r.target_domain == "dba.example" for r in results)

    def test_risk_escalation_on_risky_tld(self, analyzer):
        plain = analyzer.analyze("dba-login.com")[0]
        risky = analyzer.analyze("dba-login.tk")[0]
        assert plain.risk_level == "high"
        assert risky.risk_level == "critical"
        assert "tld:high" in risky.details["context"]

    def test_result_to_dict(self, analyzer):
        r = analyzer.analyze("dba-login.com")[0]
        d = r.to_dict()
        assert d["target"] == "dba.example"
        assert d["attack_types"] == ["combo_squat"]
        assert 0 < d["confidence"] <= 1

    def test_results_sorted_by_confidence(self, analyzer):
        results = analyzer.analyze("dax-secure.com")
        assert len(results) == 2
        assert results[0].confidence >= results[1].confidence

    def test_legacy_helpers(self, analyzer):
        assert analyzer._levenshtein("kitten", "sitting") == 3
        assert analyzer._check_bitsquat("dbq", "dba") is True
        assert analyzer._check_bitsquat("dba", "dbb") is False
        assert analyzer._check_homoglyph("dbа", "dba") is True
        assert analyzer._check_vowel_swap("demoexchenge", "demoexchange") is True


class TestPermutations:
    def test_label_permutations_backwards_compatible(self, analyzer):
        perms = analyzer.generate_permutations("dba.example")
        assert len(perms) > 10
        assert "ba" in perms  # omission
        assert "bda" in perms  # transposition
        assert "dbaa" in perms  # repetition
        assert "d-ba" in perms  # hyphenation
        assert "dba-login" in perms  # combo
        assert "dba" not in perms

    def test_detailed_permutations(self, analyzer):
        perms = analyzer.generate_permutations_detailed(
            "dba.example", tlds=["com", "kw", "com.kw"], max_results=500
        )
        domains = {p["domain"] for p in perms}
        assert "dba.kw" in domains and "dba.com" in domains
        assert "dba.example" not in domains
        by_tech = {p["technique"] for p in perms}
        assert {"tld_swap", "omission", "transposition", "combo_squat", "homoglyph"} <= by_tech
        assert all(p["domain"].isascii() for p in perms)
        assert len(perms) <= 500

    def test_detailed_flags(self, analyzer):
        perms = analyzer.generate_permutations_detailed(
            "democardswitch.example", include_combos=False, include_homoglyphs=False
        )
        techs = {p["technique"] for p in perms}
        assert "combo_squat" not in techs and "homoglyph" not in techs and "addition" not in techs
        assert all(p["tld"] == "example" for p in perms)

    def test_max_permutations_config(self):
        a = DomainAnalyzer(DomainAnalysisConfig(max_permutations=25))
        assert (
            len(a.generate_permutations_detailed("demoexchange.example", tlds=["com", "net"])) == 25
        )
