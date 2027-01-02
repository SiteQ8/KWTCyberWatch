"""The exposure monitor, offline."""

import importlib.util
import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent / "exposure"
ORG = {
    "id": "a",
    "name": "Demo Company A",
    "short": "Company A",
    "domains": ["democompany-a.example"],
    "brands": ["democompanya"],
    "titles": ["Demo Company A"],
    "own": [],
}


@pytest.fixture
def mon():
    spec = importlib.util.spec_from_file_location("exposure_monitor", ROOT / "monitor.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def only(run):
    (finding,) = run.findings.values()
    return finding


def test_missing_dmarc_is_high_and_links_to_its_record(mon, monkeypatch):
    monkeypatch.setattr(mon, "dns", lambda n, t: [] if n.startswith("_dmarc") else ["v=spf1 -all"])
    run = mon.Run()
    assert mon.email(run, ORG) == (1, 0)
    f = only(run)
    assert f["sev"] == "high" and "_dmarc.democompany-a.example" in f["links"][0][1]


def test_failed_lookup_is_counted_not_reported_as_clean(mon, monkeypatch):
    def fail(*_):
        raise RuntimeError("HTTP 500")

    monkeypatch.setattr(mon, "dns", fail)
    run = mon.Run()
    assert mon.email(run, ORG) == (1, 1) and not run.findings


def test_github_never_keeps_the_secret_and_needs_the_exact_domain(mon, monkeypatch):
    def item(repo, text):
        return {
            "repository": {"full_name": repo},
            "path": "app/.env",
            "html_url": "https://github.com/" + repo,
            "text_matches": [{"fragment": text}],
        }

    hits = [
        item("x/leak", "HOST=api.democompany-a.example\nPASSWORD=Sup3rS3cret"),
        item("x/other", "HOST=api.notdemocompany-a.example\nPASSWORD=Sup3rS3cret"),
    ]
    monkeypatch.setattr(mon, "js", lambda *a, **k: {"items": hits})
    monkeypatch.setattr(mon.time, "sleep", lambda s: None)
    run = mon.Run()
    mon.github(run, ORG)
    f = only(run)
    assert f["title"].startswith("x/leak") and f["sev"] == "high"
    assert "Sup3rS3cret" not in json.dumps(f)


def test_report_escapes_page_titles_from_outside(mon, monkeypatch, tmp_path):
    def fake(run, org):
        run.add(
            org, "urlscan", "high", "</script><b>x", "d", "a", "q", [["l", "https://e.example"]]
        )
        return 1, 0

    monkeypatch.setitem(mon.PER_ORG, "urlscan", fake)
    args = [
        "--list",
        str(ROOT / "organisations.example.json"),
        "--org",
        "org-a",
        "--only",
        "urlscan",
    ]
    mon.main([*args, "--out", str(tmp_path)])
    page = (tmp_path / "report.html").read_text("utf-8")
    assert "</script><b>x" not in page and "\\u003c/script>" in page
    assert (
        json.loads((tmp_path / "findings.json").read_text("utf-8"))["findings"][0]["new"] is False
    )
    assert "</script><b>" not in (tmp_path / "summary.md").read_text("utf-8")


def test_one_domain_needs_no_list(mon, monkeypatch, tmp_path):
    asked = []
    for source in mon.PER_ORG:
        monkeypatch.setitem(
            mon.PER_ORG, source, lambda run, org, s=source: asked.append((s, org["id"])) or (1, 0)
        )
    monkeypatch.setattr(
        mon, "js", lambda *a, **k: [] if "ransom" in a[0] else {"vulnerabilities": []}
    )
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    missing = ["--list", str(tmp_path / "none.json"), "--out", str(tmp_path)]
    mon.main(["--domain", "www.Democompany-A.example", *missing])
    assert {d for _, d in asked} == {"democompany-a.example"}
    assert {s for s, _ in asked} == {"email", "stolen", "postman", "lookalikes", "servers"}
    assert (tmp_path / "report.html").exists()
    for bad in ("../x", "https://a.example/", "nodot"):
        with pytest.raises(SystemExit):
            mon.main(["--domain", bad, *missing])
