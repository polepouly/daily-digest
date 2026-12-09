import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from digest.__main__ import main
from digest.fallback import heuristic_digest
from digest.llm import resolve_sources
from digest.models import Item, normalize_url
from digest.rank import _keyword_hits, dedupe_and_cluster, rank
from digest.render import render_all

ROOT = Path(__file__).resolve().parent.parent
CONFIG = yaml.safe_load((ROOT / "config.yaml").read_text())
NOW = datetime.now(timezone.utc)


def mk(title, source="BleepingComputer", category="security", hours=2, summary="", url=None, **kw):
    return Item(title=title, url=url or f"https://example.com/{abs(hash(title))}", source=source,
                category=category, published=NOW - timedelta(hours=hours), summary=summary, **kw)


def sample_items():
    return [
        mk("Ivanti fixes actively exploited RCE CVE-2099-0001 in Connect Secure",
           summary="Attackers exploited in the wild an authentication bypass.", weight=1.2),
        mk("Ivanti Connect Secure zero-day CVE-2099-0001 exploited", source="The Record",
           url="https://therecord.media/ivanti?utm_source=rss"),
        mk("Kubernetes v9.1 released with new scheduler", source="Kubernetes Blog", category="infra"),
        mk("Best smartphone review of the year", source="Hacker News", category="community",
           extra={"filter": True}),
        mk("[KEV] CVE-2099-0002 — Acme Router: command injection", source="CISA KEV", category="kev",
           url="https://nvd.nist.gov/vuln/detail/CVE-2099-0002", weight=2.0,
           extra={"kev": True, "epss": 0.42, "percentile": 0.97, "due_date": "2099-01-01"}),
    ]


def test_normalize_url_strips_tracking():
    assert normalize_url("https://www.Example.com/a/?utm_source=x&id=3#frag") == "https://example.com/a?id=3"


def test_keyword_word_boundaries():
    assert _keyword_hits("we must adapt the laws", ["apt", "aws"]) == 0
    assert _keyword_hits("apt29 targets aws iam", ["apt", "aws"]) == 1  # 'apt29' is not 'apt'
    assert _keyword_hits("new cve-2024-1 in aws", ["cve-", "aws"]) == 2


def test_cluster_merges_same_cve_story():
    clusters = dedupe_and_cluster(sample_items())
    ivanti = [c for c in clusters if "CVE-2099-0001" in c.cves]
    assert len(ivanti) == 1
    assert ivanti[0].also_covered_by and ivanti[0].also_covered_by[0][0] == "The Record"


def test_rank_filters_noise_and_puts_kev_first():
    ranked = rank(sample_items(), CONFIG, seen=set(), now=NOW)
    titles = [i.title for i in ranked]
    assert not any("smartphone" in t for t in titles)
    assert ranked[0].source == "CISA KEV"


def test_rank_skips_seen():
    items = sample_items()
    ranked = rank(items, CONFIG, seen={items[2].key}, now=NOW)
    assert all("Kubernetes" not in i.title for i in ranked)


def test_resolve_sources_never_invents_links():
    items = rank(sample_items(), CONFIG, seen=set(), now=NOW)
    by_id = {f"c{n}": it for n, it in enumerate(items, 1)}
    digest = {"headline": "h", "intro": "i", "sections": [
        {"id": "patch_now", "items": [
            {"title": "ok", "summary": "", "why_it_matters": "", "action": "", "severity": "critical",
             "tags": [], "source_ids": ["c1", "c999"]},
            {"title": "ghost", "summary": "", "why_it_matters": "", "action": "", "severity": "info",
             "tags": [], "source_ids": ["c999"]},
        ]},
        {"id": "threats", "items": [
            {"title": "ghost2", "summary": "", "why_it_matters": "", "action": "", "severity": "info",
             "tags": [], "source_ids": ["nope"]}]},
    ]}
    out = resolve_sources(digest, by_id)
    assert [s["id"] for s in out["sections"]] == ["patch_now"]
    [entry] = out["sections"][0]["items"]
    assert entry["links"][0]["url"] == items[0].url
    assert entry["kev"][0]["cve"] == "CVE-2099-0002"


def test_render_heuristic(tmp_path):
    ranked = rank(sample_items(), CONFIG, seen=set(), now=NOW)
    paths = render_all(heuristic_digest(ranked), CONFIG, NOW, tmp_path, n_scanned=5)
    md = paths["markdown"].read_text()
    assert "À patcher maintenant" in md and "CVE-2099-0002" in md
    html = paths["html"].read_text()
    assert "built-in method" not in html and "built-in method" not in md
    assert (tmp_path / "docs" / "feed.xml").exists()


def test_html_is_escaped(tmp_path):
    ranked = rank([mk("<script>alert(1)</script> CVE-2099-0003 exploit")], CONFIG, seen=set(), now=NOW)
    paths = render_all(heuristic_digest(ranked), CONFIG, NOW, tmp_path, n_scanned=1)
    assert "<script>alert(1)" not in paths["html"].read_text()


def test_cli_end_to_end(tmp_path, monkeypatch):
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_AUTH_TOKEN", raising=False)
    rows = []
    for it in sample_items():
        rows.append({"title": it.title, "url": it.url, "source": it.source, "category": it.category,
                     "published": it.published.isoformat(), "summary": it.summary,
                     "weight": it.weight, "extra": it.extra})
    fx = tmp_path / "fx.json"
    fx.write_text(json.dumps(rows))
    assert main(["--fixtures", str(fx), "--out", str(tmp_path), "--no-notify"]) == 0
    assert list((tmp_path / "digests").glob("*.md"))
    seen = json.loads((tmp_path / "state" / "seen.json").read_text())
    assert len(seen) == 5
    # Second run: everything already seen -> nothing new, no crash.
    assert main(["--fixtures", str(fx), "--out", str(tmp_path), "--no-notify"]) == 0
