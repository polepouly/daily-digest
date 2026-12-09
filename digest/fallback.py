"""Heuristic digest used when no API key is configured or the LLM call fails.

Not as good as the editorial pass, but the daily run never produces nothing.
"""
from __future__ import annotations

from .models import Item

_CATEGORY_TO_SECTION = {
    "kev": "patch_now",
    "advisory": "patch_now",
    "security": "threats",
    "research": "deep_dives",
    "infra": "cloud_infra",
    "community": "platform_devops",
    "release": "releases",
}
_PER_SECTION = {"patch_now": 8, "threats": 6, "cloud_infra": 5, "platform_devops": 4,
                "releases": 4, "deep_dives": 4}


def _entry(it: Item) -> dict:
    links = [{"source": it.source, "url": it.url}] + [
        {"source": s, "url": u} for s, u in it.also_covered_by[:5]]
    severity = "info"
    if it.extra.get("kev"):
        severity = "critical" if it.extra.get("epss", 0) >= 0.1 else "high"
    elif it.cves:
        severity = "high"
    entry = {
        "title": it.title,
        "summary": it.summary[:400],
        "why_it_matters": "",
        "action": "",
        "severity": severity,
        "tags": [],
        "links": links,
        "cves": it.cves,
        "stack_match": bool(it.extra.get("stack_match")),
    }
    if it.extra.get("kev") and it.cves:
        entry["kev"] = [{"cve": it.cves[0], "epss": it.extra.get("epss"),
                         "percentile": it.extra.get("percentile"),
                         "due_date": it.extra.get("due_date")}]
    return entry


def heuristic_digest(items: list[Item]) -> dict:
    sections: dict[str, list[dict]] = {}
    for it in items:  # already sorted by score
        sid = _CATEGORY_TO_SECTION.get(it.category, "cloud_infra")
        if len(sections.setdefault(sid, [])) < _PER_SECTION[sid]:
            sections[sid].append(_entry(it))
    order = ["patch_now", "threats", "cloud_infra", "platform_devops", "releases", "deep_dives"]
    top = items[0].title if items else "Journée calme"
    return {
        "headline": top,
        "intro": "Digest généré en mode heuristique (sans LLM) : sélection par score, sans résumé éditorial.",
        "sections": [{"id": s, "items": sections[s]} for s in order if sections.get(s)],
        "mode": "heuristic",
    }
