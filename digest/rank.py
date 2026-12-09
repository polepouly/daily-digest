"""Dedup, cluster same-story coverage across sources, and pre-rank before the LLM pass."""
from __future__ import annotations

import math
import re
from functools import lru_cache
from datetime import datetime, timezone

from .models import Item

_WORD_RE = re.compile(r"[a-z0-9][a-z0-9\-\.]+")
_STOP = {
    "the", "and", "for", "with", "from", "that", "this", "are", "was", "has", "have", "new", "how",
    "les", "des", "une", "pour", "dans", "sur", "avec", "est", "par", "aux", "via", "its", "into",
    "after", "over", "now", "you", "your", "what", "why", "who", "can", "will", "more", "about",
}


def _tokens(text: str) -> set[str]:
    return {w for w in _WORD_RE.findall(text.lower()) if w not in _STOP and len(w) > 2}


def _similar(a: Item, b: Item) -> bool:
    if a.cves and set(a.cves) & set(b.cves):
        return True
    ta, tb = _tokens(a.title), _tokens(b.title)
    if not ta or not tb:
        return False
    jaccard = len(ta & tb) / len(ta | tb)
    return jaccard >= 0.5


@lru_cache(maxsize=1024)
def _kw_pattern(kw: str) -> re.Pattern:
    # Word-boundary match so "apt" doesn't hit "adapt" nor "aws" hit "laws".
    kw = kw.lower()
    end = r"(?![a-z0-9])" if kw[-1].isalnum() else ""
    return re.compile(r"(?<![a-z0-9])" + re.escape(kw) + end)


def _keyword_hits(text: str, keywords: list[str]) -> int:
    return sum(1 for kw in keywords if _kw_pattern(kw).search(text))


def score_item(item: Item, cfg: dict, now: datetime) -> float:
    text = f"{item.title} {item.summary}".lower()
    boosts = cfg.get("boost_keywords", {})
    sec = _keyword_hits(text, boosts.get("security", []))
    infra = _keyword_hits(text, boosts.get("infra", []))
    stack = _keyword_hits(text, cfg.get("stack", []))
    penalty = _keyword_hits(text, cfg.get("penalty_keywords", []))

    score = item.weight * 2.0
    score += min(sec, 4) * 0.8 + min(infra, 4) * 0.6
    score += min(stack, 3) * 1.0
    score += 1.0 if item.cves else 0.0
    score += 1.2 * len(item.also_covered_by)  # several outlets = it matters
    score -= penalty * 2.5
    if item.extra.get("kev"):
        score += 4.0 + 4.0 * item.extra.get("epss", 0.0)
        if str(item.extra.get("ransomware", "")).lower() == "known":
            score += 1.5
    # freshness: gentle decay over ~2 days
    age_h = max((now - item.published).total_seconds() / 3600, 0)
    score *= math.exp(-age_h / 48)
    item.extra["stack_match"] = stack > 0
    item.extra["relevant"] = (sec + infra + stack) > 0
    return round(score, 3)


def dedupe_and_cluster(items: list[Item]) -> list[Item]:
    by_key: dict[str, Item] = {}
    for it in items:
        # Keep the version with the richer summary when the same URL appears twice.
        if it.key not in by_key or len(it.summary) > len(by_key[it.key].summary):
            by_key[it.key] = it
    unique = sorted(by_key.values(), key=lambda i: (-i.weight, i.published))
    clusters: list[Item] = []
    for it in unique:
        for head in clusters:
            if _similar(head, it):
                head.also_covered_by.append((it.source, it.url))
                head.cves = sorted(set(head.cves) | set(it.cves))
                break
        else:
            clusters.append(it)
    return clusters


def rank(items: list[Item], cfg: dict, seen: set[str], now: datetime | None = None) -> list[Item]:
    now = now or datetime.now(timezone.utc)
    fresh = [i for i in items if i.key not in seen]
    clustered = dedupe_and_cluster(fresh)
    kept: list[Item] = []
    for it in clustered:
        it.score = score_item(it, cfg, now)
        if it.extra.get("filter") and not it.extra.get("relevant"):
            continue  # generalist feed + no infra/sec keyword -> noise
        if it.score <= 0:
            continue
        kept.append(it)
    kept.sort(key=lambda i: i.score, reverse=True)
    return kept[: cfg.get("max_candidates", 160)]
