"""Collect items from RSS/Atom feeds and the CISA KEV catalog (+ EPSS enrichment)."""
from __future__ import annotations

import html
import logging
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from calendar import timegm

import feedparser
import requests

from .models import Item

log = logging.getLogger(__name__)

USER_AGENT = "daily-digest/1.0 (+RSS aggregator)"
TIMEOUT = 20
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")


def clean_text(raw: str, limit: int = 700) -> str:
    text = _WS_RE.sub(" ", html.unescape(_TAG_RE.sub(" ", raw or ""))).strip()
    return text if len(text) <= limit else text[: limit - 1].rsplit(" ", 1)[0] + "…"


def _entry_date(entry) -> datetime | None:
    for key in ("published_parsed", "updated_parsed", "created_parsed"):
        value = entry.get(key)
        if value:
            return datetime.fromtimestamp(timegm(value), tz=timezone.utc)
    return None


def fetch_feed(feed: dict, since: datetime, session: requests.Session) -> list[Item]:
    try:
        resp = session.get(feed["url"], timeout=TIMEOUT)
        resp.raise_for_status()
    except requests.RequestException as exc:
        log.warning("feed %s failed: %s", feed["name"], exc)
        return []
    parsed = feedparser.parse(resp.content)
    items: list[Item] = []
    for entry in parsed.entries:
        published = _entry_date(entry)
        link = entry.get("link")
        title = clean_text(entry.get("title", ""), 300)
        if not link or not link.startswith(("http://", "https://")) or not title:
            continue
        if published is None or published < since:
            continue
        summary = entry.get("summary") or ""
        if not summary and entry.get("content"):
            summary = entry["content"][0].get("value", "")
        items.append(
            Item(
                title=title,
                url=link,
                source=feed["name"],
                category=feed.get("category", "misc"),
                published=published,
                summary=clean_text(summary),
                weight=float(feed.get("weight", 1.0)),
                extra={"filter": bool(feed.get("filter", False))},
            )
        )
    log.info("feed %-28s %3d items", feed["name"], len(items))
    return items


def fetch_all_feeds(feeds: list[dict], since: datetime) -> list[Item]:
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    with ThreadPoolExecutor(max_workers=12) as pool:
        results = pool.map(lambda f: fetch_feed(f, since, session), feeds)
    return [item for batch in results for item in batch]


def fetch_epss(cves: list[str], epss_url: str) -> dict[str, dict]:
    """Return {CVE: {"epss": float, "percentile": float}} — best effort."""
    out: dict[str, dict] = {}
    for i in range(0, len(cves), 100):
        chunk = cves[i : i + 100]
        try:
            resp = requests.get(epss_url, params={"cve": ",".join(chunk)}, timeout=TIMEOUT,
                                headers={"User-Agent": USER_AGENT})
            resp.raise_for_status()
            for row in resp.json().get("data", []):
                out[row["cve"].upper()] = {"epss": float(row["epss"]), "percentile": float(row["percentile"])}
        except (requests.RequestException, ValueError, KeyError) as exc:
            log.warning("EPSS lookup failed: %s", exc)
    return out


def fetch_kev(cfg: dict, since: datetime) -> list[Item]:
    """New entries in CISA's Known Exploited Vulnerabilities catalog."""
    try:
        resp = requests.get(cfg["url"], timeout=TIMEOUT, headers={"User-Agent": USER_AGENT})
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
    except (requests.RequestException, ValueError) as exc:
        log.warning("KEV fetch failed: %s", exc)
        return []
    # dateAdded has day granularity: keep everything added on or after the window's start day.
    since_day = since.date()
    items: list[Item] = []
    for v in vulns:
        try:
            added = datetime.strptime(v["dateAdded"], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except (KeyError, ValueError):
            continue
        if added.date() < since_day:
            continue
        cve = v["cveID"].upper()
        title = f"[KEV] {cve} — {v.get('vendorProject', '')} {v.get('product', '')}: {v.get('vulnerabilityName', '')}"
        summary = clean_text(
            f"{v.get('shortDescription', '')} Action requise: {v.get('requiredAction', '')} "
            f"Échéance agences US: {v.get('dueDate', '?')}. "
            f"Ransomware connu: {v.get('knownRansomwareCampaignUse', 'Unknown')}."
        )
        items.append(
            Item(
                title=title,
                url=f"https://nvd.nist.gov/vuln/detail/{cve}",
                source="CISA KEV",
                category="kev",
                published=added,
                summary=summary,
                weight=2.0,
                cves=[cve],
                extra={
                    "kev": True,
                    "vendor": v.get("vendorProject"),
                    "product": v.get("product"),
                    "due_date": v.get("dueDate"),
                    "ransomware": v.get("knownRansomwareCampaignUse"),
                },
            )
        )
    if items:
        epss = fetch_epss([i.cves[0] for i in items], cfg["epss_url"])
        for it in items:
            if it.cves[0] in epss:
                it.extra.update(epss[it.cves[0]])
    log.info("KEV: %d new entries", len(items))
    return items


def collect(config: dict, now: datetime | None = None) -> list[Item]:
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(hours=config.get("lookback_hours", 30))
    items = fetch_all_feeds(config["feeds"], since)
    if config.get("kev", {}).get("enabled"):
        items += fetch_kev(config["kev"], since)
    return items
