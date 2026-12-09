"""Render the digest to Markdown, HTML (GitHub Pages) and an RSS feed of past issues."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from email.utils import format_datetime
from pathlib import Path
from xml.sax.saxutils import escape

from jinja2 import Environment, FileSystemLoader

SECTION_META = {
    "patch_now": ("🚨", "À patcher maintenant"),
    "threats": ("🕵️", "Menaces & incidents"),
    "cloud_infra": ("☁️", "Cloud & Infra"),
    "platform_devops": ("⚙️", "Platform, K8s & DevOps"),
    "releases": ("📦", "Releases & changements"),
    "deep_dives": ("📚", "À lire en profondeur"),
}
SEVERITY_META = {
    "critical": ("🔴", "critique"),
    "high": ("🟠", "élevé"),
    "medium": ("🟡", "moyen"),
    "info": ("🔵", "info"),
}
MONTHS_FR = ["janvier", "février", "mars", "avril", "mai", "juin", "juillet", "août",
             "septembre", "octobre", "novembre", "décembre"]
DAYS_FR = ["lundi", "mardi", "mercredi", "jeudi", "vendredi", "samedi", "dimanche"]

TEMPLATES = Path(__file__).resolve().parent.parent / "templates"


def human_date(d: datetime) -> str:
    return f"{DAYS_FR[d.weekday()]} {d.day} {MONTHS_FR[d.month - 1]} {d.year}"


def _env() -> Environment:
    env = Environment(loader=FileSystemLoader(TEMPLATES),
                      autoescape=lambda name: bool(name) and name.endswith(".html.j2"),
                      trim_blocks=True, lstrip_blocks=True)
    env.globals.update(SECTION_META=SECTION_META, SEVERITY_META=SEVERITY_META)
    env.filters["pct"] = lambda v: "" if v is None else f"{v * 100:.1f}%"
    return env


def stats(digest: dict) -> dict:
    items = [i for s in digest["sections"] for i in s["items"]]
    return {
        "count": len(items),
        "critical": sum(1 for i in items if i["severity"] == "critical"),
        "stack": sum(1 for i in items if i.get("stack_match")),
        "sources": len({l["source"] for i in items for l in i["links"]}),
    }


def render_all(digest: dict, config: dict, day: datetime, root: Path, n_scanned: int) -> dict[str, Path]:
    env = _env()
    slug = day.strftime("%Y-%m-%d")
    ctx = {
        "d": digest, "config": config, "slug": slug, "date_human": human_date(day),
        "stats": stats(digest), "scanned": n_scanned,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    }
    out: dict[str, Path] = {}

    md_path = root / "digests" / f"{slug}.md"
    md_path.parent.mkdir(parents=True, exist_ok=True)
    md_path.write_text(env.get_template("digest.md.j2").render(**ctx))
    out["markdown"] = md_path

    json_path = root / "digests" / f"{slug}.json"
    json_path.write_text(json.dumps({"date": slug, **digest}, ensure_ascii=False, indent=2))
    out["json"] = json_path

    docs = root / "docs"
    html = env.get_template("digest.html.j2").render(**ctx)
    (docs / "d").mkdir(parents=True, exist_ok=True)
    (docs / "d" / f"{slug}.html").write_text(html)
    out["html"] = docs / "d" / f"{slug}.html"

    archive = sorted((root / "digests").glob("*.json"), reverse=True)
    issues = []
    for p in archive[:60]:
        data = json.loads(p.read_text())
        issues.append({"date": data["date"], "headline": data.get("headline", ""),
                       "human": human_date(datetime.strptime(data["date"], "%Y-%m-%d"))})
    (docs / "index.html").write_text(
        env.get_template("index.html.j2").render(issues=issues, config=config))
    (docs / ".nojekyll").touch()
    (docs / "feed.xml").write_text(_rss(issues, config))
    out["index"] = docs / "index.html"
    return out


def _rss(issues: list[dict], config: dict) -> str:
    base = config.get("site_url", "").rstrip("/")
    entries = []
    for it in issues[:30]:
        link = f"{base}/d/{it['date']}.html"
        pub = format_datetime(datetime.strptime(it["date"], "%Y-%m-%d").replace(hour=6, tzinfo=timezone.utc))
        entries.append(
            f"<item><title>{escape(it['date'] + ' — ' + it['headline'])}</title>"
            f"<link>{escape(link)}</link><guid>{escape(link)}</guid><pubDate>{pub}</pubDate></item>")
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0"><channel>'
        f"<title>{escape(config.get('title', 'Daily Digest'))}</title><link>{escape(base or '/')}</link>"
        "<description>Digest quotidien infra &amp; sécurité</description>"
        + "".join(entries) + "</channel></rss>\n")
