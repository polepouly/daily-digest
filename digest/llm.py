"""Editorial pass: Claude selects, merges, summarises and prioritises the candidates.

The model only ever references candidates by id; links are re-attached from our own
data afterwards, so the digest can't contain an invented URL.
"""
from __future__ import annotations

import json
import logging

import anthropic

from .models import Item

log = logging.getLogger(__name__)

SECTION_IDS = ["patch_now", "threats", "cloud_infra", "platform_devops", "releases", "deep_dives"]
SEVERITIES = ["critical", "high", "medium", "info"]

DIGEST_SCHEMA = {
    "type": "object",
    "properties": {
        "headline": {"type": "string"},
        "intro": {"type": "string"},
        "sections": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "enum": SECTION_IDS},
                    "items": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "title": {"type": "string"},
                                "summary": {"type": "string"},
                                "why_it_matters": {"type": "string"},
                                "action": {"type": "string"},
                                "severity": {"type": "string", "enum": SEVERITIES},
                                "tags": {"type": "array", "items": {"type": "string"}},
                                "source_ids": {"type": "array", "items": {"type": "string"}},
                            },
                            "required": ["title", "summary", "why_it_matters", "action",
                                         "severity", "tags", "source_ids"],
                            "additionalProperties": False,
                        },
                    },
                },
                "required": ["id", "items"],
                "additionalProperties": False,
            },
        },
    },
    "required": ["headline", "intro", "sections"],
    "additionalProperties": False,
}

SYSTEM_PROMPT = """\
You are the editor-in-chief of a daily briefing for infrastructure, SRE, platform and security
engineers. Readers are senior practitioners who have five minutes over coffee. Your job is to
turn a pile of raw feed items into the briefing they'd want: what happened, why it matters to
someone running production systems, and what to do about it.

Editorial rules:
- Be selective. Aim for 12 to 22 items in total. Skip marketing, product fluff, funding news,
  listicles, generic "best practices" posts, and anything a senior SRE or security engineer would
  not care about. Fewer, better items beat exhaustive coverage.
- Merge candidates that cover the same story into one item and list every relevant candidate id
  in source_ids (most authoritative first: vendor advisory / CERT / CISA before press).
- Only state facts present in the candidates. Never invent CVE numbers, versions, CVSS scores,
  dates or vendor names. If a detail is not in the input, leave it out.
- summary: 2 to 3 dense sentences — the facts. why_it_matters: one sentence on the concrete
  impact for people running infrastructure. action: one imperative sentence (patch to X, rotate
  Y, check Z, read before upgrading) or an empty string when there is nothing to do.
- severity: critical = exploited in the wild or trivially exploitable on widely deployed
  internet-facing software; high = serious and likely to matter this week; medium = worth
  knowing; info = context, releases, reading.
- Sections:
  patch_now: vulnerabilities to act on now (KEV entries, exploited bugs, critical advisories).
    Group several low-profile KEV entries into a single item rather than one item each.
  threats: campaigns, breaches, ransomware, threat actors, supply-chain attacks.
  cloud_infra: cloud providers, networking, CDN/DNS, outages and post-mortems, Linux.
  platform_devops: Kubernetes, containers, IaC, CI/CD, observability, databases.
  releases: notable releases and deprecations of infra tools (skip patch releases with nothing
    noteworthy).
  deep_dives: research and long-form technical write-ups worth reading in full.
  Omit a section if nothing qualifies. Order items in each section by importance.
- tags: 1 to 4 short lowercase tags (product or theme, e.g. "kubernetes", "aws", "ransomware").
- Candidates marked stack_match touch the reader's own stack: prefer them when choosing between
  items of similar weight, and say so in why_it_matters when relevant.
- headline: one punchy line (max ~110 characters) that captures the most important story.
  intro: 2 to 3 sentences, "ce qu'il faut retenir aujourd'hui" — the big picture of the day.
- Write everything (headline, intro, titles, summaries, actions) in the language given in the
  request. Keep product names, CVE ids and technical terms in their original form.
"""


def _candidate_payload(items: list[Item]) -> tuple[str, dict[str, Item]]:
    by_id: dict[str, Item] = {}
    lines = []
    for n, it in enumerate(items, 1):
        cid = f"c{n}"
        by_id[cid] = it
        row = {
            "id": cid,
            "source": it.source,
            "category": it.category,
            "title": it.title,
            "summary": it.summary,
            "published": it.published.strftime("%Y-%m-%d %H:%M UTC"),
            "also_covered_by": [s for s, _ in it.also_covered_by],
        }
        if it.cves:
            row["cves"] = it.cves
        if it.extra.get("stack_match"):
            row["stack_match"] = True
        for k in ("kev", "epss", "percentile", "ransomware", "due_date"):
            if k in it.extra:
                row[k] = it.extra[k]
        lines.append(json.dumps(row, ensure_ascii=False))
    return "\n".join(lines), by_id


def write_digest(items: list[Item], config: dict, date_label: str) -> dict:
    """Return the editorial digest as a dict matching DIGEST_SCHEMA, with source_ids resolved."""
    llm_cfg = config.get("llm", {})
    payload, by_id = _candidate_payload(items)
    stack = ", ".join(config.get("stack", [])) or "(not specified)"
    user_msg = (
        f"Date: {date_label}\nLanguage: {config.get('language', 'fr')}\n"
        f"Reader's stack: {stack}\n\n"
        f"{len(items)} candidate items, one JSON object per line, pre-sorted by a heuristic score:\n\n"
        f"{payload}"
    )

    client = anthropic.Anthropic()
    try:
        with client.beta.messages.stream(
            model=llm_cfg.get("model", "claude-opus-5-5"),
            max_tokens=int(llm_cfg.get("max_tokens", 32000)),
            # Security news can trip safety classifiers; let the API re-run a declined
            # request on the recommended fallback model instead of failing the run.
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            system=[{"type": "text", "text": SYSTEM_PROMPT, "cache_control": {"type": "ephemeral"}}],
            output_config={
                "effort": llm_cfg.get("effort", "medium"),
                "format": {"type": "json_schema", "schema": DIGEST_SCHEMA},
            },
            messages=[{"role": "user", "content": user_msg}],
        ) as stream:
            response = stream.get_final_message()
    except anthropic.AuthenticationError as exc:
        raise RuntimeError("Anthropic authentication failed — check ANTHROPIC_API_KEY") from exc
    except anthropic.RateLimitError as exc:
        raise RuntimeError("Anthropic rate limit hit even after retries") from exc
    except anthropic.APIStatusError as exc:
        raise RuntimeError(f"Anthropic API error {exc.status_code}: {exc.message}") from exc
    except anthropic.APIConnectionError as exc:
        raise RuntimeError("Could not reach the Anthropic API") from exc

    if response.stop_reason == "refusal":
        category = getattr(response.stop_details, "category", None) if response.stop_details else None
        raise RuntimeError(f"Model declined to write the digest (category={category})")
    if response.stop_reason == "max_tokens":
        raise RuntimeError("Digest truncated (max_tokens reached) — raise llm.max_tokens")

    text = next(b.text for b in response.content if b.type == "text")
    digest = json.loads(text)
    log.info("LLM usage: in=%s out=%s cache_read=%s (message %s)",
             response.usage.input_tokens, response.usage.output_tokens,
             getattr(response.usage, "cache_read_input_tokens", None), response.id)
    return resolve_sources(digest, by_id)


def resolve_sources(digest: dict, by_id: dict[str, Item]) -> dict:
    """Swap candidate ids for real (source, url) pairs; drop items whose ids are all unknown."""
    for section in digest.get("sections", []):
        resolved_items = []
        for entry in section.get("items", []):
            links, cves, stack, extra = [], set(), False, {}
            seen_urls: set[str] = set()
            for cid in entry.get("source_ids", []):
                it = by_id.get(cid)
                if it is None:
                    continue
                for src, url in [(it.source, it.url), *it.also_covered_by]:
                    if url not in seen_urls:
                        seen_urls.add(url)
                        links.append({"source": src, "url": url})
                cves |= set(it.cves)
                stack = stack or bool(it.extra.get("stack_match"))
                if it.extra.get("kev") and it.cves:
                    extra.setdefault("kev", []).append(
                        {"cve": it.cves[0], "epss": it.extra.get("epss"),
                         "percentile": it.extra.get("percentile"), "due_date": it.extra.get("due_date")})
            if not links:
                log.warning("dropping item with unknown source ids: %s", entry.get("title"))
                continue
            entry.pop("source_ids", None)
            entry.update(links=links[:6], cves=sorted(cves), stack_match=stack, **extra)
            resolved_items.append(entry)
        section["items"] = resolved_items
    digest["sections"] = [s for s in digest.get("sections", []) if s["items"]]
    return digest
