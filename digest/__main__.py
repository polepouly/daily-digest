"""CLI: python -m digest [--no-llm] [--no-notify] [--fixtures PATH]"""
from __future__ import annotations

import argparse
import json
import logging
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import yaml

from .collect import collect
from .fallback import heuristic_digest
from .models import Item
from .notify import send_all
from .rank import rank
from .render import human_date, render_all
from .state import load_seen, save_seen

ROOT = Path(__file__).resolve().parent.parent
log = logging.getLogger("digest")


def load_fixtures(path: Path) -> list[Item]:
    rows = json.loads(path.read_text())
    items = []
    for r in rows:
        r["published"] = datetime.fromisoformat(r["published"])
        items.append(Item(**r))
    return items


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Daily infra & security digest")
    ap.add_argument("--config", default=str(ROOT / "config.yaml"))
    ap.add_argument("--no-llm", action="store_true", help="heuristic digest, no API call")
    ap.add_argument("--no-notify", action="store_true", help="don't send Slack/Discord/Telegram/email")
    ap.add_argument("--no-state", action="store_true", help="ignore and don't update state/seen.json")
    ap.add_argument("--fixtures", help="JSON file of items instead of fetching feeds (testing)")
    ap.add_argument("--out", default=str(ROOT), help="output root (digests/, docs/, state/)")
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s")
    config = yaml.safe_load(Path(args.config).read_text())
    out = Path(args.out)
    now = datetime.now(timezone.utc)
    local_day = now.astimezone(ZoneInfo(config.get("timezone", "UTC")))

    raw = load_fixtures(Path(args.fixtures)) if args.fixtures else collect(config, now)
    log.info("collected %d raw items", len(raw))

    seen_path = out / "state" / "seen.json"
    seen = {} if args.no_state else load_seen(seen_path)
    candidates = rank(raw, config, set(seen), now)
    log.info("%d candidates after dedup/clustering/ranking", len(candidates))
    if not candidates:
        log.warning("nothing new to report — skipping")
        return 0

    digest = None
    use_llm = not args.no_llm and (os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN"))
    if use_llm:
        from .llm import write_digest
        try:
            digest = write_digest(candidates, config, human_date(local_day))
        except Exception as exc:  # never lose a day's digest because of the LLM
            log.error("LLM pass failed, falling back to heuristic digest: %s", exc)
    elif not args.no_llm:
        log.warning("no ANTHROPIC_API_KEY — using heuristic digest")
    if digest is None:
        digest = heuristic_digest(candidates)

    paths = render_all(digest, config, local_day, out, n_scanned=len(raw))
    for kind, p in paths.items():
        log.info("wrote %-8s %s", kind, p)

    if not args.no_state:
        keys = [i.key for i in raw]
        save_seen(seen_path, seen, keys, now)

    if not args.no_notify:
        send_all(digest, config, local_day.strftime("%Y-%m-%d"),
                 paths["html"].read_text(), paths["markdown"].read_text())
    return 0


if __name__ == "__main__":
    sys.exit(main())
