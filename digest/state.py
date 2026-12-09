"""Remember which items were already published so they never show up twice."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

RETENTION_DAYS = 21


def load_seen(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError:
        return {}


def save_seen(path: Path, seen: dict[str, str], new_keys: list[str], now: datetime | None = None) -> None:
    now = now or datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=RETENTION_DAYS)).isoformat()
    stamp = now.isoformat()
    merged = {k: v for k, v in seen.items() if v >= cutoff}
    merged.update({k: stamp for k in new_keys})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(merged, indent=0, sort_keys=True))
