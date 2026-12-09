from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

_TRACKING_PARAMS = re.compile(r"^(utm_|fbclid|gclid|mc_|ref$|source$|_hs)")


def normalize_url(url: str) -> str:
    """Canonical form used for dedup: no tracking params, no fragment, no trailing slash."""
    parts = urlsplit(url.strip())
    query = [(k, v) for k, v in parse_qsl(parts.query) if not _TRACKING_PARAMS.match(k)]
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower().removeprefix("www."), path, urlencode(query), ""))


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)


@dataclass
class Item:
    title: str
    url: str
    source: str
    category: str
    published: datetime
    summary: str = ""
    weight: float = 1.0
    score: float = 0.0
    cves: list[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)  # KEV / EPSS metadata, etc.
    also_covered_by: list[tuple[str, str]] = field(default_factory=list)  # (source, url)

    @property
    def key(self) -> str:
        return hashlib.sha1(normalize_url(self.url).encode()).hexdigest()[:16]

    def __post_init__(self) -> None:
        if not self.cves:
            found = CVE_RE.findall(f"{self.title} {self.summary}")
            self.cves = sorted({c.upper() for c in found})
