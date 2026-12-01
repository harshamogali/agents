"""AWS What's New RSS feed reader."""

from __future__ import annotations

import html
import re
from datetime import datetime, timezone
from time import struct_time

import feedparser

from .schemas import FeedItem

_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
USER_AGENT = "aws-guardrail-agent/0.1 (+rss reader)"


def _clean(text: str) -> str:
    return _WS_RE.sub(" ", html.unescape(_TAG_RE.sub(" ", text or ""))).strip()


def _iso(parsed: struct_time | None) -> str | None:
    if not parsed:
        return None
    return datetime(*parsed[:6], tzinfo=timezone.utc).isoformat()


def parse_feed(source: str) -> list[FeedItem]:
    """Parse a feed from a URL, a local path, or a raw XML string."""
    parsed = feedparser.parse(source, agent=USER_AGENT)
    if parsed.bozo and not parsed.entries:
        raise RuntimeError(f"Could not read RSS feed {source!r}: {parsed.bozo_exception}")

    items: list[FeedItem] = []
    for entry in parsed.entries:
        link = entry.get("link", "")
        guid = entry.get("id") or link
        if not guid:
            continue
        items.append(
            FeedItem(
                guid=guid,
                title=_clean(entry.get("title", "")),
                link=link,
                published=_iso(entry.get("published_parsed") or entry.get("updated_parsed")),
                summary=_clean(entry.get("summary", ""))[:4000],
                categories=[c.strip() for t in entry.get("tags", []) for c in (t.get("term") or "").split(",") if c.strip()],
            )
        )
    return items
