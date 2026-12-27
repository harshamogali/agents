"""Runtime settings, read from environment variables with sensible defaults."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

DEFAULT_FEED_URL = "https://aws.amazon.com/about-aws/whats-new/recent/feed/"


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    feed_url: str = field(default_factory=lambda: os.getenv("AWS_WHATS_NEW_FEED_URL", DEFAULT_FEED_URL))
    model: str = field(default_factory=lambda: os.getenv("GUARDRAIL_AGENT_MODEL", "claude-sonnet-5-6"))
    guardrails_dir: Path = field(
        default_factory=lambda: Path(os.getenv("GUARDRAIL_AGENT_OUTPUT_DIR", REPO_ROOT / "guardrails"))
    )
    state_file: Path = field(
        default_factory=lambda: Path(os.getenv("GUARDRAIL_AGENT_STATE_FILE", REPO_ROOT / "state" / "processed_items.json"))
    )
    # Upper bound on feed items handled in one run (keeps cost predictable).
    max_items: int = field(default_factory=lambda: int(os.getenv("GUARDRAIL_AGENT_MAX_ITEMS", "25")))
    # Only items published within this window are considered.
    lookback_days: int = field(default_factory=lambda: int(os.getenv("GUARDRAIL_AGENT_LOOKBACK_DAYS", "2")))
    # Generate -> validate attempts per resource before giving up.
    max_attempts: int = field(default_factory=lambda: int(os.getenv("GUARDRAIL_AGENT_MAX_ATTEMPTS", "3")))
    # Ground generation in current AWS docs via Claude's web search / fetch tools.
    web_research: bool = field(default_factory=lambda: _env_bool("GUARDRAIL_AGENT_WEB_RESEARCH", True))
    # Parallel LLM calls inside the graph.
    max_concurrency: int = field(default_factory=lambda: int(os.getenv("GUARDRAIL_AGENT_MAX_CONCURRENCY", "4")))
