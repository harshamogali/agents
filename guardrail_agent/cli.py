"""Command line entry point: `python -m guardrail_agent [options]`."""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import sys

from .config import Settings
from .graph import run
from .llm import AnthropicGuardrailLLM


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="guardrail-agent", description=__doc__)
    p.add_argument("--feed", help="Feed URL or local RSS file (default: AWS What's New feed)")
    p.add_argument("--max-items", type=int, help="Max new feed items to process this run")
    p.add_argument("--lookback-days", type=int, help="Only consider items published in the last N days (0 = no limit)")
    p.add_argument("--model", help="Claude model id (default: claude-sonnet-5-6)")
    p.add_argument("--no-research", action="store_true", help="Skip the web research step")
    p.add_argument("--dry-run", action="store_true", help="Triage and plan only; write nothing")
    p.add_argument("--reprocess", action="store_true", help="Ignore the processed-items state file")
    p.add_argument("-v", "--verbose", action="store_true")
    args = p.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    for noisy in ("httpx", "httpcore", "anthropic"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    overrides = {
        k: v
        for k, v in {
            "max_items": args.max_items,
            "lookback_days": args.lookback_days,
            "model": args.model,
            "web_research": False if args.no_research else None,
        }.items()
        if v is not None
    }
    settings = dataclasses.replace(Settings(), **overrides)
    llm = AnthropicGuardrailLLM(model=settings.model, web_research=settings.web_research)

    summary = run(settings, llm, feed_source=args.feed, dry_run=args.dry_run, reprocess=args.reprocess)
    json.dump(summary, sys.stdout, indent=2)
    sys.stdout.write("\n")
    # Non-zero exit if anything failed, so CI surfaces it (successful outputs are still written).
    return 1 if summary["failed"] or summary["triage_errors"] else 0
