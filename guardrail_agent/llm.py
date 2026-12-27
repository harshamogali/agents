"""Thin wrapper over the Anthropic SDK for the three LLM steps of the graph.

The graph only depends on the `GuardrailLLM` protocol, so tests can swap in a fake.
"""

from __future__ import annotations

import json
import logging
from typing import Protocol, TypeVar

import anthropic
from pydantic import BaseModel

from . import prompts
from .schemas import FeedItem, GuardrailSet, GuardrailTask, TriageDecision

log = logging.getLogger(__name__)

T = TypeVar("T", bound=BaseModel)

FALLBACK_BETA = "server-side-fallback-2026-07-01"
AWS_DOMAINS = ["aws.amazon.com", "docs.aws.amazon.com", "repost.aws"]
MAX_CONTINUATIONS = 5


class LLMError(RuntimeError):
    """The model declined or returned an unusable response."""


class GuardrailLLM(Protocol):
    def triage(self, item: FeedItem) -> TriageDecision: ...

    def research(self, task: GuardrailTask) -> str: ...

    def generate(
        self, task: GuardrailTask, research_notes: str, existing: str | None, previous: GuardrailSet | None, issues: list[str]
    ) -> GuardrailSet: ...


def _item_block(item: FeedItem) -> str:
    return (
        f"Title: {item.title}\n"
        f"Published: {item.published or 'unknown'}\n"
        f"Link: {item.link}\n"
        f"Categories: {', '.join(item.categories) or 'none'}\n"
        f"Summary: {item.summary}"
    )


class AnthropicGuardrailLLM:
    def __init__(self, model: str = "claude-sonnet-5-6", web_research: bool = True, client: anthropic.Anthropic | None = None):
        self.model = model
        self.web_research = web_research
        self.client = client or anthropic.Anthropic()

    # -- helpers ----------------------------------------------------------

    def _parse(self, *, system: str, messages: list[dict], schema: type[T], effort: str, max_tokens: int) -> T:
        # Streaming avoids HTTP timeouts on long, high-effort generations.
        with self.client.beta.messages.stream(
            model=self.model,
            max_tokens=max_tokens,
            system=[{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            messages=messages,
            output_format=schema,
            output_config={"effort": effort},
            betas=[FALLBACK_BETA],
            fallbacks="default",
        ) as stream:
            response = stream.get_final_message()

        if response.stop_reason == "refusal":
            details = getattr(response, "stop_details", None)
            raise LLMError(f"model declined (category={getattr(details, 'category', None)}), request_id={response._request_id}")
        if response.stop_reason == "max_tokens":
            raise LLMError(f"response truncated at max_tokens={max_tokens}, request_id={response._request_id}")
        parsed = response.parsed_output
        if parsed is None:
            raise LLMError(f"no structured output returned, request_id={response._request_id}")
        return parsed

    # -- steps ------------------------------------------------------------

    def triage(self, item: FeedItem) -> TriageDecision:
        return self._parse(
            system=prompts.TRIAGE_SYSTEM,
            messages=[{"role": "user", "content": f"Announcement:\n{_item_block(item)}"}],
            schema=TriageDecision,
            effort="low",
            max_tokens=8000,
        )

    def research(self, task: GuardrailTask) -> str:
        if not self.web_research:
            return ""
        sources = "\n\n".join(_item_block(s) for s in task.sources)
        messages: list[dict] = [
            {
                "role": "user",
                "content": (
                    f"Service: {task.service_name}\nResource: {task.resource.display_name} ({task.resource.resource_type})\n\n"
                    f"Announcements:\n{sources}"
                ),
            }
        ]
        tools = [
            {"type": "web_search_20260209", "name": "web_search", "max_uses": 6, "allowed_domains": AWS_DOMAINS},
            {"type": "web_fetch_20260209", "name": "web_fetch", "max_uses": 8, "allowed_domains": AWS_DOMAINS},
        ]
        response = None
        for _ in range(MAX_CONTINUATIONS):
            with self.client.beta.messages.stream(
                model=self.model,
                max_tokens=32000,
                system=prompts.RESEARCH_SYSTEM,
                messages=messages,
                tools=tools,
                output_config={"effort": "medium"},
                betas=[FALLBACK_BETA],
                fallbacks="default",
            ) as stream:
                response = stream.get_final_message()
            if response.stop_reason != "pause_turn":
                break
            # Server-side tool loop paused: resend with the partial assistant turn to resume.
            messages = [messages[0], {"role": "assistant", "content": response.content}]

        if response is None or response.stop_reason == "refusal":
            log.warning("research declined for %s; continuing without notes", task.resource.resource_type)
            return ""
        return "\n".join(b.text for b in response.content if b.type == "text").strip()

    def generate(
        self,
        task: GuardrailTask,
        research_notes: str,
        existing: str | None,
        previous: GuardrailSet | None,
        issues: list[str],
    ) -> GuardrailSet:
        sources = "\n\n".join(_item_block(s) for s in task.sources)
        parts = [
            f"Write the guardrail set for this resource.\n\nService: {task.service_name}\n"
            f"Resource: {task.resource.display_name} ({task.resource.resource_type})",
            f"<announcements>\n{sources}\n</announcements>",
            f"<research_notes>\n{research_notes or 'No research notes available; rely on documented AWS behavior and flag uncertainty.'}\n</research_notes>",
        ]
        if existing:
            parts.append(
                "Guardrails already exist for this resource. Update them to account for the announcement, "
                f"keep control ids stable where the control is unchanged.\n<existing_guardrails>\n{existing}\n</existing_guardrails>"
            )
        messages: list[dict] = [{"role": "user", "content": "\n\n".join(parts)}]
        if previous is not None and issues:
            messages += [
                {"role": "assistant", "content": previous.model_dump_json()},
                {"role": "user", "content": prompts.GUARDRAIL_FEEDBACK.format(issues="\n".join(f"- {i}" for i in issues))},
            ]
        return self._parse(
            system=prompts.GUARDRAIL_SYSTEM,
            messages=messages,
            schema=GuardrailSet,
            effort="high",
            max_tokens=64000,
        )


def dump_existing(path) -> str | None:
    """Return a compact JSON string of an existing guardrail.json, if present."""
    try:
        return json.dumps(json.loads(path.read_text()).get("guardrails"), separators=(",", ":"))
    except (FileNotFoundError, json.JSONDecodeError, AttributeError):
        return None
