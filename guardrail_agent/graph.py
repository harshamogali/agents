"""LangGraph definition.

    START
      -> fetch_feed            read the AWS What's New RSS feed
      -> select_new            drop items already processed / outside the lookback window
      -> triage_item (xN)      fan-out: is this a new service/resource or security-relevant change?
      -> plan_tasks            dedupe into one task per (service, resource type)
      -> guardrail_worker (xM) fan-out subgraph: research -> generate -> validate -> retry/accept
      -> write_outputs         write guardrails/<service>/<resource>/ and indexes
      -> finalize              record processed items
    END
"""

from __future__ import annotations

import logging
import operator
from pathlib import Path
from typing import Annotated, Any, TypedDict

from datetime import datetime, timedelta, timezone

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from .config import Settings
from .feed import parse_feed
from .llm import GuardrailLLM, dump_existing
from .schemas import FeedItem, GuardrailResult, GuardrailSet, GuardrailTask, TriageDecision
from .store import ProcessedStore
from .validate import validate_guardrails
from .writer import rebuild_indexes, resource_dir, slugify, write_result

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# State
# ---------------------------------------------------------------------------


class Triaged(TypedDict):
    item: FeedItem
    decision: TriageDecision | None
    error: str | None


class Failure(TypedDict):
    task: GuardrailTask
    error: str


class AgentState(TypedDict, total=False):
    feed_items: list[FeedItem]
    new_items: list[FeedItem]
    triaged: Annotated[list[Triaged], operator.add]
    tasks: list[GuardrailTask]
    results: Annotated[list[GuardrailResult], operator.add]
    failures: Annotated[list[Failure], operator.add]
    written: list[str]
    summary: dict[str, Any]


class WorkerInput(TypedDict):
    task: GuardrailTask


class WorkerOutput(TypedDict, total=False):
    results: Annotated[list[GuardrailResult], operator.add]
    failures: Annotated[list[Failure], operator.add]


class WorkerState(WorkerInput, WorkerOutput, total=False):
    research_notes: str
    existing: str | None
    draft: GuardrailSet | None
    issues: list[str]
    attempts: int
    error: str | None


# ---------------------------------------------------------------------------
# Worker subgraph: research -> generate -> validate (loop) -> accept | reject
# ---------------------------------------------------------------------------


def build_worker(settings: Settings, llm: GuardrailLLM):
    def research(state: WorkerState) -> dict:
        task = state["task"]
        existing = dump_existing(resource_dir(settings.guardrails_dir, task.service_slug, task.resource.resource_type) / "guardrail.json")
        try:
            notes = llm.research(task)
        except Exception as e:  # research is best-effort
            log.warning("research failed for %s: %s", task.resource.resource_type, e)
            notes = ""
        return {"research_notes": notes, "existing": existing, "attempts": 0, "issues": [], "draft": None, "error": None}

    def generate(state: WorkerState) -> dict:
        task = state["task"]
        attempt = state.get("attempts", 0) + 1
        log.info("generating guardrails for %s (attempt %d)", task.resource.resource_type, attempt)
        try:
            draft = llm.generate(task, state.get("research_notes", ""), state.get("existing"), state.get("draft"), state.get("issues", []))
        except Exception as e:
            return {"attempts": attempt, "error": f"{type(e).__name__}: {e}"}
        return {"attempts": attempt, "draft": draft, "error": None}

    def check(state: WorkerState) -> dict:
        draft = state.get("draft")
        if draft is None:
            return {"issues": []}
        issues = validate_guardrails(draft)
        expected = state["task"].resource.resource_type
        if draft.resource_type != expected:
            issues.append(f"resource_type must be '{expected}', got '{draft.resource_type}'.")
        if issues:
            log.info("validation found %d issue(s) for %s", len(issues), expected)
        return {"issues": issues}

    def route(state: WorkerState) -> str:
        if state.get("error"):
            return "reject"
        if not state.get("issues"):
            return "accept"
        return "generate" if state["attempts"] < settings.max_attempts else "reject"

    def accept(state: WorkerState) -> dict:
        return {
            "results": [
                GuardrailResult(
                    task=state["task"],
                    guardrails=state["draft"],
                    attempts=state["attempts"],
                    research_notes=state.get("research_notes", ""),
                )
            ]
        }

    def reject(state: WorkerState) -> dict:
        reason = state.get("error") or "validation failed after {} attempts: {}".format(
            state.get("attempts"), "; ".join(state.get("issues", []))
        )
        log.warning("giving up on %s: %s", state["task"].resource.resource_type, reason)
        return {"failures": [Failure(task=state["task"], error=reason)]}

    g = StateGraph(WorkerState, input_schema=WorkerInput, output_schema=WorkerOutput)
    g.add_node("research", research)
    g.add_node("generate", generate)
    g.add_node("check", check)
    g.add_node("accept", accept)
    g.add_node("reject", reject)
    g.add_edge(START, "research")
    g.add_edge("research", "generate")
    g.add_edge("generate", "check")
    g.add_conditional_edges("check", route, ["generate", "accept", "reject"])
    g.add_edge("accept", END)
    g.add_edge("reject", END)
    return g.compile()


# ---------------------------------------------------------------------------
# Main graph
# ---------------------------------------------------------------------------


def build_graph(
    settings: Settings,
    llm: GuardrailLLM,
    *,
    feed_source: str | None = None,
    dry_run: bool = False,
    reprocess: bool = False,
):
    store = ProcessedStore(settings.state_file)

    def fetch_feed(_: AgentState) -> dict:
        source = feed_source or settings.feed_url
        items = parse_feed(source)
        log.info("fetched %d feed items from %s", len(items), source)
        return {"feed_items": items}

    def select_new(state: AgentState) -> dict:
        cutoff = datetime.now(timezone.utc) - timedelta(days=settings.lookback_days)
        fresh = []
        for it in state["feed_items"]:
            if not reprocess and it.guid in store:
                continue
            if it.published and settings.lookback_days > 0 and datetime.fromisoformat(it.published) < cutoff:
                continue
            fresh.append(it)
        fresh.sort(key=lambda i: i.published or "")
        selected = fresh[: settings.max_items]
        log.info("%d new item(s); processing %d", len(fresh), len(selected))
        return {"new_items": selected}

    def route_triage(state: AgentState):
        items = state.get("new_items", [])
        return [Send("triage_item", {"item": it}) for it in items] if items else "finalize"

    def triage_item(payload: dict) -> dict:
        item: FeedItem = payload["item"]
        try:
            decision = llm.triage(item)
            log.info("triage %-5s %s | %s", decision.generate_guardrails, decision.change_type, item.title)
            return {"triaged": [Triaged(item=item, decision=decision, error=None)]}
        except Exception as e:
            log.warning("triage failed for %s: %s", item.title, e)
            return {"triaged": [Triaged(item=item, decision=None, error=f"{type(e).__name__}: {e}")]}

    def plan_tasks(state: AgentState) -> dict:
        tasks: dict[tuple[str, str], GuardrailTask] = {}
        for t in state.get("triaged", []):
            d = t["decision"]
            if not d or not d.generate_guardrails:
                continue
            service_slug = slugify(d.service_slug or d.service_name)
            for res in d.resources:
                key = (service_slug, res.resource_type)
                if key in tasks:
                    tasks[key].sources.append(t["item"])
                else:
                    tasks[key] = GuardrailTask(service_name=d.service_name, service_slug=service_slug, resource=res, sources=[t["item"]])
        log.info("planned %d guardrail task(s)", len(tasks))
        return {"tasks": list(tasks.values())}

    def route_workers(state: AgentState):
        tasks = state.get("tasks", [])
        if dry_run or not tasks:
            return "write_outputs"
        return [Send("guardrail_worker", {"task": t}) for t in tasks]

    def write_outputs(state: AgentState) -> dict:
        if dry_run:
            return {"written": []}
        written: list[str] = []
        for r in state.get("results", []):
            written += [str(p) for p in write_result(settings.guardrails_dir, r)]
        if state.get("results"):
            rebuild_indexes(settings.guardrails_dir)
        return {"written": written}

    def finalize(state: AgentState) -> dict:
        results = state.get("results", [])
        failures = state.get("failures", [])
        out_by_guid: dict[str, list[str]] = {}
        for r in results:
            path = resource_dir(settings.guardrails_dir, r.task.service_slug, r.guardrails.resource_type)
            for s in r.task.sources:
                out_by_guid.setdefault(s.guid, []).append(str(path.relative_to(settings.guardrails_dir.parent)))
        failed_guids = {s.guid for f in failures for s in f["task"].sources}

        for t in state.get("triaged", []):
            item, d = t["item"], t["decision"]
            if t["error"] or item.guid in failed_guids:
                continue  # leave unmarked so the next run retries it
            if d and d.generate_guardrails:
                store.mark(item.guid, title=item.title, status="guardrails_generated", detail=d.reason, outputs=out_by_guid.get(item.guid, []))
            elif d:
                store.mark(item.guid, title=item.title, status="skipped", detail=f"{d.change_type}: {d.reason}")
        if not dry_run:
            store.save()

        summary = {
            "feed_items": len(state.get("feed_items", [])),
            "new_items": len(state.get("new_items", [])),
            "relevant_items": sum(1 for t in state.get("triaged", []) if t["decision"] and t["decision"].generate_guardrails),
            "triage_errors": [t["item"].title for t in state.get("triaged", []) if t["error"]],
            "planned_tasks": [f"{t.service_slug}/{t.resource.resource_type}" for t in state.get("tasks", [])],
            "generated": [f"{r.task.service_slug}/{r.guardrails.resource_type}" for r in results],
            "failed": {f"{f['task'].service_slug}/{f['task'].resource.resource_type}": f["error"] for f in failures},
            "dry_run": dry_run,
        }
        return {"summary": summary}

    g = StateGraph(AgentState)
    g.add_node("fetch_feed", fetch_feed)
    g.add_node("select_new", select_new)
    g.add_node("triage_item", triage_item)
    g.add_node("plan_tasks", plan_tasks)
    g.add_node("guardrail_worker", build_worker(settings, llm))
    g.add_node("write_outputs", write_outputs)
    g.add_node("finalize", finalize)

    g.add_edge(START, "fetch_feed")
    g.add_edge("fetch_feed", "select_new")
    g.add_conditional_edges("select_new", route_triage, ["triage_item", "finalize"])
    g.add_edge("triage_item", "plan_tasks")
    g.add_conditional_edges("plan_tasks", route_workers, ["guardrail_worker", "write_outputs"])
    g.add_edge("guardrail_worker", "write_outputs")
    g.add_edge("write_outputs", "finalize")
    g.add_edge("finalize", END)
    return g.compile()


def run(settings: Settings, llm: GuardrailLLM, **kwargs) -> dict:
    graph = build_graph(settings, llm, **kwargs)
    final = graph.invoke({}, config={"max_concurrency": settings.max_concurrency, "recursion_limit": 100})
    return final["summary"]


__all__ = ["build_graph", "run", "AgentState", "Path"]
