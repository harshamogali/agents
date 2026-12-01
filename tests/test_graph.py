import dataclasses
import json

import yaml

from guardrail_agent.config import Settings
from guardrail_agent.feed import parse_feed
from guardrail_agent.graph import run

from .conftest import FakeLLM


def _settings(tmp_path):
    return dataclasses.replace(
        Settings(),
        guardrails_dir=tmp_path / "guardrails",
        state_file=tmp_path / "state" / "processed.json",
        max_items=10,
        lookback_days=2,
        max_attempts=3,
    )


def test_feed_parsing(feed_file):
    items = parse_feed(feed_file)
    assert [i.guid for i in items] == ["guid-new-service", "guid-region", "guid-old"]
    assert items[0].summary == "Amazon Example Vault is a new service that stores widgets."
    assert items[0].categories == ["general:products/amazon-example-vault"]


def test_end_to_end(tmp_path, feed_file):
    settings = _settings(tmp_path)
    llm = FakeLLM()
    summary = run(settings, llm, feed_source=feed_file)

    assert summary["new_items"] == 2  # old item is outside the lookback window
    assert summary["generated"] == ["amazon-example-vault/AWS::ExampleVault::Vault"]
    assert summary["failed"] == {}
    assert llm.generate_calls == 2  # first draft rejected by the validator, second accepted

    out = settings.guardrails_dir / "amazon-example-vault" / "aws-examplevault-vault"
    assert {p.name for p in out.iterdir()} == {"README.md", "guardrail.json", "scp.json", "proactive.guard", "config-rules.yaml"}
    assert json.loads((out / "scp.json").read_text())["Statement"][0]["Effect"] == "Deny"
    template = yaml.safe_load((out / "config-rules.yaml").read_text())
    owners = {r["Properties"]["Source"]["Owner"] for r in template["Resources"].values()}
    assert owners == {"AWS", "CUSTOM_POLICY"}
    assert "SC-28(1)" in (out / "README.md").read_text()
    assert "amazon-example-vault" in (settings.guardrails_dir / "README.md").read_text()

    state = json.loads(settings.state_file.read_text())["items"]
    assert state["guid-new-service"]["status"] == "guardrails_generated"
    assert state["guid-region"]["status"] == "skipped"

    # Second run: nothing new.
    llm2 = FakeLLM()
    summary2 = run(settings, llm2, feed_source=feed_file)
    assert summary2["new_items"] == 0 and llm2.triaged == []


def test_failed_tasks_are_retried_next_run(tmp_path, feed_file):
    settings = dataclasses.replace(_settings(tmp_path), max_attempts=1)
    summary = run(settings, FakeLLM(fail_first=True), feed_source=feed_file)
    assert "amazon-example-vault/AWS::ExampleVault::Vault" in summary["failed"]
    state = json.loads(settings.state_file.read_text())["items"]
    assert "guid-new-service" not in state  # will be picked up again
    assert not (settings.guardrails_dir / "amazon-example-vault").exists()


def test_dry_run_writes_nothing(tmp_path, feed_file):
    settings = _settings(tmp_path)
    llm = FakeLLM()
    summary = run(settings, llm, feed_source=feed_file, dry_run=True)
    assert summary["planned_tasks"] == ["amazon-example-vault/AWS::ExampleVault::Vault"]
    assert llm.generate_calls == 0
    assert not settings.state_file.exists()
