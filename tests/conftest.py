from __future__ import annotations

import json
from email.utils import format_datetime
from datetime import datetime, timezone
from pathlib import Path

import pytest

from guardrail_agent.schemas import (
    Applicability,
    ConfigRule,
    Control,
    GuardrailSet,
    REQUIRED_CATEGORIES,
    ResourceRef,
    TriageDecision,
)

FIXTURES = Path(__file__).parent / "fixtures"

NIST = {
    "encryption_at_rest_cmk": ["SC-28", "SC-28(1)", "SC-12"],
    "encryption_in_transit": ["SC-8", "SC-8(1)"],
    "private_connectivity": ["SC-7", "SC-7(4)", "AC-17"],
    "no_internet_access": ["SC-7", "SC-7(5)", "AC-4"],
    "public_access_block": ["AC-3", "AC-21"],
    "least_privilege_iam": ["AC-6", "AC-3"],
    "logging_and_monitoring": ["AU-2", "AU-12", "SI-4"],
    "key_management": ["SC-12", "SC-12(1)"],
    "resilience_and_backup": ["CP-9", "CP-10"],
    "deletion_protection": ["CP-9", "SI-12"],
    "tagging_and_inventory": ["CM-8"],
}


@pytest.fixture
def feed_file(tmp_path: Path) -> str:
    now = format_datetime(datetime.now(timezone.utc))
    path = tmp_path / "feed.xml"
    path.write_text((FIXTURES / "feed.xml").read_text().replace("{PUBDATE}", now))
    return str(path)


def make_guardrails(resource_type: str = "AWS::ExampleVault::Vault", n_extra: int = 4) -> GuardrailSet:
    cats = list(REQUIRED_CATEGORIES) + ["key_management", "resilience_and_backup", "deletion_protection", "tagging_and_inventory"][:n_extra]
    controls = [
        Control(
            control_id=f"EV.{i:02d}",
            title=f"{cat} control",
            category=cat,
            status="enforced",
            severity="high",
            requirement="Vaults must be encrypted with a customer managed KMS key." if cat == "encryption_at_rest_cmk" else f"Enforce {cat}.",
            rationale="Protects confidentiality and integrity of stored widgets.",
            nist_800_53=NIST[cat],
            enforcement=["preventive_scp", "detective_config_rule", "proactive_cfn_guard"],
            implementation_notes="Use the KmsKeyId property and the examplevault:KmsKeyArn condition key.",
        )
        for i, cat in enumerate(cats, start=1)
    ]
    scp = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyVaultWithoutCmk",
                "Effect": "Deny",
                "Action": ["examplevault:CreateVault"],
                "Resource": "*",
                "Condition": {"Null": {"examplevault:KmsKeyArn": "true"}},
            }
        ],
    }
    return GuardrailSet(
        service_name="Amazon Example Vault",
        resource_type=resource_type,
        resource_display_name="Example vault",
        summary="Stores widgets.",
        applicability=Applicability(
            supports_customer_managed_kms_key=True,
            supports_vpc_endpoint=True,
            supports_vpc_attachment=False,
            can_be_publicly_accessible=True,
            notes="",
        ),
        controls=controls,
        scp_policy_json=json.dumps(scp),
        config_rules=[
            ConfigRule(
                name="example-vault-cmk",
                description="Checks vaults use a CMK.",
                control_ids=["EV.01"],
                source="CUSTOM_POLICY",
                managed_rule_identifier="",
                guard_policy="rule vault_cmk { configuration.KmsKeyId exists }",
                input_parameters_json="{}",
            ),
            ConfigRule(
                name="cloudtrail-enabled",
                description="CloudTrail is enabled.",
                control_ids=["EV.07"],
                source="AWS_MANAGED",
                managed_rule_identifier="CLOUD_TRAIL_ENABLED",
                guard_policy="",
                input_parameters_json="{}",
            ),
        ],
        cfn_guard_rules=(
            f"let vaults = Resources.*[ Type == '{resource_type}' ]\n"
            "rule EV_01 when %vaults !empty {\n  %vaults.Properties.KmsKeyId exists <<EV.01 vault must use a CMK>>\n}"
        ),
        references=["https://docs.aws.amazon.com/"],
    )


class FakeLLM:
    """Deterministic stand-in for AnthropicGuardrailLLM. First draft is deliberately invalid."""

    def __init__(self, fail_first: bool = True):
        self.fail_first = fail_first
        self.generate_calls = 0
        self.triaged: list[str] = []

    def triage(self, item):
        self.triaged.append(item.guid)
        if item.title.startswith("Introducing"):
            return TriageDecision(
                generate_guardrails=True,
                change_type="new_service",
                service_name="Amazon Example Vault",
                service_slug="amazon-example-vault",
                resources=[ResourceRef(resource_type="AWS::ExampleVault::Vault", display_name="Example vault")],
                reason="New service.",
            )
        return TriageDecision(
            generate_guardrails=False, change_type="region_expansion", service_name="", service_slug="", resources=[], reason="Region."
        )

    def research(self, task):
        return "notes"

    def generate(self, task, research_notes, existing, previous, issues):
        self.generate_calls += 1
        if self.fail_first and previous is None:
            return make_guardrails(n_extra=0)  # baseline only: fails the "comprehensive" check
        return make_guardrails()
