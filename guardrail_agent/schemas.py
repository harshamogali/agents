"""Pydantic models shared by the graph, the LLM layer (structured outputs) and the writer."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Feed
# ---------------------------------------------------------------------------


class FeedItem(BaseModel):
    guid: str
    title: str
    link: str
    published: str | None = None  # ISO-8601 UTC
    summary: str = ""
    categories: list[str] = Field(default_factory=list)


# ---------------------------------------------------------------------------
# Triage (LLM structured output)
# ---------------------------------------------------------------------------

ChangeType = Literal[
    "new_service",
    "new_resource_type",
    "security_relevant_feature",
    "region_expansion",
    "pricing_or_instance_type",
    "other",
]


class ResourceRef(BaseModel):
    resource_type: str = Field(
        description="CloudFormation resource type, e.g. 'AWS::S3::Bucket'. If no CloudFormation type exists yet, "
        "use the same 'AWS::<Service>::<Resource>' shape for the most likely name."
    )
    display_name: str = Field(description="Human friendly resource name, e.g. 'S3 bucket'.")


class TriageDecision(BaseModel):
    generate_guardrails: bool = Field(
        description="True only when the announcement introduces a new service, a new resource type, or changes the "
        "security posture of an existing resource (encryption, networking, public access, identity, logging)."
    )
    change_type: ChangeType
    service_name: str = Field(description="Official service name, e.g. 'Amazon S3'. Empty if not applicable.")
    service_slug: str = Field(description="Lower-case kebab-case folder name, e.g. 'amazon-s3'. Empty if not applicable.")
    resources: list[ResourceRef] = Field(
        description="Resources that need guardrails. Empty when generate_guardrails is false."
    )
    reason: str = Field(description="One or two sentences explaining the decision.")


# ---------------------------------------------------------------------------
# Guardrails (LLM structured output)
# ---------------------------------------------------------------------------

ControlCategory = Literal[
    # data protection
    "encryption_at_rest_cmk",
    "encryption_in_transit",
    "key_management",
    "secrets_management",
    "data_retention_and_deletion",
    "data_integrity_and_versioning",
    # network
    "private_connectivity",
    "no_internet_access",
    "network_segmentation",
    # access
    "public_access_block",
    "cross_account_and_org_boundary",
    "least_privilege_iam",
    "authentication_and_identity",
    "resource_policy_hardening",
    # operations
    "logging_and_monitoring",
    "threat_detection",
    "vulnerability_and_patch_management",
    "configuration_hardening",
    "resilience_and_backup",
    "deletion_protection",
    "tagging_and_inventory",
    "region_and_data_residency",
    "service_specific",
]

# The minimum floor every guardrail set must address (enforced, or not_applicable with a reason).
# This is a floor, not the scope: the prompt asks for every applicable best practice.
REQUIRED_CATEGORIES: tuple[str, ...] = (
    "encryption_at_rest_cmk",
    "encryption_in_transit",
    "private_connectivity",
    "no_internet_access",
    "public_access_block",
    "least_privilege_iam",
    "logging_and_monitoring",
)

EnforcementType = Literal["preventive_scp", "detective_config_rule", "proactive_cfn_guard", "manual_process"]


class Applicability(BaseModel):
    supports_customer_managed_kms_key: bool = Field(
        description="True if the resource can be encrypted at rest with a customer managed AWS KMS key (CMK)."
    )
    supports_vpc_endpoint: bool = Field(description="True if the service API is reachable through an AWS PrivateLink interface or gateway VPC endpoint.")
    supports_vpc_attachment: bool = Field(description="True if the resource can be deployed into / attached to customer VPC subnets.")
    can_be_publicly_accessible: bool = Field(description="True if the resource can be exposed to the internet or shared publicly.")
    notes: str = Field(description="Caveats about the above, e.g. regions or preview limitations.")


class Control(BaseModel):
    control_id: str = Field(description="Stable id: '<SERVICE>.<NN>', upper case, e.g. 'S3.01'.")
    title: str
    category: ControlCategory
    status: Literal["enforced", "not_applicable"]
    severity: Literal["critical", "high", "medium", "low"]
    requirement: str = Field(description="The requirement in imperative form, e.g. 'Buckets must be encrypted with a customer managed KMS key.'")
    rationale: str = Field(description="Why this matters. For not_applicable, the justification for why it cannot apply.")
    nist_800_53: list[str] = Field(description="NIST SP 800-53 Rev. 5 control ids, e.g. ['SC-28(1)', 'SC-12'].")
    enforcement: list[EnforcementType]
    implementation_notes: str = Field(description="Concrete IAM condition keys, CloudFormation properties, or API parameters used to enforce the control.")


class ConfigRule(BaseModel):
    name: str = Field(description="Config rule name, kebab-case.")
    description: str
    control_ids: list[str] = Field(description="Control ids this rule detects.")
    source: Literal["AWS_MANAGED", "CUSTOM_POLICY"]
    managed_rule_identifier: str = Field(
        description="For AWS_MANAGED: the managed rule identifier, e.g. 'S3_DEFAULT_ENCRYPTION_KMS'. Empty for CUSTOM_POLICY."
    )
    guard_policy: str = Field(
        description="For CUSTOM_POLICY: a CloudFormation Guard 2.x policy evaluated against the Config configuration item. Empty for AWS_MANAGED."
    )
    input_parameters_json: str = Field(description="JSON object string of rule input parameters, or '{}'.")


class GuardrailSet(BaseModel):
    service_name: str
    resource_type: str
    resource_display_name: str
    summary: str = Field(description="Two or three sentences describing the resource and its main risks.")
    applicability: Applicability
    controls: list[Control]
    scp_policy_json: str = Field(
        description="A complete AWS Organizations Service Control Policy JSON document (Version 2012-10-17) "
        "with Deny statements that prevent creating or modifying the resource in a non-compliant way. Must be under 5120 characters when minified."
    )
    config_rules: list[ConfigRule]
    cfn_guard_rules: str = Field(
        description="CloudFormation Guard 2.x rules (proactive controls) that validate templates declaring this resource type."
    )
    references: list[str] = Field(description="AWS documentation URLs used.")


# ---------------------------------------------------------------------------
# Graph-level records
# ---------------------------------------------------------------------------


class GuardrailTask(BaseModel):
    """One resource for which guardrails should be generated."""

    service_name: str
    service_slug: str
    resource: ResourceRef
    sources: list[FeedItem]


class GuardrailResult(BaseModel):
    task: GuardrailTask
    guardrails: GuardrailSet
    attempts: int
    research_notes: str = ""
