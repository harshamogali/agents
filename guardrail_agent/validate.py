"""Deterministic checks on a generated guardrail set.

Failures are fed back to the model, which gets another attempt to fix them.
"""

from __future__ import annotations

import json
import re

from .schemas import REQUIRED_CATEGORIES, GuardrailSet

NIST_RE = re.compile(r"^(AC|AT|AU|CA|CM|CP|IA|IR|MA|MP|PE|PL|PM|PS|PT|RA|SA|SC|SI|SR)-\d{1,2}(\(\d{1,2}\))?$")
MANAGED_RULE_RE = re.compile(r"^[A-Z0-9_]+$")
SCP_MAX_CHARS = 5120
MIN_CONTROLS = 10
CMK_HINTS = ("kms", "customer managed", "customer-managed", "cmk")


def validate_guardrails(g: GuardrailSet) -> list[str]:
    issues: list[str] = []

    # --- coverage of the mandatory baseline ----------------------------------
    by_cat: dict[str, list] = {}
    for c in g.controls:
        by_cat.setdefault(c.category, []).append(c)
    for cat in REQUIRED_CATEGORIES:
        if cat not in by_cat:
            issues.append(f"No control for required category '{cat}'. Add one (or mark it not_applicable with a justification).")

    # The baseline is a floor; the set should cover the wider best-practice surface too.
    if len(g.controls) < MIN_CONTROLS:
        issues.append(
            f"Only {len(g.controls)} controls. Cover every applicable best practice (key management, backups, "
            "deletion protection, hardening, patching, threat detection, authentication, tagging, service-specific risks), "
            f"not just the baseline; expect at least {MIN_CONTROLS}."
        )
    elif not set(by_cat) - set(REQUIRED_CATEGORIES):
        issues.append("Controls only cover the minimum baseline. Add the other applicable best-practice categories.")

    # --- CMK encryption -------------------------------------------------------
    enc = by_cat.get("encryption_at_rest_cmk", [])
    if g.applicability.supports_customer_managed_kms_key:
        enforced = [c for c in enc if c.status == "enforced"]
        if not enforced:
            issues.append("Resource supports customer managed KMS keys, so an enforced encryption_at_rest_cmk control is required.")
        elif not any(any(h in (c.requirement + c.implementation_notes).lower() for h in CMK_HINTS) for c in enforced):
            issues.append("encryption_at_rest_cmk control must explicitly require a customer managed AWS KMS key and name the property/condition key used.")

    # --- per-control quality --------------------------------------------------
    ids = [c.control_id for c in g.controls]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        issues.append(f"Duplicate control ids: {sorted(dupes)}.")
    for c in g.controls:
        bad = [n for n in c.nist_800_53 if not NIST_RE.match(n.strip())]
        if bad:
            issues.append(f"{c.control_id}: invalid NIST SP 800-53 ids {bad}; use the form 'SC-28' or 'SC-28(1)'.")
        if not c.nist_800_53:
            issues.append(f"{c.control_id}: missing NIST SP 800-53 mapping.")
        if c.status == "enforced" and not c.enforcement:
            issues.append(f"{c.control_id}: enforced control has no enforcement mechanism.")
        if c.status == "not_applicable" and len(c.rationale.strip()) < 30:
            issues.append(f"{c.control_id}: not_applicable needs a concrete justification in rationale.")

    # --- SCP --------------------------------------------------------------------
    try:
        scp = json.loads(g.scp_policy_json)
    except json.JSONDecodeError as e:
        issues.append(f"scp_policy_json is not valid JSON: {e}.")
    else:
        if scp.get("Version") != "2012-10-17":
            issues.append("SCP Version must be '2012-10-17'.")
        statements = scp.get("Statement")
        if isinstance(statements, dict):
            statements = [statements]
        if not statements:
            issues.append("SCP has no statements.")
        for s in statements or []:
            if s.get("Effect") != "Deny":
                issues.append(f"SCP statement {s.get('Sid', '?')} must use Effect 'Deny'.")
            if not s.get("Sid"):
                issues.append("Every SCP statement needs a Sid.")
            if s.get("Action") in ("*", ["*"]) and not s.get("Condition"):
                issues.append(f"SCP statement {s.get('Sid', '?')} denies all actions unconditionally.")
            if "Principal" in s or "NotPrincipal" in s:
                issues.append(f"SCP statement {s.get('Sid', '?')} uses Principal/NotPrincipal, which SCPs do not support.")
        minified = json.dumps(scp, separators=(",", ":"))
        if len(minified) > SCP_MAX_CHARS:
            issues.append(f"SCP is {len(minified)} characters minified; the limit is {SCP_MAX_CHARS}. Consolidate statements.")

    # --- Config rules -----------------------------------------------------------
    if not g.config_rules:
        issues.append("At least one AWS Config rule (detective control) is required.")
    known_ids = set(ids)
    for r in g.config_rules:
        if r.source == "AWS_MANAGED" and not MANAGED_RULE_RE.match(r.managed_rule_identifier or ""):
            issues.append(f"Config rule {r.name}: AWS_MANAGED rules need an upper-case managed_rule_identifier.")
        if r.source == "CUSTOM_POLICY" and "rule" not in (r.guard_policy or ""):
            issues.append(f"Config rule {r.name}: CUSTOM_POLICY rules need a Guard 2.x guard_policy containing at least one rule.")
        unknown = [i for i in r.control_ids if i not in known_ids]
        if unknown:
            issues.append(f"Config rule {r.name} references unknown control ids {unknown}.")
        try:
            if not isinstance(json.loads(r.input_parameters_json or "{}"), dict):
                raise ValueError
        except ValueError:
            issues.append(f"Config rule {r.name}: input_parameters_json must be a JSON object string.")

    # --- CloudFormation Guard ---------------------------------------------------
    if g.resource_type not in g.cfn_guard_rules:
        issues.append(f"cfn_guard_rules must select resources of type '{g.resource_type}'.")
    if "rule " not in g.cfn_guard_rules:
        issues.append("cfn_guard_rules must define at least one named Guard rule.")

    return issues
