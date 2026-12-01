import json

from guardrail_agent.validate import validate_guardrails

from .conftest import make_guardrails


def test_valid_set_passes():
    assert validate_guardrails(make_guardrails()) == []


def test_baseline_only_is_rejected():
    issues = validate_guardrails(make_guardrails(n_extra=0))
    assert any("best practice" in i for i in issues)


def test_missing_required_category_and_cmk():
    g = make_guardrails()
    g.controls = [c for c in g.controls if c.category != "encryption_at_rest_cmk"]
    issues = validate_guardrails(g)
    assert any("encryption_at_rest_cmk" in i for i in issues)
    assert any("customer managed KMS" in i for i in issues)


def test_bad_nist_and_scp():
    g = make_guardrails()
    g.controls[0].nist_800_53 = ["SC28", "XX-1"]
    g.scp_policy_json = json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
    issues = validate_guardrails(g)
    assert any("invalid NIST" in i for i in issues)
    assert any("Effect 'Deny'" in i for i in issues)
    assert any("Sid" in i for i in issues)


def test_guard_rules_must_target_resource():
    g = make_guardrails()
    g.cfn_guard_rules = "rule x { true }"
    assert any("must select resources" in i for i in validate_guardrails(g))
