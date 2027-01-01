"""End-to-end tests for the policy-file example (roadmap item 10).

The example is the documented policy/failure-handling workflow, so its
claims are pinned here: strict file loading, last-known-good through a
malformed refresh, a version-2 swap changing enforcement, and stale
denial without a proposal.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest

from safeagentl import PolicyDocument

EXAMPLES = Path(__file__).parent.parent / "examples"


def _load_module():
    spec = importlib.util.spec_from_file_location("policy_file_agent", EXAMPLES / "policy_file_agent.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_bundled_policy_file_loads_strictly():
    policy = PolicyDocument.from_json_file(EXAMPLES / "pricing.policy.json")
    assert policy.policy_id == "pricing"
    assert policy.version == 1
    assert [rule.rule_id for rule in policy.rules] == [
        "price-floor",
        "price-ceiling",
        "currency-allowlist",
    ]
    # Canonical round-trip reproduces the identical document.
    assert PolicyDocument.from_json(policy.canonical_json()).digest == policy.digest


def test_policy_file_workflow(capsys):
    module = _load_module()
    summary = module.run()
    out = capsys.readouterr().out

    steps = summary["steps"]
    assert [step["allowed"] for step in steps] == [True, False, True, False]
    assert steps[1]["reason"] == "constraint_violation"
    assert all(step["policy_identity"] == summary["initial_identity"] for step in steps[:3])
    assert steps[3]["policy_identity"] == summary["active_identity"]
    assert summary["active_identity"].startswith("pricing@2#sha256:")

    # Malformed refresh: reported, not raised; last-known-good preserved,
    # and the later successful refresh resets the failure count.
    assert summary["bad_refresh"]["success"] is False
    assert "duplicate object key" in summary["bad_refresh"]["error"]
    assert summary["good_refresh"] == {"success": True, "changed": True}
    assert summary["consecutive_refresh_failures"] == 0

    # Past the stale limit: denied as policy_stale, proposal never called.
    assert summary["stale"] == {
        "allowed": False,
        "reason": "policy_stale",
        "proposals": 0,
        "policy_stale": True,
    }
    assert summary["decisions_logged"] == 5
    assert "policy_stale" in out


def test_policy_file_example_repeats_in_same_process(capsys):
    module = _load_module()
    first = module.run()
    capsys.readouterr()
    second = module.run()
    assert first == second


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__]))
