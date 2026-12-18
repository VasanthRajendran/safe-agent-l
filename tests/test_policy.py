"""Policy documents: validation, immutability, canonical JSON, digest."""

import hashlib
import json
from dataclasses import FrozenInstanceError

import pytest

from safeagentl import (
    POLICY_SCHEMA_VERSION,
    Constraint,
    ConstraintEngine,
    EnforcementMode,
    InvalidConstraintError,
    PolicyDocument,
    PolicyRule,
    PolicyValidationError,
    SafeAgent,
)


def make_doc(**overrides):
    data = {
        "policy_id": "pricing",
        "version": 3,
        "schema_version": 1,
        "description": "minimum advertised price",
        "rules": [
            {
                "rule_id": "price-floor",
                "field": "price",
                "op": "gte",
                "bound": 19.99,
                "reason": "MAP agreement",
                "required": True,
            },
            {
                "rule_id": "tool-allowlist",
                "field": "tool",
                "op": "in",
                "bound": ["search", "quote"],
            },
        ],
    }
    data.update(overrides)
    return PolicyDocument.from_dict(data)


def rule(**overrides):
    data = {"rule_id": "r1", "field": "amount", "op": "lte", "bound": 100}
    data.update(overrides)
    return data


def doc_with_rules(rules, **overrides):
    data = {"policy_id": "p", "version": 1, "schema_version": 1, "rules": rules}
    data.update(overrides)
    return PolicyDocument.from_dict(data)


# -- construction, round-trip, canonical form --------------------------------


def test_from_dict_defaults_and_accessors():
    doc = make_doc()
    assert doc.policy_id == "pricing"
    assert doc.version == 3
    assert doc.schema_version == POLICY_SCHEMA_VERSION == 1
    assert doc.rule_ids == ("price-floor", "tool-allowlist")
    assert doc.get_rule("price-floor").bound == 19.99
    assert doc.get_rule("tool-allowlist").mode is EnforcementMode.REJECT
    assert doc.get_rule("tool-allowlist").required is False
    with pytest.raises(KeyError):
        doc.get_rule("nope")


def test_round_trip_through_dict_and_canonical_json():
    doc = make_doc()
    assert PolicyDocument.from_dict(doc.to_dict()) == doc
    assert PolicyDocument.from_dict(json.loads(doc.canonical_json())) == doc
    assert hash(PolicyDocument.from_dict(doc.to_dict())) == hash(doc)
    assert len({doc, make_doc()}) == 1


def test_canonical_json_is_sorted_compact_and_digest_matches():
    doc = make_doc()
    canonical = doc.canonical_json()
    assert canonical == json.dumps(
        json.loads(canonical), sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    assert " " not in canonical.replace("minimum advertised price", "").replace("MAP agreement", "")
    expected = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert doc.digest == f"sha256:{expected}"
    assert doc.identity == f"pricing@3#sha256:{expected}"


def test_key_order_in_input_does_not_change_digest():
    shuffled = {
        "rules": [
            {"required": True, "bound": 19.99, "op": "gte", "field": "price",
             "rule_id": "price-floor", "reason": "MAP agreement"},
            {"bound": ["search", "quote"], "op": "in", "field": "tool",
             "rule_id": "tool-allowlist"},
        ],
        "schema_version": 1,
        "description": "minimum advertised price",
        "version": 3,
        "policy_id": "pricing",
    }
    assert PolicyDocument.from_dict(shuffled).digest == make_doc().digest


def test_rule_order_is_part_of_the_policy():
    doc = make_doc()
    reversed_doc = doc_with_rules(
        [r.to_dict() for r in reversed(doc.rules)],
        policy_id="pricing", version=3, description="minimum advertised price",
    )
    assert reversed_doc.digest != doc.digest


@pytest.mark.parametrize(
    "change",
    [
        {"version": 4},
        {"policy_id": "pricing-v2"},
        {"description": "changed"},
    ],
)
def test_any_content_change_changes_digest(change):
    assert make_doc(**change).digest != make_doc().digest


def test_unicode_description_digests_over_utf8():
    doc = make_doc(description="prix minimum — café")
    assert "café" in doc.canonical_json()
    assert PolicyDocument.from_dict(json.loads(doc.canonical_json())) == doc


def test_negative_zero_bound_normalizes():
    a = doc_with_rules([rule(op="gte", bound=-0.0)])
    b = doc_with_rules([rule(op="gte", bound=0.0)])
    assert a.digest == b.digest


def test_programmatic_construction():
    doc = PolicyDocument(
        policy_id="p",
        version=1,
        rules=[PolicyRule(rule_id="cap", field="amount", op="lte", bound=5, mode="clip")],
    )
    assert doc.rules[0].mode is EnforcementMode.CLIP
    assert isinstance(doc.rules, tuple)


def test_from_constraints_requires_explicit_rule_ids():
    constraints = [
        Constraint(field="price", op="gte", bound=19.99, reason="MAP agreement", required=True),
        Constraint(field="tool", op="in", bound=["search", "quote"]),
    ]
    doc = PolicyDocument.from_constraints(
        "pricing", 3, constraints, ["price-floor", "tool-allowlist"],
        description="minimum advertised price",
    )
    assert doc.digest == make_doc().digest
    with pytest.raises(PolicyValidationError, match="explicit stable ID"):
        PolicyDocument.from_constraints("pricing", 3, constraints, ["only-one"])
    with pytest.raises(PolicyValidationError, match="expected a Constraint"):
        PolicyDocument.from_constraints("pricing", 3, ["not-a-constraint"], ["x"])


def test_from_constraints_rejects_non_json_bound():
    constraints = [Constraint(field="tool", op="in", bound={"search", "quote"})]
    with pytest.raises(PolicyValidationError, match=r"rules\[0\]\.bound"):
        PolicyDocument.from_constraints("p", 1, constraints, ["tools"])


# -- immutability --------------------------------------------------------------


def test_document_and_rules_are_frozen():
    doc = make_doc()
    with pytest.raises(FrozenInstanceError):
        doc.version = 4
    with pytest.raises(FrozenInstanceError):
        doc.rules[0].bound = 0
    with pytest.raises(FrozenInstanceError):
        doc.rules += (doc.rules[0],)


def test_caller_mutation_after_construction_does_not_leak():
    bound = ["search", "quote"]
    rules = [rule(op="in", bound=bound)]
    doc = doc_with_rules(rules)
    bound.append("delete-everything")
    rules.append(rule(rule_id="r2"))
    assert doc.get_rule("r1").bound == ("search", "quote")
    assert doc.rule_ids == ("r1",)


def test_nested_bound_is_deep_frozen_and_copies_are_independent():
    doc = doc_with_rules([rule(op="eq", bound={"limits": [1, 2]})])
    frozen = doc.get_rule("r1").bound
    with pytest.raises(TypeError):
        frozen["limits"] = []
    exported = doc.to_dict()
    exported["rules"][0]["bound"]["limits"].append(3)
    assert doc.to_dict()["rules"][0]["bound"] == {"limits": [1, 2]}
    constraint = doc.constraints()[0]
    constraint.bound["limits"].append(3)
    assert doc.to_dict()["rules"][0]["bound"] == {"limits": [1, 2]}


# -- document-level validation -------------------------------------------------


@pytest.mark.parametrize(
    "overrides,match",
    [
        ({"policy_id": ""}, "policy_id"),
        ({"policy_id": "has space"}, "policy_id"),
        ({"policy_id": "-leading-dash"}, "policy_id"),
        ({"policy_id": "x" * 129}, "policy_id"),
        ({"policy_id": 7}, "policy_id"),
        ({"version": 0}, "version"),
        ({"version": -1}, "version"),
        ({"version": True}, "version"),
        ({"version": "3"}, "version"),
        ({"version": 3.0}, "version"),
        ({"schema_version": 2}, "unsupported schema_version"),
        ({"schema_version": "1"}, "schema_version"),
        ({"schema_version": True}, "schema_version"),
        ({"description": None}, "description"),
        ({"rules": []}, "at least one rule"),
        ({"rules": "price-floor"}, "rules must be a list"),
        ({"rules": [42]}, r"rules\[0\]"),
    ],
)
def test_invalid_documents_rejected(overrides, match):
    with pytest.raises(PolicyValidationError, match=match):
        make_doc(**overrides)


def test_unknown_and_missing_document_keys_rejected():
    data = make_doc().to_dict()
    data["surprise"] = True
    with pytest.raises(PolicyValidationError, match="unknown document keys"):
        PolicyDocument.from_dict(data)
    for key in ("policy_id", "version", "schema_version", "rules"):
        data = make_doc().to_dict()
        del data[key]
        with pytest.raises(PolicyValidationError, match=f"missing required key '{key}'"):
            PolicyDocument.from_dict(data)
    with pytest.raises(PolicyValidationError, match="must be an object"):
        PolicyDocument.from_dict(["not", "a", "mapping"])


def test_duplicate_rule_ids_rejected_with_locations():
    with pytest.raises(PolicyValidationError, match=r"duplicate rule_id 'r1'.*rules\[0\].*rules\[1\]"):
        doc_with_rules([rule(), rule(field="other")])


# -- rule-level validation -------------------------------------------------------


@pytest.mark.parametrize(
    "overrides,match",
    [
        ({"rule_id": "bad id"}, "rule_id"),
        ({"rule_id": ""}, "rule_id"),
        ({"field": ""}, "field"),
        ({"field": " price"}, "field"),
        ({"field": None}, "field"),
        ({"op": "regex"}, "unknown operator"),
        ({"op": "LTE"}, "unknown operator"),
        ({"mode": "warn"}, "unknown mode"),
        ({"mode": 1}, "mode"),
        ({"reason": 3}, "reason"),
        ({"required": 1}, "required must be a bool"),
        ({"required": "yes"}, "required must be a bool"),
        ({"op": "gt", "mode": "clip"}, "CLIP"),
        ({"op": "eq", "mode": "clip", "bound": 1}, "CLIP"),
    ],
)
def test_invalid_rules_rejected(overrides, match):
    with pytest.raises(PolicyValidationError, match=match):
        doc_with_rules([rule(**overrides)])


def test_unknown_and_missing_rule_keys_rejected():
    with pytest.raises(PolicyValidationError, match="unknown rule keys"):
        doc_with_rules([rule(extra=True)])
    for key in ("rule_id", "field", "op", "bound"):
        data = rule()
        del data[key]
        with pytest.raises(PolicyValidationError, match=f"missing required key '{key}'"):
            doc_with_rules([data])


def test_error_path_locates_the_rule():
    with pytest.raises(PolicyValidationError) as excinfo:
        doc_with_rules([rule(), rule(rule_id="r2", op="bogus")])
    assert excinfo.value.path == "rules[1].op"
    assert str(excinfo.value).startswith("rules[1].op: ")


@pytest.mark.parametrize(
    "bound",
    [float("nan"), float("inf"), float("-inf"), {"a", "b"}, object(), b"bytes", (1, {2, 3})],
)
def test_non_json_bounds_rejected(bound):
    with pytest.raises(PolicyValidationError, match="bound"):
        doc_with_rules([rule(op="eq", bound=bound)])


def test_non_string_object_keys_rejected():
    with pytest.raises(PolicyValidationError, match="object keys must be strings"):
        doc_with_rules([rule(op="eq", bound={1: "one"})])


@pytest.mark.parametrize(
    "op,bound,match",
    [
        ("gte", None, "numeric or string"),
        ("gte", True, "numeric or string"),
        ("gte", [1], "numeric or string"),
        ("gte", "", "non-empty string"),
        ("in", "search", "substring"),
        ("in", [], "non-empty"),
        ("not_in", 5, "list bound"),
        ("in", ["a", "a"], "duplicate"),
        ("in", [[1], [1]], "duplicate"),
    ],
)
def test_bound_shape_per_operator(op, bound, match):
    with pytest.raises(PolicyValidationError, match=match):
        doc_with_rules([rule(op=op, bound=bound)])


def test_eq_bound_accepts_any_json_value():
    for bound in (None, True, 0, 1.5, "x", [1, "a"], {"k": [True, None]}):
        doc = doc_with_rules([rule(op="eq", bound=bound)])
        assert PolicyDocument.from_dict(json.loads(doc.canonical_json())) == doc


def test_string_ordering_bounds_allowed():
    doc = doc_with_rules([rule(field="tier", op="gte", bound="gold")])
    engine = doc.to_constraint_engine()
    assert engine.enforce({"tier": "silver"}).allowed is True
    assert engine.enforce({"tier": "bronze"}).allowed is False


# -- contradiction checks --------------------------------------------------------


@pytest.mark.parametrize(
    "rules",
    [
        [rule(rule_id="lo", op="gte", bound=10), rule(rule_id="hi", op="lte", bound=5)],
        [rule(rule_id="lo", op="gt", bound=5), rule(rule_id="hi", op="lte", bound=5)],
        [rule(rule_id="lo", op="gte", bound=5), rule(rule_id="hi", op="lt", bound=5)],
        [rule(rule_id="a", op="eq", bound=1), rule(rule_id="b", op="eq", bound=2)],
        [rule(rule_id="a", op="eq", bound=[1]), rule(rule_id="b", op="eq", bound=[2])],
        [rule(rule_id="a", op="eq", bound=50), rule(rule_id="b", op="lte", bound=10)],
        [rule(rule_id="a", op="eq", bound="x"), rule(rule_id="b", op="gte", bound=10)],
        [rule(rule_id="a", op="eq", bound="x"), rule(rule_id="b", op="in", bound=["y"])],
        [rule(rule_id="a", op="eq", bound="x"), rule(rule_id="b", op="not_in", bound=["x"])],
        [rule(rule_id="a", op="in", bound=["x"]), rule(rule_id="b", op="not_in", bound=["x", "y"])],
        [rule(rule_id="a", op="gte", bound=1), rule(rule_id="b", op="lte", bound="z")],
    ],
)
def test_contradictory_rule_sets_rejected(rules):
    with pytest.raises(PolicyValidationError):
        doc_with_rules(rules)


def test_touching_non_strict_bounds_and_consistent_eq_allowed():
    doc = doc_with_rules([
        rule(rule_id="lo", op="gte", bound=5),
        rule(rule_id="hi", op="lte", bound=5),
        rule(rule_id="exact", op="eq", bound=5),
        rule(rule_id="member", op="in", bound=[5, 6]),
    ])
    assert doc.to_constraint_engine().enforce({"amount": 5}).allowed is True


def test_contradictions_are_per_field():
    doc = doc_with_rules([
        rule(rule_id="a", field="x", op="gte", bound=10),
        rule(rule_id="b", field="y", op="lte", bound=5),
    ])
    assert len(doc.rules) == 2


# -- engine binding and enforcement ----------------------------------------------


def test_document_engine_enforces_and_names_identity():
    doc = make_doc()
    engine = doc.to_constraint_engine()
    assert engine.policy_document is doc
    assert engine.policy_identity == doc.identity
    assert engine.enforce({"price": 25.0, "tool": "search"}).allowed is True
    denied = engine.enforce({"price": 10.0, "tool": "search"})
    assert denied.allowed is False
    assert engine.enforce({"tool": "search"}).allowed is False  # required price


def test_document_engine_refuses_to_drift_from_document():
    engine = make_doc().to_constraint_engine()
    with pytest.raises(InvalidConstraintError, match="immutable policy document"):
        engine.add_constraint(Constraint(field="price", op="lte", bound=1))


def test_engine_rejects_constraints_and_document_together():
    with pytest.raises(ValueError, match="not both"):
        ConstraintEngine(
            [Constraint(field="price", op="gte", bound=1)],
            policy_document=make_doc(),
        )


def test_plain_engine_identity_unchanged_and_document_is_none():
    engine = ConstraintEngine([Constraint(field="price", op="gte", bound=19.99)])
    assert engine.policy_document is None
    assert engine.policy_identity.startswith("constraints:sha256:")
    assert engine.constraints[0].field == "price"


def test_clip_rule_from_document_clips():
    doc = doc_with_rules([rule(op="lte", bound=100, mode="clip")])
    result = doc.to_constraint_engine().enforce({"amount": 250})
    assert result.allowed is True
    assert result.action == {"amount": 100}


def test_trace_records_document_identity():
    doc = make_doc()
    agent = SafeAgent("pricing-agent", constraint_engine=doc.to_constraint_engine())
    decision = agent.decide({}, lambda state: {"price": 25.0, "tool": "quote"})
    assert decision.allowed is True
    assert decision.trace.policy_identity == doc.identity
    denied = agent.decide({}, lambda state: {"price": 1.0, "tool": "quote"})
    assert denied.allowed is False
    assert denied.trace.policy_identity == doc.identity


def test_rule_from_dict_direct_errors():
    with pytest.raises(PolicyValidationError, match="rule must be an object"):
        PolicyRule.from_dict("not-a-mapping")
    with pytest.raises(PolicyValidationError, match="unknown operator"):
        PolicyRule.from_dict(rule(op="bogus"))


def test_eq_bool_against_ordering_rule_is_contradiction():
    with pytest.raises(PolicyValidationError, match="can never compare"):
        doc_with_rules([
            rule(rule_id="a", op="eq", bound=True),
            rule(rule_id="b", op="gte", bound=1),
        ])


def test_rule_canonical_json_and_hash():
    a = PolicyRule(rule_id="r", field="f", op="in", bound=["a", "b"])
    b = PolicyRule.from_dict(a.to_dict())
    assert a == b
    assert hash(a) == hash(b)
    assert json.loads(a.canonical_json()) == a.to_dict()
