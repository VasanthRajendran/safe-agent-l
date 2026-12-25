"""Item 8: nested field paths and length constraints.

Paths are explicit mapping-key segments below ``field`` (never dot-parsed,
no indices or wildcards) and resolution fails closed: a missing key
follows ``required``, a non-mapping where the path expects a mapping
always denies. Length operators measure str/bytes/list/tuple only.
"""

import pytest

from safeagentl import (
    Constraint,
    ConstraintEngine,
    EnforcementMode,
    InvalidConstraintError,
    PolicyDocument,
    PolicyRule,
    PolicyValidationError,
)


def city_rule(**overrides):
    kwargs = dict(
        field="customer",
        path=("address", "city"),
        op="in",
        bound=["Seattle", "Bellevue"],
    )
    kwargs.update(overrides)
    return Constraint(**kwargs)


# --- nested path enforcement -------------------------------------------------


def test_nested_value_satisfying_rule_is_allowed():
    engine = ConstraintEngine([city_rule(required=True)])
    action = {"customer": {"address": {"city": "Seattle", "zip": "98101"}}}
    result = engine.enforce(action)
    assert result.allowed
    assert result.action == action


def test_nested_violation_is_rejected_with_location():
    engine = ConstraintEngine([city_rule()])
    result = engine.enforce({"customer": {"address": {"city": "Portland"}}})
    assert not result.allowed
    assert "customer['address']['city']" in result.violations[0]


def test_nested_clip_writes_back_through_path_and_preserves_original():
    engine = ConstraintEngine(
        [
            Constraint(
                field="order",
                path=("totals", "discount"),
                op="lte",
                bound=50,
                mode=EnforcementMode.CLIP,
            )
        ]
    )
    action = {"order": {"totals": {"discount": 80, "tax": 5}}}
    result = engine.enforce(action)
    assert result.allowed
    assert result.action["order"]["totals"] == {"discount": 50, "tax": 5}
    assert action["order"]["totals"]["discount"] == 80
    assert result.original_action["order"]["totals"]["discount"] == 80


def test_missing_nested_key_optional_is_ignored():
    engine = ConstraintEngine([city_rule()])
    assert engine.enforce({"customer": {"address": {}}}).allowed
    assert engine.enforce({"customer": {}}).allowed
    assert engine.enforce({}).allowed


def test_missing_nested_key_required_is_rejected():
    engine = ConstraintEngine([city_rule(required=True)])
    for action in ({}, {"customer": {}}, {"customer": {"address": {}}}):
        result = engine.enforce(action)
        assert not result.allowed
        assert "required field 'customer['address']['city']' is missing" in result.violations[0]


@pytest.mark.parametrize(
    "action",
    [
        {"customer": "Seattle"},
        {"customer": ["address"]},
        {"customer": {"address": "Seattle"}},
        {"customer": {"address": None}},
        {"customer": None},
    ],
)
def test_non_mapping_intermediate_fails_closed_even_when_optional(action):
    engine = ConstraintEngine([city_rule(required=False)])
    result = engine.enforce(action)
    assert not result.allowed
    assert "non-mapping" in result.violations[0]


def test_path_segment_with_dot_is_one_literal_key():
    engine = ConstraintEngine(
        [Constraint(field="meta", path=("a.b",), op="eq", bound=1, required=True)]
    )
    assert engine.enforce({"meta": {"a.b": 1}}).allowed
    # The nested interpretation must NOT satisfy the literal-key rule.
    assert not engine.enforce({"meta": {"a": {"b": 1}}}).allowed


def test_same_field_different_paths_are_independent():
    engine = ConstraintEngine(
        [
            Constraint(field="order", path=("ship_to", "city"), op="eq", bound="Seattle"),
            Constraint(field="order", path=("bill_to", "city"), op="eq", bound="Bellevue"),
        ]
    )
    ok = {"order": {"ship_to": {"city": "Seattle"}, "bill_to": {"city": "Bellevue"}}}
    assert engine.enforce(ok).allowed
    swapped = {"order": {"ship_to": {"city": "Bellevue"}, "bill_to": {"city": "Seattle"}}}
    assert not engine.enforce(swapped).allowed
    assert len(engine.constraints_for("order", ("ship_to", "city"))) == 1
    assert engine.constraints_for("order") == []


def test_top_level_and_nested_rules_on_same_field_are_separate_groups():
    engine = ConstraintEngine(
        [
            Constraint(field="customer", path=("name",), op="len_lte", bound=3),
            city_rule(),
        ]
    )
    action = {"customer": {"address": {"city": "Seattle"}, "name": "x"}}
    assert engine.enforce(action).allowed
    action["customer"]["name"] = "long-name"
    assert not engine.enforce(action).allowed


def test_policy_identity_distinguishes_paths():
    flat = ConstraintEngine([Constraint(field="city", op="eq", bound="Seattle")])
    nested = ConstraintEngine(
        [Constraint(field="customer", path=("city",), op="eq", bound="Seattle")]
    )
    assert flat.policy_identity != nested.policy_identity


@pytest.mark.parametrize(
    "path",
    ["address.city", ("",), (" city",), ("city ",), (1,), ("a\x00b",), tuple("x" * 17)],
)
def test_invalid_paths_rejected_at_construction(path):
    with pytest.raises(InvalidConstraintError):
        Constraint(field="customer", path=path, op="eq", bound=1)


def test_path_list_is_normalized_to_tuple():
    constraint = Constraint(field="customer", path=["address"], op="eq", bound=1)
    assert constraint.path == ("address",)
    assert constraint.location == "customer['address']"


# --- length constraints ------------------------------------------------------


@pytest.mark.parametrize(
    "value,op,bound,allowed",
    [
        ("abc", "len_gte", 3, True),
        ("ab", "len_gte", 3, False),
        ("abc", "len_lte", 3, True),
        ("abcd", "len_lte", 3, False),
        ([1, 2], "len_lte", 2, True),
        ((1, 2, 3), "len_gte", 4, False),
        (b"abcd", "len_lte", 4, True),
        ("", "len_gte", 0, True),
        ("", "len_lte", 0, True),
    ],
)
def test_length_operators(value, op, bound, allowed):
    engine = ConstraintEngine([Constraint(field="note", op=op, bound=bound)])
    assert engine.enforce({"note": value}).allowed is allowed


@pytest.mark.parametrize("value", [42, 4.5, None, True, {"a": 1}])
def test_unmeasurable_values_fail_closed(value):
    engine = ConstraintEngine([Constraint(field="note", op="len_lte", bound=10)])
    result = engine.enforce({"note": value})
    assert not result.allowed
    assert "no measurable length" in result.violations[0]


def test_len_lte_clip_truncates_string_and_list():
    engine = ConstraintEngine(
        [
            Constraint(field="note", op="len_lte", bound=3, mode=EnforcementMode.CLIP),
            Constraint(field="tags", op="len_lte", bound=2, mode=EnforcementMode.CLIP),
        ]
    )
    result = engine.enforce({"note": "abcdef", "tags": ["a", "b", "c"]})
    assert result.allowed
    assert result.action == {"note": "abc", "tags": ["a", "b"]}


def test_len_gte_cannot_clip():
    with pytest.raises(InvalidConstraintError):
        Constraint(field="note", op="len_gte", bound=3, mode=EnforcementMode.CLIP)


@pytest.mark.parametrize("bound", [-1, 2.5, "3", True, None, [3]])
def test_length_bound_must_be_non_negative_int(bound):
    with pytest.raises(InvalidConstraintError):
        Constraint(field="note", op="len_lte", bound=bound)


def test_length_clip_revalidated_against_minimum():
    # Truncating to satisfy len_lte 2 breaks len_gte 5; the final value
    # must not leave the system.
    engine = ConstraintEngine(
        [
            Constraint(field="note", op="len_lte", bound=2, mode=EnforcementMode.CLIP),
            Constraint(field="note", op="len_gte", bound=5),
        ]
    )
    result = engine.enforce({"note": "abcdef"})
    assert not result.allowed


def test_nested_length_constraint():
    engine = ConstraintEngine(
        [
            Constraint(
                field="message",
                path=("body",),
                op="len_lte",
                bound=4,
                mode=EnforcementMode.CLIP,
                required=True,
            )
        ]
    )
    result = engine.enforce({"message": {"body": "hello world"}})
    assert result.allowed
    assert result.action["message"]["body"] == "hell"
    assert not engine.enforce({"message": {}}).allowed


def test_verify_configuration_flags_contradictory_lengths():
    engine = ConstraintEngine(
        [
            Constraint(field="note", op="len_gte", bound=10),
            Constraint(field="note", op="len_lte", bound=3),
            Constraint(field="customer", path=("name",), op="len_gte", bound=5),
            Constraint(field="customer", path=("name",), op="len_lte", bound=2),
        ]
    )
    problems = engine.verify_configuration()
    assert len(problems) == 2
    assert "customer['name']" in problems[1]


# --- policy documents --------------------------------------------------------


def make_doc(rules):
    return PolicyDocument.from_dict(
        {"policy_id": "p", "version": 1, "schema_version": 1, "rules": rules}
    )


def test_policy_document_nested_and_length_rules_round_trip():
    doc = make_doc(
        [
            {
                "rule_id": "city",
                "field": "customer",
                "path": ["address", "city"],
                "op": "in",
                "bound": ["Seattle"],
                "required": True,
            },
            {"rule_id": "note-len", "field": "note", "op": "len_lte", "bound": 5, "mode": "clip"},
        ]
    )
    assert PolicyDocument.from_json(doc.canonical_json()) == doc
    assert doc.rules[0].path == ("address", "city")
    engine = doc.to_constraint_engine()
    result = engine.enforce(
        {"customer": {"address": {"city": "Seattle"}}, "note": "1234567"}
    )
    assert result.allowed
    assert result.action["note"] == "12345"
    assert not engine.enforce({"customer": "Seattle", "note": "x"}).allowed


def test_pathless_document_canonical_form_unchanged():
    # Documents written before item 8 keep their exact canonical JSON (and
    # therefore digest): "path" appears only when non-empty.
    doc = make_doc(
        [{"rule_id": "price-floor", "field": "price", "op": "gte", "bound": 19.99, "required": True}]
    )
    assert doc.canonical_json() == (
        '{"description":"","policy_id":"p","rules":[{"bound":19.99,'
        '"field":"price","mode":"reject","op":"gte","reason":"",'
        '"required":true,"rule_id":"price-floor"}],"schema_version":1,"version":1}'
    )
    assert "path" not in doc.rules[0].to_dict()


@pytest.mark.parametrize(
    "rule",
    [
        {"rule_id": "r", "field": "x", "path": "a.b", "op": "eq", "bound": 1},
        {"rule_id": "r", "field": "x", "path": [""], "op": "eq", "bound": 1},
        {"rule_id": "r", "field": "x", "path": [1], "op": "eq", "bound": 1},
        {"rule_id": "r", "field": "x", "op": "len_lte", "bound": -1},
        {"rule_id": "r", "field": "x", "op": "len_gte", "bound": 2.5},
        {"rule_id": "r", "field": "x", "op": "len_gte", "bound": True},
        {"rule_id": "r", "field": "x", "op": "len_gte", "bound": 3, "mode": "clip"},
    ],
)
def test_policy_validation_rejects_bad_path_and_length_rules(rule):
    with pytest.raises(PolicyValidationError):
        make_doc([rule])


def test_policy_contradictory_length_rules_rejected():
    with pytest.raises(PolicyValidationError, match="no satisfying length"):
        make_doc(
            [
                {"rule_id": "a", "field": "note", "op": "len_gte", "bound": 5},
                {"rule_id": "b", "field": "note", "op": "len_lte", "bound": 2},
            ]
        )


def test_policy_eq_against_length_rule_rejected():
    with pytest.raises(PolicyValidationError):
        make_doc(
            [
                {"rule_id": "a", "field": "note", "op": "eq", "bound": "hi"},
                {"rule_id": "b", "field": "note", "op": "len_gte", "bound": 5},
            ]
        )
    with pytest.raises(PolicyValidationError):
        make_doc(
            [
                {"rule_id": "a", "field": "note", "op": "eq", "bound": 42},
                {"rule_id": "b", "field": "note", "op": "len_lte", "bound": 5},
            ]
        )


def test_policy_in_against_length_rule_rejected():
    with pytest.raises(PolicyValidationError):
        make_doc(
            [
                {"rule_id": "a", "field": "note", "op": "in", "bound": ["a", "bb"]},
                {"rule_id": "b", "field": "note", "op": "len_gte", "bound": 5},
            ]
        )
    # One member long enough: satisfiable, accepted.
    make_doc(
        [
            {"rule_id": "a", "field": "note", "op": "in", "bound": ["a", "long-enough"]},
            {"rule_id": "b", "field": "note", "op": "len_gte", "bound": 5},
        ]
    )


def test_policy_rules_on_different_paths_do_not_contradict():
    doc = make_doc(
        [
            {"rule_id": "a", "field": "order", "path": ["ship_to"], "op": "len_gte", "bound": 5},
            {"rule_id": "b", "field": "order", "path": ["bill_to"], "op": "len_lte", "bound": 2},
        ]
    )
    assert len(doc.rules) == 2


def test_from_constraints_preserves_path_and_length():
    doc = PolicyDocument.from_constraints(
        "p",
        1,
        [city_rule(required=True), Constraint(field="note", op="len_lte", bound=5)],
        ["city", "note-len"],
    )
    assert doc.rules[0].path == ("address", "city")
    assert doc.rules[1].op == "len_lte"
    assert PolicyDocument.from_json(doc.canonical_json()) == doc


def test_policy_rule_direct_construction_validates_path():
    with pytest.raises(PolicyValidationError):
        PolicyRule(rule_id="r", field="x", path=(" ok",), op="eq", bound=1)
