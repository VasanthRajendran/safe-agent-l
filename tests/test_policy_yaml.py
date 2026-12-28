"""Optional strict YAML policy loading (roadmap item 9).

YAML is an alternate syntax for the same policy document, never a second
semantics: a YAML-loaded document validates, canonicalizes, and digests
exactly as the equivalent JSON document. The loader is safe-loader only,
with YAML 1.2 core scalar resolution (not PyYAML's YAML 1.1 defaults),
and rejects anchors, aliases, merge keys, custom/non-JSON tags,
duplicate keys, and non-string keys.

These tests skip when PyYAML is not installed (the core matrix installs
only ``[dev]``); CI runs them in a dedicated job with the ``[yaml]``
extra. The missing-dependency tests run everywhere.
"""

import sys

import pytest

from safeagentl import (
    DEFAULT_POLICY_YAML_MAX_BYTES,
    PolicyDocument,
    PolicyLoadError,
    PolicyStore,
    PolicyValidationError,
)

try:
    import yaml
except ImportError:  # pragma: no cover - exercised by the core CI matrix
    yaml = None

requires_yaml = pytest.mark.skipif(yaml is None, reason="PyYAML not installed ([yaml] extra)")

VALID_YAML = """\
policy_id: pricing
version: 3
schema_version: 1
description: minimum advertised price
rules:
  - rule_id: price-floor
    field: price
    op: gte
    bound: 19.99
    reason: MAP agreement
    required: true
  - rule_id: tool-allowlist
    field: tool
    op: in
    bound: [search, quote]
"""

VALID = {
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
        {"rule_id": "tool-allowlist", "field": "tool", "op": "in", "bound": ["search", "quote"]},
    ],
}


def yaml_with_bound(bound_literal):
    return (
        "policy_id: p\nversion: 1\nschema_version: 1\n"
        f"rules: [{{rule_id: r1, field: amount, op: eq, bound: {bound_literal}}}]\n"
    )


# -- happy paths: same document as JSON --------------------------------------


@requires_yaml
def test_from_yaml_str_bytes_and_bytearray_agree_with_json():
    from_yaml = PolicyDocument.from_yaml(VALID_YAML)
    assert PolicyDocument.from_yaml(VALID_YAML.encode("utf-8")) == from_yaml
    assert PolicyDocument.from_yaml(bytearray(VALID_YAML.encode("utf-8"))) == from_yaml
    assert from_yaml == PolicyDocument.from_dict(VALID)
    # Same canonical form and digest as the equivalent JSON document.
    assert from_yaml.digest == PolicyDocument.from_json(from_yaml.canonical_json()).digest
    assert PolicyDocument.from_yaml(VALID_YAML).identity == from_yaml.identity


@requires_yaml
def test_from_yaml_file(tmp_path):
    path = tmp_path / "pricing.policy.yaml"
    path.write_text(VALID_YAML, encoding="utf-8")
    assert PolicyDocument.from_yaml_file(path) == PolicyDocument.from_dict(VALID)
    assert PolicyDocument.from_yaml_file(str(path)) == PolicyDocument.from_dict(VALID)


@requires_yaml
def test_from_yaml_nested_path_and_length_rules():
    doc = PolicyDocument.from_yaml(
        "policy_id: p\nversion: 1\nschema_version: 1\nrules:\n"
        "  - rule_id: city\n    field: customer\n    path: [address, city]\n"
        "    op: len_lte\n    bound: 40\n"
    )
    assert doc.rules[0].path == ("address", "city")
    assert doc.rules[0].bound == 40


@requires_yaml
def test_yaml_12_core_scalar_resolution():
    # YAML 1.1 would silently reinterpret every one of these; the core
    # schema keeps them strings (or decimal), as a reviewer reads them.
    cases = {
        "yes": "yes",
        "on": "on",
        "off": "off",
        "1:30": "1:30",  # not sexagesimal 90
        "1_000": "1_000",  # not 1000
        "2026-12-28": "2026-12-28",  # not a date object
        "0123": 123,  # decimal, not octal 83
        "0o17": 15,
        "0x1F": 31,
        "1e3": 1000.0,
        "true": True,
        "false": False,
        "null": None,
        "~": None,
        "!!str yes": "yes",
        "'<<'": "<<",
    }
    for literal, expected in cases.items():
        doc = PolicyDocument.from_yaml(yaml_with_bound(literal))
        assert doc.rules[0].bound == expected, literal
        assert type(doc.rules[0].bound) is type(expected), literal


@requires_yaml
def test_safe_loader_defaults_are_not_polluted():
    # Building the strict loader must not mutate yaml.SafeLoader's tables.
    PolicyDocument.from_yaml(VALID_YAML)
    assert yaml.safe_load("a: yes\nb: 0123") == {"a": True, "b": 83}


# -- size and encoding envelope (same as JSON) --------------------------------


@requires_yaml
def test_size_limit_and_default():
    assert DEFAULT_POLICY_YAML_MAX_BYTES == 1_048_576
    size = len(VALID_YAML.encode("utf-8"))
    assert PolicyDocument.from_yaml(VALID_YAML, max_bytes=size).policy_id == "pricing"
    with pytest.raises(PolicyLoadError, match="over the .*byte.* limit"):
        PolicyDocument.from_yaml(VALID_YAML, max_bytes=size - 1)


@requires_yaml
def test_from_yaml_file_oversized_rejected_by_size(tmp_path):
    path = tmp_path / "big.yaml"
    path.write_text(VALID_YAML, encoding="utf-8")
    with pytest.raises(PolicyLoadError, match="over the 10-byte limit"):
        PolicyDocument.from_yaml_file(path, max_bytes=10)


@requires_yaml
@pytest.mark.parametrize(
    "data",
    [
        VALID_YAML.encode("utf-16"),
        b"\xef\xbb\xbf" + VALID_YAML.encode("utf-8"),  # UTF-8 BOM
        "\ufeff" + VALID_YAML,
        b"policy_id: \xff\xfe\n",  # not UTF-8
    ],
)
def test_non_utf8_and_bom_rejected(data):
    with pytest.raises(PolicyLoadError):
        PolicyDocument.from_yaml(data)


@requires_yaml
def test_from_yaml_rejects_wrong_input_type():
    with pytest.raises(TypeError, match="from_yaml expects str or bytes"):
        PolicyDocument.from_yaml({"policy_id": "p"})


# -- strictness: ambiguity and expansion are load errors ----------------------


@requires_yaml
@pytest.mark.parametrize(
    "text,match",
    [
        # Duplicate keys: top level, in a rule, nested in a bound, and via
        # an explicit !!str tag. PyYAML alone would keep the last value.
        (
            "policy_id: p\nversion: 1\nversion: 2\nschema_version: 1\n"
            "rules: [{rule_id: r, field: a, op: lte, bound: 1}]\n",
            "duplicate mapping key 'version'",
        ),
        (
            "policy_id: p\nversion: 1\nschema_version: 1\n"
            "rules: [{rule_id: r, field: a, op: eq, bound: {x: 1, x: 2}}]\n",
            "duplicate mapping key 'x'",
        ),
        (
            "policy_id: p\n!!str version: 1\nversion: 2\nschema_version: 1\n"
            "rules: [{rule_id: r, field: a, op: lte, bound: 1}]\n",
            "duplicate mapping key 'version'",
        ),
        # Anchors/aliases/merge keys: the loaded document must be the
        # reviewed text, spelled out in full.
        (
            "policy_id: &x p\nversion: 1\nschema_version: 1\n"
            "rules: [{rule_id: r, field: a, op: lte, bound: 1}]\n",
            "anchors are not accepted",
        ),
        ("policy_id: *undefined\n", "aliases are not accepted"),
        (
            "a: &a ['lol']\nb: &b [*a, *a]\nc: [*b, *b]\n",
            "anchors are not accepted",
        ),
        (
            "policy_id: p\nversion: 1\nschema_version: 1\nrules:\n"
            "  - <<: {rule_id: r}\n    field: a\n    op: lte\n    bound: 1\n",
            "merge keys",
        ),
        # Tags: Python, custom, and YAML's own non-JSON types.
        (
            "policy_id: !!python/object/apply:os.system ['echo pwned']\n",
            "tag .* is not accepted",
        ),
        ("%TAG !! tag:yaml.org,2002:python/object/\n---\npolicy_id: !!apply:os.system ['x']\n",
         "tag .* is not accepted"),
        ("policy_id: !custom p\n", "tag '!custom' is not accepted"),
        (yaml_with_bound("!!set {1: null, 2: null}"), "tag .* is not accepted"),
        (yaml_with_bound("!!binary aGk="), "tag .* is not accepted"),
        (yaml_with_bound("!!timestamp 2026-12-28"), "tag .* is not accepted"),
        (yaml_with_bound("="), "tag .* is not accepted"),
        # Non-string mapping keys cannot render in canonical JSON.
        (yaml_with_bound("{1: x}"), "mapping keys must be strings"),
        (yaml_with_bound("{true: x}"), "mapping keys must be strings"),
        (yaml_with_bound("{~: x}"), "mapping keys must be strings"),
        (yaml_with_bound("{[a, b]: x}"), "mapping keys must be strings"),
        # Non-finite numbers, as JSON rejects NaN/Infinity.
        (yaml_with_bound(".inf"), "non-finite"),
        (yaml_with_bound("-.inf"), "non-finite"),
        (yaml_with_bound(".nan"), "non-finite"),
        (yaml_with_bound("1e999"), "non-finite"),
        # Explicit tags get the core-schema grammar too.
        (yaml_with_bound("!!bool yes"), "invalid YAML boolean"),
        (yaml_with_bound("!!int '1_000'"), "invalid YAML integer"),
        (yaml_with_bound("!!float '1:30'"), "invalid YAML float"),
        # One document per stream; syntax errors carry line/column.
        ("---\npolicy_id: p\n---\nversion: 1\n", "another document"),
        ("policy_id: [unclosed\n", "invalid YAML at line"),
        ("policy_id: p\n\tversion: 1\n", "invalid YAML at line"),
    ],
)
def test_strict_yaml_rejections(text, match):
    with pytest.raises(PolicyLoadError, match=match):
        PolicyDocument.from_yaml(text)


@requires_yaml
def test_deep_nesting_and_huge_integers_rejected():
    deep = yaml_with_bound("[" * 500 + "]" * 500)
    with pytest.raises(PolicyLoadError, match="nesting exceeds 200"):
        PolicyDocument.from_yaml(deep)
    with pytest.raises(PolicyLoadError, match="4300-digit"):
        PolicyDocument.from_yaml(yaml_with_bound("9" * 5000))
    # Hex literals bypass CPython's decimal digit limit; the value cap
    # catches them.
    with pytest.raises(PolicyLoadError, match="4300-digit"):
        PolicyDocument.from_yaml(yaml_with_bound("0x" + "f" * 5000))


@requires_yaml
def test_unpaired_surrogate_rejected():
    text = (
        'policy_id: p\nversion: 1\nschema_version: 1\ndescription: "\\ud800"\n'
        "rules: [{rule_id: r, field: a, op: lte, bound: 1}]\n"
    )
    with pytest.raises(PolicyLoadError, match="unpaired surrogate"):
        PolicyDocument.from_yaml(text)


@requires_yaml
@pytest.mark.parametrize("text", ["", "# comment only\n", "---\n", "null\n", "- just\n- a\n- list\n"])
def test_non_document_yaml_is_schema_error_not_load_error(text):
    # Parity with JSON null / []: parses strictly, fails schema validation.
    with pytest.raises(PolicyValidationError):
        PolicyDocument.from_yaml(text)


@requires_yaml
def test_schema_violations_still_raise_validation_error():
    # version: yes is the string "yes" under core resolution, so this is
    # a schema error naming the path, not a silent boolean.
    text = (
        "policy_id: p\nversion: yes\nschema_version: 1\n"
        "rules: [{rule_id: r, field: a, op: lte, bound: 1, required: yes}]\n"
    )
    with pytest.raises(PolicyValidationError, match="version"):
        PolicyDocument.from_yaml(text)


# -- PolicyStore refresh -------------------------------------------------------


@requires_yaml
def test_refresh_yaml_and_yaml_file(tmp_path):
    store = PolicyStore(PolicyDocument.from_yaml(VALID_YAML))
    newer = VALID_YAML.replace("version: 3", "version: 4")
    result = store.refresh_yaml(newer)
    assert result.success and result.changed
    assert store.current_document.version == 4

    path = tmp_path / "pricing.policy.yaml"
    path.write_text(VALID_YAML.replace("version: 3", "version: 5"), encoding="utf-8")
    result = store.refresh_yaml_file(path)
    assert result.success and store.current_document.version == 5

    # Malformed YAML and a missing file are failed refreshes; the
    # last-known-good document stays active.
    result = store.refresh_yaml("policy_id: [unclosed\n")
    assert not result.success
    assert store.current_document.version == 5
    assert store.consecutive_refresh_failures == 1
    result = store.refresh_yaml_file(tmp_path / "missing.yaml")
    assert not result.success
    assert store.current_document.version == 5
    assert store.consecutive_refresh_failures == 2


# -- missing optional dependency ------------------------------------------------


def test_from_yaml_without_pyyaml_names_the_extra(monkeypatch):
    monkeypatch.setitem(sys.modules, "yaml", None)
    with pytest.raises(ImportError, match=r"safe-agent-l\[yaml\]"):
        PolicyDocument.from_yaml(VALID_YAML)


def test_refresh_yaml_without_pyyaml_is_failed_refresh(monkeypatch):
    store = PolicyStore(PolicyDocument.from_dict(VALID))
    monkeypatch.setitem(sys.modules, "yaml", None)
    result = store.refresh_yaml(VALID_YAML)
    assert not result.success
    assert "safe-agent-l[yaml]" in (result.error or "")
    assert store.current_document == PolicyDocument.from_dict(VALID)
