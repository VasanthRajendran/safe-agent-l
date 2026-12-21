"""Strict JSON policy loading: duplicate keys, non-finite numbers, size
limits, encoding, and explicit load errors (roadmap item 6)."""

import json

import pytest

from safeagentl import (
    DEFAULT_POLICY_JSON_MAX_BYTES,
    PolicyDocument,
    PolicyLoadError,
    PolicyValidationError,
)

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
VALID_TEXT = json.dumps(VALID)


def text_with_bound(bound_literal):
    return (
        '{"policy_id": "p", "version": 1, "schema_version": 1, "rules": '
        f'[{{"rule_id": "r1", "field": "amount", "op": "lte", "bound": {bound_literal}}}]}}'
    )


# -- happy paths --------------------------------------------------------------


def test_from_json_str_bytes_and_bytearray_agree():
    from_str = PolicyDocument.from_json(VALID_TEXT)
    assert PolicyDocument.from_json(VALID_TEXT.encode("utf-8")) == from_str
    assert PolicyDocument.from_json(bytearray(VALID_TEXT.encode("utf-8"))) == from_str
    assert from_str == PolicyDocument.from_dict(VALID)


def test_canonical_json_round_trips_through_from_json():
    doc = PolicyDocument.from_json(VALID_TEXT)
    assert PolicyDocument.from_json(doc.canonical_json()) == doc
    assert PolicyDocument.from_json(doc.canonical_json().encode("utf-8")).digest == doc.digest


def test_from_json_accepts_pretty_printed_and_unicode():
    data = dict(VALID, description="café — prix minimum")
    doc = PolicyDocument.from_json(json.dumps(data, indent=2, ensure_ascii=False))
    assert doc.description == "café — prix minimum"
    # Escaped form of the same text loads to the identical document.
    assert PolicyDocument.from_json(json.dumps(data)) == doc


def test_from_json_file(tmp_path):
    path = tmp_path / "pricing.policy.json"
    path.write_text(VALID_TEXT, encoding="utf-8")
    assert PolicyDocument.from_json_file(path) == PolicyDocument.from_dict(VALID)
    assert PolicyDocument.from_json_file(str(path)) == PolicyDocument.from_dict(VALID)


def test_exactly_at_size_limit_loads_and_one_byte_over_fails():
    size = len(VALID_TEXT.encode("utf-8"))
    assert PolicyDocument.from_json(VALID_TEXT, max_bytes=size).policy_id == "pricing"
    with pytest.raises(PolicyLoadError, match="over the .*byte.* limit"):
        PolicyDocument.from_json(VALID_TEXT, max_bytes=size - 1)


def test_size_limit_counts_utf8_bytes_not_characters():
    data = dict(VALID, description="é" * 50)  # 2 bytes each in UTF-8
    text = json.dumps(data, ensure_ascii=False)
    assert len(text.encode("utf-8")) > len(text)
    with pytest.raises(PolicyLoadError, match="over the"):
        PolicyDocument.from_json(text, max_bytes=len(text))


def test_default_limit_is_one_mib_and_enforced():
    assert DEFAULT_POLICY_JSON_MAX_BYTES == 1_048_576
    oversized = dict(VALID, description="x" * DEFAULT_POLICY_JSON_MAX_BYTES)
    with pytest.raises(PolicyLoadError, match="over the 1048576-byte limit"):
        PolicyDocument.from_json(json.dumps(oversized))
    # The same document loads when the caller raises the limit explicitly.
    doc = PolicyDocument.from_json(
        json.dumps(oversized), max_bytes=DEFAULT_POLICY_JSON_MAX_BYTES * 2
    )
    assert doc.policy_id == "pricing"


def test_from_json_file_oversized_rejected_by_size(tmp_path):
    path = tmp_path / "big.json"
    path.write_text(VALID_TEXT, encoding="utf-8")
    with pytest.raises(PolicyLoadError, match="over the 10-byte limit"):
        PolicyDocument.from_json_file(path, max_bytes=10)


# -- duplicate keys ------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    [
        # Top level: the classic silent-last-wins ambiguity.
        '{"policy_id": "p", "version": 1, "version": 2, "schema_version": 1,'
        ' "rules": [{"rule_id": "r", "field": "a", "op": "lte", "bound": 1}]}',
        # Inside a rule.
        '{"policy_id": "p", "version": 1, "schema_version": 1,'
        ' "rules": [{"rule_id": "r", "field": "a", "op": "lte", "bound": 1, "bound": 2}]}',
        # Nested inside a bound object.
        '{"policy_id": "p", "version": 1, "schema_version": 1,'
        ' "rules": [{"rule_id": "r", "field": "a", "op": "eq",'
        ' "bound": {"x": 1, "x": 2}}]}',
        # Duplicate via escape: "version" vs "versio\u006e" are the same key.
        '{"policy_id": "p", "version": 1, "versio\\u006e": 2, "schema_version": 1,'
        ' "rules": [{"rule_id": "r", "field": "a", "op": "lte", "bound": 1}]}',
    ],
)
def test_duplicate_keys_rejected_at_any_depth(text):
    with pytest.raises(PolicyLoadError, match="duplicate object key"):
        PolicyDocument.from_json(text)


def test_same_key_in_different_objects_is_fine():
    # Both rules use "bound" etc.; only duplicates within one object fail.
    assert PolicyDocument.from_json(VALID_TEXT).rule_ids == ("price-floor", "tool-allowlist")


# -- non-finite and extreme numbers --------------------------------------------


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_constants_rejected(literal):
    with pytest.raises(PolicyLoadError, match="non-finite"):
        PolicyDocument.from_json(text_with_bound(literal))


@pytest.mark.parametrize("literal", ["1e999", "-1e999", "1E400"])
def test_float_overflow_to_infinity_rejected(literal):
    with pytest.raises(PolicyLoadError, match="non-finite"):
        PolicyDocument.from_json(text_with_bound(literal))


def test_finite_extreme_numbers_load():
    doc = PolicyDocument.from_json(text_with_bound("1e308"))
    assert doc.get_rule("r1").bound == 1e308
    doc = PolicyDocument.from_json(text_with_bound("123456789012345678901234567890"))
    assert doc.get_rule("r1").bound == 123456789012345678901234567890


def test_integer_literal_digit_cap():
    with pytest.raises(PolicyLoadError, match="digit limit"):
        PolicyDocument.from_json(text_with_bound("9" * 4301))
    doc = PolicyDocument.from_json(text_with_bound("9" * 4300))
    assert doc.get_rule("r1").bound == int("9" * 4300)


# -- encoding and syntax --------------------------------------------------------


@pytest.mark.parametrize(
    "raw",
    [
        VALID_TEXT.encode("utf-16"),  # json.loads would auto-detect this
        VALID_TEXT.encode("utf-32"),
        b"\xef\xbb\xbf" + VALID_TEXT.encode("utf-8"),  # UTF-8 BOM
        b'{"policy_id": "p\xff"}',  # invalid UTF-8 byte
    ],
)
def test_non_utf8_and_bom_bytes_rejected(raw):
    with pytest.raises(PolicyLoadError):
        PolicyDocument.from_json(raw)


def test_bom_in_str_rejected():
    with pytest.raises(PolicyLoadError, match="byte-order mark"):
        PolicyDocument.from_json("\ufeff" + VALID_TEXT)


@pytest.mark.parametrize(
    "text",
    ["", "   ", "{", VALID_TEXT + " garbage", VALID_TEXT + VALID_TEXT, "{'single': 'quotes'}"],
)
def test_syntax_errors_are_load_errors_with_position(text):
    with pytest.raises(PolicyLoadError, match="invalid JSON at line"):
        PolicyDocument.from_json(text)


def test_unpaired_surrogate_escape_rejected():
    text = text_with_bound('"\\ud800"').replace('"op": "lte"', '"op": "eq"')
    with pytest.raises(PolicyLoadError, match="unpaired surrogate"):
        PolicyDocument.from_json(text)


def test_unpaired_surrogate_in_key_rejected():
    text = VALID_TEXT.replace('"description"', '"desc\\udfffription"')
    with pytest.raises(PolicyLoadError, match="unpaired surrogate"):
        PolicyDocument.from_json(text)


def test_valid_surrogate_pair_loads():
    text = text_with_bound('"\\ud83d\\ude00"').replace('"op": "lte"', '"op": "eq"')
    doc = PolicyDocument.from_json(text)
    assert doc.get_rule("r1").bound == "\U0001f600"


def test_surrogate_in_str_input_rejected():
    with pytest.raises(PolicyLoadError, match="UTF-8"):
        PolicyDocument.from_json('{"policy_id": "\ud800"}')


def test_deeply_nested_input_rejected_explicitly():
    nested = "[" * 500 + "]" * 500
    text = text_with_bound(nested).replace('"op": "lte"', '"op": "eq"')
    with pytest.raises(PolicyLoadError, match="nesting exceeds"):
        PolicyDocument.from_json(text)


def test_extremely_nested_input_is_load_error_not_recursion_error():
    nested = "[" * 100_000 + "]" * 100_000
    text = text_with_bound(nested).replace('"op": "lte"', '"op": "eq"')
    with pytest.raises(PolicyLoadError, match="nesting exceeds"):
        PolicyDocument.from_json(text)


def test_oversized_bytes_rejected_before_decoding():
    with pytest.raises(PolicyLoadError, match="over the 10-byte limit"):
        PolicyDocument.from_json(VALID_TEXT.encode("utf-8"), max_bytes=10)


def test_moderately_nested_bound_loads():
    nested = "[" * 50 + "1" + "]" * 50
    text = text_with_bound(nested).replace('"op": "lte"', '"op": "eq"')
    doc = PolicyDocument.from_json(text)
    assert PolicyDocument.from_json(doc.canonical_json()) == doc


# -- error taxonomy --------------------------------------------------------------


def test_schema_violations_are_validation_errors_not_load_errors():
    # Parses as strict JSON, violates the policy schema: same error as from_dict.
    with pytest.raises(PolicyValidationError, match="unknown document keys"):
        PolicyDocument.from_json(
            '{"policy_id": "p", "version": 1, "schema_version": 1, "surprise": true,'
            ' "rules": [{"rule_id": "r", "field": "a", "op": "lte", "bound": 1}]}'
        )
    with pytest.raises(PolicyValidationError, match="must be an object"):
        PolicyDocument.from_json('["not", "a", "document"]')
    with pytest.raises(PolicyValidationError, match="at least one rule"):
        PolicyDocument.from_json(
            '{"policy_id": "p", "version": 1, "schema_version": 1, "rules": []}'
        )


def test_wrong_input_type_is_type_error():
    for bad in (VALID, 42, None, ["x"]):
        with pytest.raises(TypeError, match="str or bytes"):
            PolicyDocument.from_json(bad)


@pytest.mark.parametrize("bad_limit", [0, -1, True, 1.5, "1024", None])
def test_invalid_max_bytes_rejected(bad_limit):
    with pytest.raises(ValueError, match="max_bytes must be a positive integer"):
        PolicyDocument.from_json(VALID_TEXT, max_bytes=bad_limit)
    with pytest.raises(ValueError, match="max_bytes must be a positive integer"):
        PolicyDocument.from_json_file("whatever.json", max_bytes=bad_limit)


def test_missing_file_is_oserror_not_load_error(tmp_path):
    with pytest.raises(FileNotFoundError):
        PolicyDocument.from_json_file(tmp_path / "does-not-exist.json")


def test_directory_path_is_oserror(tmp_path):
    with pytest.raises(IsADirectoryError):
        PolicyDocument.from_json_file(tmp_path)


def test_load_error_is_value_error():
    assert issubclass(PolicyLoadError, ValueError)
    with pytest.raises(ValueError):
        PolicyDocument.from_json("{not json")
