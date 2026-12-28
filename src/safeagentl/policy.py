"""Validated, immutable policy documents (declarative policies, schema 1).

A :class:`PolicyDocument` is the declarative form of a
:class:`~safeagentl.constraints.ConstraintEngine` configuration: a named,
versioned set of rules with stable rule IDs that can be reviewed, diffed,
and identified outside code. Every document has a canonical JSON rendering
and a SHA-256 digest over it, so two documents are the same policy if and
only if their digests match, and decision traces can name exactly which
policy governed a decision (see
:attr:`~safeagentl.constraints.ConstraintEngine.policy_identity`).

Scope limits, stated plainly:

* Documents can be built in code, from an already-parsed mapping
  (:meth:`PolicyDocument.from_dict`), or loaded strictly from JSON text or
  a JSON file (:meth:`PolicyDocument.from_json` /
  :meth:`PolicyDocument.from_json_file`). JSON is the canonical serialized
  form. The strict loader rejects duplicate object keys, non-finite
  numbers, unpaired surrogates, and inputs over a size limit, rather than
  silently accepting what Python's default JSON parser tolerates. YAML is
  an optional alternate syntax for the same document
  (:meth:`PolicyDocument.from_yaml` /
  :meth:`PolicyDocument.from_yaml_file`, via the ``[yaml]`` extra; the
  core stays zero-dependency): safe-loader only, YAML 1.2 core scalar
  resolution, and anchors, aliases, merge keys, custom tags, duplicate
  keys, and non-string keys are rejected, so the text a human reviewed is
  the document that loads. A YAML-loaded document has the same canonical
  JSON and digest as the equivalent JSON document.
* The digest is an *identity*, not a signature. Anyone can recompute it, so
  it detects accidental drift and names a policy exactly; it does not prove
  who authored the document. Authenticity needs signing or anchoring the
  digest somewhere trusted, outside this module.
* :class:`PolicyStore` holds one validated document at a time and swaps it
  atomically on a successful refresh. A failed refresh (loader error,
  invalid document, wrong ``policy_id``, version rollback, or a same-version
  document with different content) preserves the last-known-good document
  and records the failure. The store never fetches on its own: the caller
  supplies the loader and decides when to refresh.
* A rule's ``field`` is a literal top-level action key; an optional
  ``path`` list names explicit mapping keys below it for nested actions
  (segments are literal keys, never dot-parsed; no list indices or
  wildcards). Length operators ``len_gte`` / ``len_lte`` bound the length
  of a string or list value. There is no regex operator and no expression
  language.
* Bounds must be JSON values (``None``, bool, int, finite float, str, list,
  or dict with string keys), because a document must survive canonical JSON
  rendering byte-for-byte. In-code constraints with non-JSON bounds (sets,
  custom objects) cannot be expressed as documents.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from .constraints import (
    LENGTH_OPERATORS,
    Constraint,
    ConstraintEngine,
    EnforcementMode,
    InvalidConstraintError,
    validate_path,
)

#: The policy-document schema version this release reads and writes.
POLICY_SCHEMA_VERSION = 1

#: Default size cap for strict JSON policy loading, in bytes (1 MiB). A
#: policy document is a reviewed configuration artifact, not a data dump;
#: the cap keeps a hostile or accidental oversized input from being parsed
#: at all. Callers with a legitimately larger document pass ``max_bytes``
#: explicitly to :meth:`PolicyDocument.from_json` /
#: :meth:`PolicyDocument.from_json_file`.
DEFAULT_POLICY_JSON_MAX_BYTES = 1_048_576

#: Default size cap for strict YAML policy loading, in bytes (1 MiB), the
#: same default as JSON: YAML is an alternate syntax for the same reviewed
#: artifact, not a larger one. Override via ``max_bytes`` on
#: :meth:`PolicyDocument.from_yaml` / :meth:`PolicyDocument.from_yaml_file`.
DEFAULT_POLICY_YAML_MAX_BYTES = 1_048_576

# Strict-loader structural caps, applied on top of the byte limit. A real
# policy nests a handful of levels (document -> rules -> bound containers);
# 200 is far above legitimate use and far below the interpreter recursion
# limit, so deeply nested input fails with an explicit error instead of a
# RecursionError. The integer-digit cap mirrors CPython's own default
# int<->str conversion limit (4300 digits) on every supported Python, so a
# document accepted on one version is accepted on all of them.
_MAX_POLICY_DEPTH = 200
_MAX_INTEGER_DIGITS = 4300
_MAX_INTEGER_VALUE = 10**_MAX_INTEGER_DIGITS

_SUPPORTED_SCHEMA_VERSIONS = (1,)

# IDs are deliberately boring: they end up in traces, diffs, and URLs, so
# they must not carry whitespace or shell/markup surprises. 128 chars max.
_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

_OPERATORS = frozenset({"gte", "lte", "gt", "lt", "eq", "in", "not_in", "len_gte", "len_lte"})
_ORDERING_OPERATORS = frozenset({"gte", "lte", "gt", "lt"})
_MEMBERSHIP_OPERATORS = frozenset({"in", "not_in"})

_RULE_KEYS = frozenset({"rule_id", "field", "path", "op", "bound", "mode", "reason", "required"})
_RULE_REQUIRED_KEYS = ("rule_id", "field", "op", "bound")
_DOCUMENT_KEYS = frozenset({"policy_id", "version", "schema_version", "rules", "description"})
_DOCUMENT_REQUIRED_KEYS = ("policy_id", "version", "schema_version", "rules")


class PolicyValidationError(ValueError):
    """Raised when a policy document or rule is malformed or contradictory.

    ``path`` locates the offending value inside the document (for example
    ``"rules[2].bound"``) when one is known; it is also prefixed to the
    message so the string form is self-contained.
    """

    def __init__(self, message: str, path: str = "") -> None:
        self.path = path
        super().__init__(f"{path}: {message}" if path else message)


def _fail(message: str, path: str) -> PolicyValidationError:
    return PolicyValidationError(message, path)


class PolicyLoadError(ValueError):
    """Raised when JSON or YAML policy text cannot be loaded strictly.

    This covers failures *before* schema validation: input over the size
    limit, non-UTF-8 bytes, a byte-order mark, syntax errors, duplicate
    object keys, non-finite numbers (``NaN``/``Infinity`` or a literal
    that overflows to infinity), unpaired surrogates, and nesting past
    the structural cap; for YAML also anchors, aliases, merge keys,
    custom or non-JSON tags, non-string mapping keys, and multiple
    documents in one stream. A document that parses strictly but
    violates the policy schema raises :class:`PolicyValidationError`
    instead. File-system failures (missing file, permissions) propagate
    as the usual :class:`OSError`, and YAML loading without PyYAML
    installed raises :class:`ImportError` naming the ``[yaml]`` extra.
    """


def _validate_max_bytes(max_bytes: int) -> int:
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError(f"max_bytes must be a positive integer, got {max_bytes!r}")
    return max_bytes


def _object_without_duplicates(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    """``object_pairs_hook`` that rejects duplicate keys at any depth.

    Python's default keeps the last value silently, so
    ``{"version": 1, "version": 2}`` would load as version 2 while a human
    reviewer reading the file sees two claims. For a policy artifact that
    ambiguity is a defect, not a convenience.
    """
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise PolicyLoadError(
                f"duplicate object key {key!r}: strict JSON policy loading "
                "rejects ambiguous documents instead of keeping the last value"
            )
        result[key] = value
    return result


def _reject_non_finite_constant(name: str) -> Any:
    # parse_constant hook: called for NaN / Infinity / -Infinity, which
    # Python's parser accepts by default even though they are not JSON.
    raise PolicyLoadError(f"non-finite number {name!r} is not valid JSON and cannot appear in a policy document")


def _parse_finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise PolicyLoadError(
            f"number {text!r} overflows to a non-finite value and cannot appear in a policy document"
        )
    return value


def _parse_bounded_int(text: str) -> int:
    digits = text.lstrip("-")
    if len(digits) > _MAX_INTEGER_DIGITS:
        raise PolicyLoadError(
            f"integer literal with {len(digits)} digits exceeds the "
            f"{_MAX_INTEGER_DIGITS}-digit limit for policy documents"
        )
    return int(text)


def _check_loaded_structure(value: Any, format_name: str = "JSON") -> None:
    """Reject non-JSON values, unpaired surrogates, and excessive nesting.

    ``"\\ud800"`` parses to a lone-surrogate string that is not valid
    Unicode text: it cannot be encoded as UTF-8, so it could never appear
    in the canonical rendering the digest is taken over. Reject it at load
    time with an explicit error instead of failing later inside digest
    computation. The type, finiteness, and integer-size checks are
    unreachable from strict JSON (its parser hooks reject those first);
    they are the YAML loader's guarantee that what it hands to schema
    validation is exactly a JSON value. Iterative, so the check itself
    cannot overflow the stack on the deeply nested input it exists to
    reject.
    """
    stack: List[Tuple[Any, int]] = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > _MAX_POLICY_DEPTH:
            raise PolicyLoadError(
                f"{format_name} nesting exceeds {_MAX_POLICY_DEPTH} levels; a policy document "
                "nests only a handful of levels (document, rules, bound values)"
            )
        if node is None or isinstance(node, bool):
            continue
        if isinstance(node, str):
            for char in node:
                if "\ud800" <= char <= "\udfff":
                    raise PolicyLoadError(
                        "string contains an unpaired surrogate (for example a "
                        "lone \\ud800 escape), which is not valid Unicode text "
                        "and cannot be rendered in canonical JSON"
                    )
        elif type(node) is int:
            if abs(node) >= _MAX_INTEGER_VALUE:
                raise PolicyLoadError(
                    f"integer with more than {_MAX_INTEGER_DIGITS} digits exceeds the "
                    f"{_MAX_INTEGER_DIGITS}-digit limit for policy documents"
                )
        elif isinstance(node, float):
            if not math.isfinite(node):
                raise PolicyLoadError(
                    f"non-finite number {node!r} cannot appear in a policy document; "
                    "it could not be rendered in canonical JSON"
                )
        elif isinstance(node, dict):
            for key, item in node.items():
                if not isinstance(key, str):
                    raise PolicyLoadError(
                        f"mapping keys must be strings, got {key!r}; a policy "
                        "document is a JSON value, whose object keys are strings"
                    )
                stack.append((key, depth + 1))
                stack.append((item, depth + 1))
        elif isinstance(node, list):
            for item in node:
                stack.append((item, depth + 1))
        else:
            raise PolicyLoadError(
                f"value of type {type(node).__name__} is not a JSON value and "
                "cannot appear in a policy document"
            )


def _load_strict_json(text: str) -> Any:
    try:
        parsed = json.loads(
            text,
            object_pairs_hook=_object_without_duplicates,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
            parse_int=_parse_bounded_int,
        )
    except PolicyLoadError:
        raise
    except json.JSONDecodeError as exc:
        raise PolicyLoadError(
            f"invalid JSON at line {exc.lineno} column {exc.colno}: {exc.msg}"
        ) from exc
    except RecursionError:
        raise PolicyLoadError(
            f"JSON nesting exceeds {_MAX_POLICY_DEPTH} levels; a policy document "
            "nests only a handful of levels (document, rules, bound values)"
        ) from None
    _check_loaded_structure(parsed)
    return parsed


def _decode_policy_text(
    data: Union[str, bytes, bytearray], format_name: str, max_bytes: int
) -> str:
    """Shared strict input handling for the JSON and YAML loaders.

    Size limit first (UTF-8 byte count for ``str`` input), UTF-8 only
    (UTF-16/32 and a byte-order mark rejected, never auto-detected), so
    both serialized forms accept exactly the same envelope.
    """
    if isinstance(data, (bytes, bytearray)):
        if len(data) > max_bytes:
            raise PolicyLoadError(
                f"policy {format_name} is {len(data)} bytes, over the {max_bytes}-byte "
                "limit; pass max_bytes explicitly for a larger document"
            )
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PolicyLoadError(
                f"policy {format_name} is not valid UTF-8 ({exc}); UTF-16/UTF-32 "
                "input is not accepted, re-encode the document as UTF-8"
            ) from exc
    elif isinstance(data, str):
        try:
            encoded = data.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise PolicyLoadError(
                f"policy {format_name} text is not encodable as UTF-8 ({exc}); "
                "it likely contains unpaired surrogates"
            ) from exc
        if len(encoded) > max_bytes:
            raise PolicyLoadError(
                f"policy {format_name} is {len(encoded)} bytes when encoded as "
                f"UTF-8, over the {max_bytes}-byte limit; pass max_bytes "
                "explicitly for a larger document"
            )
        text = data
    else:
        raise TypeError(
            f"from_{format_name.lower()} expects str or bytes, got {type(data).__name__}; "
            "use from_dict for an already-parsed mapping"
        )
    if text.startswith("\ufeff"):
        raise PolicyLoadError(
            f"policy {format_name} starts with a byte-order mark; save the document "
            "as UTF-8 without a BOM"
        )
    return text


def _read_policy_file(
    path: Union[str, "os.PathLike[str]"], format_name: str, max_bytes: int
) -> bytes:
    """Read at most ``max_bytes + 1`` bytes, so an oversized file is
    rejected by size without being loaded into memory whole."""
    with open(path, "rb") as handle:
        raw = handle.read(max_bytes + 1)
    if len(raw) > max_bytes:
        raise PolicyLoadError(
            f"policy {format_name} file {os.fspath(path)!r} is over the "
            f"{max_bytes}-byte limit; pass max_bytes explicitly for a "
            "larger document"
        )
    return raw


# YAML scalar resolution follows the YAML 1.2 core schema, not PyYAML's
# YAML 1.1 defaults. Under 1.1, ``yes``/``on`` load as booleans, ``0123``
# as octal 83, ``1:30`` as the integer 90, ``1_000`` as 1000, and a bare
# date as a ``datetime.date``: silent reinterpretations of text a human
# reviewed as something else. Under the core schema those are plain
# strings (or, for ``0123``, the decimal 123), ``true``/``false`` are the
# only booleans, and the only numbers are decimal/``0o``/``0x`` integers
# and ordinary floats. ``.inf``/``.nan`` still resolve as floats so the
# structure check can reject them as non-finite, exactly as JSON rejects
# ``Infinity``/``NaN``, instead of quietly becoming strings.
_YAML_BOOL_PATTERN = re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$")
_YAML_INT_PATTERN = re.compile(r"^(?:[-+]?[0-9]+|0o[0-7]+|0x[0-9a-fA-F]+)$")
_YAML_FLOAT_PATTERN = re.compile(
    r"^(?:[-+]?(?:\.[0-9]+|[0-9]+\.[0-9]*)(?:[eE][-+]?[0-9]+)?"
    r"|[-+]?[0-9]+[eE][-+]?[0-9]+"
    r"|[-+]?\.(?:inf|Inf|INF)"
    r"|\.(?:nan|NaN|NAN))$"
)
_YAML_TAG_PREFIX = "tag:yaml.org,2002:"
_YAML_ALLOWED_TAGS = frozenset(
    _YAML_TAG_PREFIX + name for name in ("str", "int", "float", "bool", "null", "seq", "map")
)

_yaml_loader_class: Any = None


def _strict_yaml_loader_class(yaml_module: Any) -> Any:
    """Build (once) the strict ``yaml.SafeLoader`` subclass.

    Safe-loader only: no Python-object construction ever. On top of that,
    anchors and aliases are rejected while composing (an alias would let
    the loaded document contain values the reviewed text never spells
    out, and nested aliases are the classic expansion attack), mapping
    keys must be strings with no duplicates, and scalar resolution and
    construction follow the YAML 1.2 core schema above, including for
    explicitly tagged scalars (``!!bool yes`` is rejected, not True).
    """
    global _yaml_loader_class
    if _yaml_loader_class is not None:
        return _yaml_loader_class

    class _StrictYamlLoader(yaml_module.SafeLoader):
        pass

    # Copy-on-write in PyYAML's add_* classmethods keeps SafeLoader's own
    # tables untouched; the removal pass needs an explicit copy first.
    resolvers = {
        char: [
            (tag, regexp)
            for tag, regexp in entries
            if tag
            not in (
                _YAML_TAG_PREFIX + "bool",
                _YAML_TAG_PREFIX + "int",
                _YAML_TAG_PREFIX + "float",
                _YAML_TAG_PREFIX + "timestamp",
            )
        ]
        for char, entries in yaml_module.SafeLoader.yaml_implicit_resolvers.items()
    }
    _StrictYamlLoader.yaml_implicit_resolvers = resolvers
    _StrictYamlLoader.add_implicit_resolver(
        _YAML_TAG_PREFIX + "bool", _YAML_BOOL_PATTERN, list("tTfF")
    )
    _StrictYamlLoader.add_implicit_resolver(
        _YAML_TAG_PREFIX + "int", _YAML_INT_PATTERN, list("-+0123456789")
    )
    _StrictYamlLoader.add_implicit_resolver(
        _YAML_TAG_PREFIX + "float", _YAML_FLOAT_PATTERN, list("-+0123456789.")
    )

    def compose_node(self: Any, parent: Any, index: Any) -> Any:
        event = self.peek_event()
        if isinstance(event, yaml_module.events.AliasEvent):
            raise PolicyLoadError(
                "YAML aliases are not accepted in a policy document; write "
                "each value out in full so the reviewed text is the loaded "
                "document"
            )
        if getattr(event, "anchor", None) is not None:
            raise PolicyLoadError(
                "YAML anchors are not accepted in a policy document; write "
                "each value out in full so the reviewed text is the loaded "
                "document"
            )
        return yaml_module.SafeLoader.compose_node(self, parent, index)

    def construct_mapping(self: Any, node: Any, deep: bool = False) -> Dict[str, Any]:
        mapping: Dict[str, Any] = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=True)
            if not isinstance(key, str):
                raise PolicyLoadError(
                    f"YAML mapping keys must be strings, got {key!r}; a policy "
                    "document is a JSON value, whose object keys are strings "
                    "(quote the key if a string was meant)"
                )
            if key in mapping:
                raise PolicyLoadError(
                    f"duplicate mapping key {key!r}: strict YAML policy loading "
                    "rejects ambiguous documents instead of keeping the last value"
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping

    def construct_yaml_bool(loader: Any, node: Any) -> bool:
        if not _YAML_BOOL_PATTERN.match(node.value):
            raise PolicyLoadError(
                f"invalid YAML boolean {node.value!r}: only true/false are "
                "booleans in a policy document (quote it if a string was meant)"
            )
        return node.value in ("true", "True", "TRUE")

    def construct_yaml_int(loader: Any, node: Any) -> int:
        value = node.value
        if not _YAML_INT_PATTERN.match(value):
            raise PolicyLoadError(
                f"invalid YAML integer {value!r}: write a decimal, 0o, or 0x "
                "integer (no underscores, sexagesimal, or leading-zero octal)"
            )
        try:
            if value.startswith("0x"):
                return int(value, 16)
            if value.startswith("0o"):
                return int(value, 8)
            return int(value)
        except ValueError:
            raise PolicyLoadError(
                f"integer literal exceeds the {_MAX_INTEGER_DIGITS}-digit "
                "limit for policy documents"
            ) from None

    def construct_yaml_float(loader: Any, node: Any) -> float:
        value = node.value
        if not _YAML_FLOAT_PATTERN.match(value):
            raise PolicyLoadError(
                f"invalid YAML float {value!r}: write an ordinary decimal float"
            )
        lowered = value.lower()
        if lowered in (".inf", "+.inf"):
            return math.inf
        if lowered == "-.inf":
            return -math.inf
        if lowered == ".nan":
            return math.nan
        return float(value)

    _StrictYamlLoader.compose_node = compose_node
    _StrictYamlLoader.construct_mapping = construct_mapping
    _StrictYamlLoader.add_constructor(_YAML_TAG_PREFIX + "bool", construct_yaml_bool)
    _StrictYamlLoader.add_constructor(_YAML_TAG_PREFIX + "int", construct_yaml_int)
    _StrictYamlLoader.add_constructor(_YAML_TAG_PREFIX + "float", construct_yaml_float)
    _yaml_loader_class = _StrictYamlLoader
    return _StrictYamlLoader


def _check_yaml_node_tree(yaml_module: Any, root: Any) -> None:
    """Reject non-JSON tags, merge keys, and excessive nesting pre-construction.

    Only plain scalars, sequences, and mappings may appear. Custom tags
    (``!foo``), Python tags, and YAML's own non-JSON types (``!!set``,
    ``!!binary``, ``!!timestamp``, ``!!omap``) are load errors, as is the
    merge key ``<<`` (merging would put values in the loaded document
    that the reviewed text does not spell out at that spot). Iterative,
    with a visited set, so the check cannot overflow the stack or loop
    on the input it exists to reject.
    """
    stack: List[Tuple[Any, int]] = [(root, 0)]
    seen: set = set()
    while stack:
        node, depth = stack.pop()
        if id(node) in seen:
            raise PolicyLoadError(
                "YAML aliases are not accepted in a policy document; write "
                "each value out in full so the reviewed text is the loaded "
                "document"
            )
        seen.add(id(node))
        if depth > _MAX_POLICY_DEPTH:
            raise PolicyLoadError(
                f"YAML nesting exceeds {_MAX_POLICY_DEPTH} levels; a policy document "
                "nests only a handful of levels (document, rules, bound values)"
            )
        if node.tag == _YAML_TAG_PREFIX + "merge":
            raise PolicyLoadError(
                "YAML merge keys (<<) are not accepted in a policy document; "
                "write each mapping out in full so the reviewed text is the "
                "loaded document (quote '<<' if a literal key was meant)"
            )
        if node.tag not in _YAML_ALLOWED_TAGS:
            raise PolicyLoadError(
                f"YAML tag {node.tag!r} is not accepted in a policy document; "
                "only plain scalars, sequences, and mappings load (no custom, "
                "Python, set, binary, or timestamp tags)"
            )
        if isinstance(node, yaml_module.nodes.MappingNode):
            for key_node, value_node in node.value:
                stack.append((key_node, depth + 1))
                stack.append((value_node, depth + 1))
        elif isinstance(node, yaml_module.nodes.SequenceNode):
            for item_node in node.value:
                stack.append((item_node, depth + 1))


def _yaml_error_message(exc: Any) -> str:
    problem = getattr(exc, "problem", None)
    mark = getattr(exc, "problem_mark", None)
    if problem and mark is not None:
        return f"invalid YAML at line {mark.line + 1} column {mark.column + 1}: {problem}"
    if problem:
        return f"invalid YAML: {problem}"
    return f"invalid YAML: {str(exc).splitlines()[0] if str(exc) else type(exc).__name__}"


def _load_strict_yaml(text: str) -> Any:
    try:
        import yaml
    except ImportError:
        raise ImportError(
            "YAML policy loading requires PyYAML, which is not installed; "
            "install it with: pip install 'safe-agent-l[yaml]' "
            "(the core package stays zero-dependency; JSON loading needs "
            "no extra)"
        ) from None
    loader = _strict_yaml_loader_class(yaml)(text)
    try:
        try:
            node = loader.get_single_node()
        except PolicyLoadError:
            raise
        except yaml.YAMLError as exc:
            raise PolicyLoadError(_yaml_error_message(exc)) from exc
        except RecursionError:
            raise PolicyLoadError(
                f"YAML nesting exceeds {_MAX_POLICY_DEPTH} levels; a policy document "
                "nests only a handful of levels (document, rules, bound values)"
            ) from None
        if node is None:
            return None  # empty stream: schema validation rejects it, as JSON null
        _check_yaml_node_tree(yaml, node)
        try:
            parsed = loader.construct_document(node)
        except PolicyLoadError:
            raise
        except yaml.YAMLError as exc:
            raise PolicyLoadError(_yaml_error_message(exc)) from exc
        except RecursionError:
            raise PolicyLoadError(
                f"YAML nesting exceeds {_MAX_POLICY_DEPTH} levels; a policy document "
                "nests only a handful of levels (document, rules, bound values)"
            ) from None
    finally:
        loader.dispose()
    _check_loaded_structure(parsed, "YAML")
    return parsed


def _validate_id(value: Any, path: str, label: str) -> str:
    if not isinstance(value, str) or not _ID_PATTERN.match(value):
        raise _fail(
            f"{label} must be a string matching {_ID_PATTERN.pattern} "
            f"(letters, digits, '.', '_', '-'; max 128 chars), got {value!r}",
            path,
        )
    return value


def _freeze_json(value: Any, path: str) -> Any:
    """Validate ``value`` is a JSON value and return an immutable copy.

    Lists become tuples and mappings become read-only mapping proxies, so a
    validated document cannot be mutated through a reference the caller
    kept. Non-finite floats are rejected: JSON has no NaN/Infinity, and a
    bound that cannot be rendered canonically cannot be digested honestly.
    """
    if value is None or isinstance(value, (bool, str)):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise _fail(f"non-finite number {value!r} is not a JSON value", path)
        return value + 0.0  # normalize -0.0 so equal bounds digest equally
    if isinstance(value, (list, tuple)):
        return tuple(_freeze_json(item, f"{path}[{index}]") for index, item in enumerate(value))
    if isinstance(value, Mapping):
        frozen: Dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise _fail(f"object keys must be strings, got {key!r}", path)
            frozen[key] = _freeze_json(item, f"{path}.{key}" if path else key)
        return MappingProxyType(frozen)
    raise _fail(
        f"value of type {type(value).__name__} is not a JSON value "
        "(allowed: null, bool, int, finite float, str, list, object with string keys)",
        path,
    )


def _thaw_json(value: Any) -> Any:
    """Inverse of :func:`_freeze_json`: a fresh, mutable deep copy."""
    if isinstance(value, tuple):
        return [_thaw_json(item) for item in value]
    if isinstance(value, Mapping):
        return {key: _thaw_json(item) for key, item in value.items()}
    return value


def _canonical_json(value: Any) -> str:
    """Canonical JSON: sorted object keys, no insignificant whitespace.

    Array order is preserved (rule order is part of a policy's meaning:
    clipping applies in order), so reordering rules changes the digest.
    Rendered with ``ensure_ascii=False``; digests are taken over the UTF-8
    encoding of this string.
    """
    return json.dumps(
        _thaw_json(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _validate_bound(op: str, bound: Any, path: str) -> None:
    """Operator-specific bound shape checks, on the frozen bound."""
    if op in _ORDERING_OPERATORS:
        if isinstance(bound, bool) or not isinstance(bound, (int, float, str)):
            raise _fail(
                f"operator '{op}' needs a numeric or string bound, got {bound!r}",
                path,
            )
        if isinstance(bound, str) and not bound:
            raise _fail(f"operator '{op}' needs a non-empty string bound", path)
    elif op in _MEMBERSHIP_OPERATORS:
        if not isinstance(bound, tuple):
            raise _fail(
                f"operator '{op}' needs a list bound (a string bound would "
                f"silently become a substring check), got {bound!r}",
                path,
            )
        if not bound:
            raise _fail(f"operator '{op}' needs a non-empty list bound", path)
        rendered = [_canonical_json(item) for item in bound]
        if len(set(rendered)) != len(rendered):
            raise _fail(f"operator '{op}' bound contains duplicate entries", path)
    elif op in LENGTH_OPERATORS:
        if type(bound) is not int or bound < 0:
            raise _fail(
                f"operator '{op}' needs a non-negative integer length bound, "
                f"got {bound!r}",
                path,
            )
    # "eq" accepts any JSON value, including null and containers.


@dataclass(frozen=True)
class PolicyRule:
    """One immutable rule in a policy document, with a stable ``rule_id``.

    ``bound`` is deep-frozen at construction (lists become tuples, dicts
    become read-only mappings); use :meth:`to_dict` or :meth:`to_constraint`
    for mutable copies. ``mode`` accepts an
    :class:`~safeagentl.constraints.EnforcementMode` or its string value
    (``"reject"`` / ``"clip"``); clipping restrictions match
    :class:`~safeagentl.constraints.Constraint` exactly.
    """

    rule_id: str
    field: str
    op: str
    bound: Any
    mode: EnforcementMode = EnforcementMode.REJECT
    reason: str = ""
    required: bool = False
    path: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        _validate_id(self.rule_id, "rule_id", "rule_id")
        if (
            not isinstance(self.field, str)
            or not self.field
            or self.field.strip() != self.field
            or "\x00" in self.field
        ):
            raise _fail(
                f"field must be a non-empty string without surrounding "
                f"whitespace, got {self.field!r}",
                "field",
            )
        if not isinstance(self.op, str) or self.op not in _OPERATORS:
            raise _fail(
                f"unknown operator {self.op!r}; valid operators: {sorted(_OPERATORS)}",
                "op",
            )
        mode = self.mode
        if isinstance(mode, str) and not isinstance(mode, EnforcementMode):
            try:
                mode = EnforcementMode(mode)
            except ValueError:
                raise _fail(
                    f"unknown mode {mode!r}; valid modes: "
                    f"{sorted(member.value for member in EnforcementMode)}",
                    "mode",
                ) from None
        if not isinstance(mode, EnforcementMode):
            raise _fail(f"mode must be an EnforcementMode or its value, got {mode!r}", "mode")
        object.__setattr__(self, "mode", mode)
        if not isinstance(self.reason, str):
            raise _fail(f"reason must be a string, got {self.reason!r}", "reason")
        if type(self.required) is not bool:
            raise _fail(f"required must be a bool, got {self.required!r}", "required")
        try:
            object.__setattr__(self, "path", validate_path(self.path))
        except InvalidConstraintError as exc:
            raise _fail(str(exc), "path") from exc
        frozen_bound = _freeze_json(self.bound, "bound")
        _validate_bound(self.op, frozen_bound, "bound")
        object.__setattr__(self, "bound", frozen_bound)
        # Reuse Constraint's own validation (notably strict-operator +
        # CLIP) so a document can never express a rule the engine would
        # refuse to enforce.
        try:
            Constraint(
                field=self.field,
                op=self.op,
                bound=_thaw_json(frozen_bound),
                mode=mode,
                reason=self.reason,
                required=self.required,
                path=self.path,
            )
        except InvalidConstraintError as exc:
            raise _fail(str(exc), "op") from exc

    def to_dict(self) -> Dict[str, Any]:
        """The rule as a plain JSON-compatible dict (a fresh deep copy).

        ``path`` is included only when non-empty, so documents written
        before nested paths existed keep their exact canonical form and
        digest.
        """
        result: Dict[str, Any] = {
            "rule_id": self.rule_id,
            "field": self.field,
            "op": self.op,
            "bound": _thaw_json(self.bound),
            "mode": self.mode.value,
            "reason": self.reason,
            "required": self.required,
        }
        if self.path:
            result["path"] = list(self.path)
        return result

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PolicyRule":
        """Build a rule from a parsed mapping, rejecting unknown keys."""
        return cls._from_dict(data, path="")

    @classmethod
    def _from_dict(cls, data: Any, path: str) -> "PolicyRule":
        if not isinstance(data, Mapping):
            raise _fail(f"rule must be an object, got {type(data).__name__}", path or "rule")
        unknown = sorted(set(data) - _RULE_KEYS, key=str)
        if unknown:
            raise _fail(f"unknown rule keys: {unknown}", path)
        for key in _RULE_REQUIRED_KEYS:
            if key not in data:
                raise _fail(f"missing required key '{key}'", f"{path}.{key}" if path else key)
        try:
            return cls(
                rule_id=data["rule_id"],
                field=data["field"],
                op=data["op"],
                bound=data["bound"],
                mode=data.get("mode", EnforcementMode.REJECT),
                reason=data.get("reason", ""),
                required=data.get("required", False),
                path=data.get("path", ()),
            )
        except PolicyValidationError as exc:
            if path and exc.path:
                raise PolicyValidationError(str(exc).split(": ", 1)[-1], f"{path}.{exc.path}") from exc
            raise

    def to_constraint(self) -> Constraint:
        """The enforceable constraint for this rule (bound deep-copied)."""
        return Constraint(
            field=self.field,
            op=self.op,
            bound=_thaw_json(self.bound),
            mode=self.mode,
            reason=self.reason,
            required=self.required,
            path=self.path,
        )

    def canonical_json(self) -> str:
        return _canonical_json(self.to_dict())

    def __hash__(self) -> int:
        return hash(self.canonical_json())


def _bound_category(bound: Any) -> Optional[str]:
    if isinstance(bound, bool):
        return None
    if isinstance(bound, (int, float)):
        return "number"
    if isinstance(bound, str):
        return "string"
    return None


def _check_contradictions(rules: Tuple[PolicyRule, ...]) -> None:
    """Reject rule sets whose action space is provably empty for a field.

    This is a configuration check, not a satisfiability solver: it catches
    inverted/strict-touching ordering bounds, incomparable ordering bound
    types, conflicting equality bounds, and equality/membership
    combinations no value can satisfy. Anything it cannot prove empty is
    left to enforcement, which fails closed per decision.
    """
    by_field: Dict[Tuple[str, Tuple[str, ...]], List[PolicyRule]] = {}
    for rule in rules:
        by_field.setdefault((rule.field, rule.path), []).append(rule)

    for field_rules in by_field.values():
        field_name = field_rules[0].to_constraint().location
        ordering = [rule for rule in field_rules if rule.op in _ORDERING_OPERATORS]
        categories = {_bound_category(rule.bound) for rule in ordering}
        if len(categories) > 1:
            ids = ", ".join(rule.rule_id for rule in ordering)
            raise _fail(
                f"rules {ids} on field '{field_name}' mix numeric and string "
                "ordering bounds, which can never be compared",
                "rules",
            )

        lowers = [rule for rule in ordering if rule.op in ("gte", "gt")]
        uppers = [rule for rule in ordering if rule.op in ("lte", "lt")]
        if lowers and uppers:
            # The binding lower bound is the largest value; at a tie the
            # strict rule binds. Mirror image for the upper bound.
            lower = max(lowers, key=lambda rule: (rule.bound, rule.op == "gt"))
            upper = min(uppers, key=lambda rule: (rule.bound, rule.op != "lt"))
            if lower.bound > upper.bound or (
                lower.bound == upper.bound and (lower.op == "gt" or upper.op == "lt")
            ):
                raise _fail(
                    f"rules '{lower.rule_id}' and '{upper.rule_id}' on field "
                    f"'{field_name}' leave no satisfying value "
                    f"({lower.field} {lower.op} {lower.bound!r} and "
                    f"{upper.field} {upper.op} {upper.bound!r})",
                    "rules",
                )

        eq_rules = [rule for rule in field_rules if rule.op == "eq"]
        eq_rendered = {_canonical_json(rule.bound) for rule in eq_rules}
        if len(eq_rendered) > 1:
            ids = ", ".join(rule.rule_id for rule in eq_rules)
            raise _fail(
                f"rules {ids} on field '{field_name}' demand conflicting "
                "equality values",
                "rules",
            )

        for eq_rule in eq_rules:
            for rule in ordering:
                if _bound_category(eq_rule.bound) != _bound_category(rule.bound):
                    raise _fail(
                        f"rule '{eq_rule.rule_id}' fixes field '{field_name}' to "
                        f"{eq_rule.bound!r}, which rule '{rule.rule_id}' "
                        f"({rule.op} {rule.bound!r}) can never compare against",
                        "rules",
                    )
                if not rule.to_constraint().is_satisfied(_thaw_json(eq_rule.bound)):
                    raise _fail(
                        f"rule '{eq_rule.rule_id}' fixes field '{field_name}' to "
                        f"{eq_rule.bound!r}, which violates rule '{rule.rule_id}' "
                        f"({rule.op} {rule.bound!r})",
                        "rules",
                    )
            for rule in field_rules:
                if rule.op in _MEMBERSHIP_OPERATORS:
                    members = {_canonical_json(item) for item in rule.bound}
                    inside = _canonical_json(eq_rule.bound) in members
                    if (rule.op == "in" and not inside) or (rule.op == "not_in" and inside):
                        raise _fail(
                            f"rule '{eq_rule.rule_id}' fixes field '{field_name}' to "
                            f"{eq_rule.bound!r}, which rule '{rule.rule_id}' "
                            f"({rule.op} ...) excludes",
                            "rules",
                        )

        in_rules = [rule for rule in field_rules if rule.op == "in"]
        not_in_rules = [rule for rule in field_rules if rule.op == "not_in"]
        for in_rule in in_rules:
            allowed = {_canonical_json(item) for item in in_rule.bound}
            for not_in_rule in not_in_rules:
                allowed -= {_canonical_json(item) for item in not_in_rule.bound}
            if not allowed:
                raise _fail(
                    f"rule '{in_rule.rule_id}' on field '{field_name}' allows only "
                    "values that not_in rules exclude",
                    "rules",
                )

        length_rules = [rule for rule in field_rules if rule.op in LENGTH_OPERATORS]
        min_lengths = [rule for rule in length_rules if rule.op == "len_gte"]
        max_lengths = [rule for rule in length_rules if rule.op == "len_lte"]
        if min_lengths and max_lengths:
            lower_len = max(min_lengths, key=lambda rule: rule.bound)
            upper_len = min(max_lengths, key=lambda rule: rule.bound)
            if lower_len.bound > upper_len.bound:
                raise _fail(
                    f"rules '{lower_len.rule_id}' and '{upper_len.rule_id}' on "
                    f"field '{field_name}' leave no satisfying length "
                    f"(minimum {lower_len.bound} exceeds maximum {upper_len.bound})",
                    "rules",
                )
        for eq_rule in eq_rules:
            for rule in length_rules:
                # Frozen bounds: str stays str, list becomes tuple; both are
                # measurable. Anything else can never satisfy a length rule.
                if not isinstance(eq_rule.bound, (str, tuple)) or not (
                    rule.to_constraint().is_satisfied(_thaw_json(eq_rule.bound))
                ):
                    raise _fail(
                        f"rule '{eq_rule.rule_id}' fixes field '{field_name}' to "
                        f"{_thaw_json(eq_rule.bound)!r}, which rule '{rule.rule_id}' "
                        f"({rule.op} {rule.bound!r}) can never accept",
                        "rules",
                    )
        for in_rule in in_rules:
            for rule in length_rules:
                constraint = rule.to_constraint()
                if not any(
                    isinstance(item, (str, tuple))
                    and constraint.is_satisfied(_thaw_json(item))
                    for item in in_rule.bound
                ):
                    raise _fail(
                        f"rule '{in_rule.rule_id}' on field '{field_name}' allows "
                        f"only values that rule '{rule.rule_id}' "
                        f"({rule.op} {rule.bound!r}) excludes",
                        "rules",
                    )


@dataclass(frozen=True)
class PolicyDocument:
    """A validated, immutable, versioned set of policy rules.

    ``policy_id`` names the policy, ``version`` is a positive integer the
    author increments on every change (monotonic by convention; ordering
    semantics belong to whoever publishes versions), and
    ``schema_version`` is the document format version, currently
    :data:`POLICY_SCHEMA_VERSION`. ``rules`` must contain at least one
    rule: an empty document would silently allow everything, so it is a
    validation error rather than a valid allow-all policy. Rule IDs must
    be unique within the document and are the stable handle traces and
    reviews refer to; renaming a rule is a policy change and changes the
    digest.

    Instances are deeply immutable and hashable. Equality is by content:
    two documents built from equal mappings are equal and share a digest.
    """

    policy_id: str
    version: int
    rules: Tuple[PolicyRule, ...]
    schema_version: int = POLICY_SCHEMA_VERSION
    description: str = ""

    def __post_init__(self) -> None:
        _validate_id(self.policy_id, "policy_id", "policy_id")
        if type(self.version) is not int or self.version < 1:
            raise _fail(
                f"version must be a positive integer, got {self.version!r}",
                "version",
            )
        if type(self.schema_version) is not int or self.schema_version not in _SUPPORTED_SCHEMA_VERSIONS:
            raise _fail(
                f"unsupported schema_version {self.schema_version!r}; "
                f"supported: {list(_SUPPORTED_SCHEMA_VERSIONS)}",
                "schema_version",
            )
        if not isinstance(self.description, str):
            raise _fail(f"description must be a string, got {self.description!r}", "description")
        if isinstance(self.rules, (str, bytes)) or not isinstance(self.rules, Sequence):
            raise _fail("rules must be a list of rules", "rules")
        rules: List[PolicyRule] = []
        for index, rule in enumerate(self.rules):
            if isinstance(rule, PolicyRule):
                rules.append(rule)
            elif isinstance(rule, Mapping):
                rules.append(PolicyRule._from_dict(rule, path=f"rules[{index}]"))
            else:
                raise _fail(
                    f"rule must be a PolicyRule or an object, got {type(rule).__name__}",
                    f"rules[{index}]",
                )
        if not rules:
            raise _fail(
                "a policy document must contain at least one rule; an empty "
                "document would silently allow every action",
                "rules",
            )
        seen: Dict[str, int] = {}
        for index, rule in enumerate(rules):
            if rule.rule_id in seen:
                raise _fail(
                    f"duplicate rule_id '{rule.rule_id}' "
                    f"(rules[{seen[rule.rule_id]}] and rules[{index}]); "
                    "rule IDs must be unique within a document",
                    f"rules[{index}].rule_id",
                )
            seen[rule.rule_id] = index
        frozen_rules = tuple(rules)
        _check_contradictions(frozen_rules)
        object.__setattr__(self, "rules", frozen_rules)

    @property
    def rule_ids(self) -> Tuple[str, ...]:
        return tuple(rule.rule_id for rule in self.rules)

    def get_rule(self, rule_id: str) -> PolicyRule:
        """The rule with ``rule_id``; raises ``KeyError`` if there is none."""
        for rule in self.rules:
            if rule.rule_id == rule_id:
                return rule
        raise KeyError(rule_id)

    def to_dict(self) -> Dict[str, Any]:
        """The document as a plain JSON-compatible dict (fresh deep copy)."""
        return {
            "policy_id": self.policy_id,
            "version": self.version,
            "schema_version": self.schema_version,
            "description": self.description,
            "rules": [rule.to_dict() for rule in self.rules],
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "PolicyDocument":
        """Build a document from a parsed mapping, rejecting unknown keys.

        ``schema_version`` must be present and explicit in serialized form,
        so a reader never has to guess which format it was handed.
        """
        if not isinstance(data, Mapping):
            raise _fail(f"policy document must be an object, got {type(data).__name__}", "")
        unknown = sorted(set(data) - _DOCUMENT_KEYS, key=str)
        if unknown:
            raise _fail(f"unknown document keys: {unknown}", "")
        for key in _DOCUMENT_REQUIRED_KEYS:
            if key not in data:
                raise _fail(f"missing required key '{key}'", key)
        return cls(
            policy_id=data["policy_id"],
            version=data["version"],
            rules=data["rules"],
            schema_version=data["schema_version"],
            description=data.get("description", ""),
        )

    @classmethod
    def from_json(
        cls,
        data: Union[str, bytes, bytearray],
        *,
        max_bytes: int = DEFAULT_POLICY_JSON_MAX_BYTES,
    ) -> "PolicyDocument":
        """Load a document strictly from JSON text or UTF-8 bytes.

        Stricter than :func:`json.loads`, deliberately: a policy document
        is a reviewed artifact whose bytes a human approved, so anything
        ambiguous or unrenderable is rejected instead of reinterpreted.

        * Input larger than ``max_bytes`` (default
          :data:`DEFAULT_POLICY_JSON_MAX_BYTES`, 1 MiB) is rejected before
          parsing. For ``str`` input the limit applies to its UTF-8
          encoding.
        * ``bytes`` must be UTF-8. UTF-16/UTF-32 (which
          :func:`json.loads` would auto-detect) and a UTF-8 byte-order
          mark are rejected.
        * Duplicate object keys at any nesting level are rejected instead
          of silently keeping the last value.
        * ``NaN``/``Infinity``/``-Infinity`` and numeric literals that
          overflow to infinity (``1e999``) are rejected; they are not JSON
          and could not be rendered canonically.
        * Unpaired surrogates (``"\\ud800"``), integer literals over 4300
          digits, and nesting over 200 levels are rejected.

        Load failures raise :class:`PolicyLoadError`; a document that
        parses but violates the schema raises
        :class:`PolicyValidationError`, exactly as :meth:`from_dict` does.
        ``PolicyDocument.from_json(doc.canonical_json()) == doc``.
        """
        _validate_max_bytes(max_bytes)
        text = _decode_policy_text(data, "JSON", max_bytes)
        parsed = _load_strict_json(text)
        try:
            return cls.from_dict(parsed)
        except RecursionError:
            raise PolicyLoadError(
                f"JSON nesting exceeds {_MAX_POLICY_DEPTH} levels; a policy "
                "document nests only a handful of levels (document, rules, "
                "bound values)"
            ) from None

    @classmethod
    def from_json_file(
        cls,
        path: Union[str, "os.PathLike[str]"],
        *,
        max_bytes: int = DEFAULT_POLICY_JSON_MAX_BYTES,
    ) -> "PolicyDocument":
        """Load a document strictly from a UTF-8 JSON file.

        The file is read with a hard bound: at most ``max_bytes + 1`` bytes
        are read, so an oversized file is rejected by size without being
        loaded into memory whole. All :meth:`from_json` strictness applies.
        A missing or unreadable file raises the usual :class:`OSError`;
        content problems raise :class:`PolicyLoadError` or
        :class:`PolicyValidationError`.
        """
        _validate_max_bytes(max_bytes)
        raw = _read_policy_file(path, "JSON", max_bytes)
        return cls.from_json(raw, max_bytes=max_bytes)

    @classmethod
    def from_yaml(
        cls,
        data: Union[str, bytes, bytearray],
        *,
        max_bytes: int = DEFAULT_POLICY_YAML_MAX_BYTES,
    ) -> "PolicyDocument":
        """Load a document strictly from YAML text or UTF-8 bytes.

        YAML is an alternate syntax for the same document, never a second
        semantics: the loaded document validates, canonicalizes, and
        digests exactly as the equivalent JSON document. Requires PyYAML
        (``pip install 'safe-agent-l[yaml]'``); without it this raises
        :class:`ImportError` naming the extra, and the core package stays
        zero-dependency.

        Stricter than ``yaml.safe_load``, deliberately, for the same
        reason :meth:`from_json` is stricter than :func:`json.loads`:

        * Same envelope as JSON: ``max_bytes`` size limit (default
          :data:`DEFAULT_POLICY_YAML_MAX_BYTES`, 1 MiB; UTF-8 byte count
          for ``str`` input), UTF-8 only, byte-order mark rejected.
        * Safe-loader only: Python-object and custom tags never
          construct anything. Only plain scalars, sequences, and
          mappings load; ``!!set``/``!!binary``/``!!timestamp`` and any
          other tag are rejected.
        * Anchors, aliases, and merge keys (``<<``) are rejected: write
          each value out in full, so the reviewed text is the loaded
          document and alias expansion cannot inflate it.
        * Duplicate mapping keys at any depth and non-string mapping
          keys are rejected instead of silently keeping the last value
          or producing a document JSON cannot render.
        * Scalar resolution follows the YAML 1.2 core schema, not
          PyYAML's YAML 1.1 defaults: ``yes``/``on`` are strings, only
          ``true``/``false`` are booleans, ``0123`` is decimal 123 (not
          octal), ``1:30`` and ``1_000`` and bare dates are strings.
          Explicit tags get the same grammar (``!!bool yes`` is an
          error). ``.inf``/``.nan`` and float-overflow literals are
          rejected as non-finite, exactly as JSON rejects
          ``Infinity``/``NaN``.
        * One document per stream; unpaired surrogates, integer literals
          over 4300 digits, and nesting over 200 levels are rejected.

        Load failures raise :class:`PolicyLoadError`; a document that
        parses but violates the schema raises
        :class:`PolicyValidationError`, exactly as :meth:`from_dict` does.
        """
        _validate_max_bytes(max_bytes)
        text = _decode_policy_text(data, "YAML", max_bytes)
        parsed = _load_strict_yaml(text)
        try:
            return cls.from_dict(parsed)
        except RecursionError:
            raise PolicyLoadError(
                f"YAML nesting exceeds {_MAX_POLICY_DEPTH} levels; a policy "
                "document nests only a handful of levels (document, rules, "
                "bound values)"
            ) from None

    @classmethod
    def from_yaml_file(
        cls,
        path: Union[str, "os.PathLike[str]"],
        *,
        max_bytes: int = DEFAULT_POLICY_YAML_MAX_BYTES,
    ) -> "PolicyDocument":
        """Load a document strictly from a UTF-8 YAML file.

        The file is read with a hard bound: at most ``max_bytes + 1``
        bytes are read, so an oversized file is rejected by size without
        being loaded into memory whole. All :meth:`from_yaml` strictness
        applies, including the PyYAML requirement. A missing or
        unreadable file raises the usual :class:`OSError`; content
        problems raise :class:`PolicyLoadError` or
        :class:`PolicyValidationError`.
        """
        _validate_max_bytes(max_bytes)
        raw = _read_policy_file(path, "YAML", max_bytes)
        return cls.from_yaml(raw, max_bytes=max_bytes)

    @classmethod
    def from_constraints(
        cls,
        policy_id: str,
        version: int,
        constraints: Sequence[Constraint],
        rule_ids: Sequence[str],
        description: str = "",
    ) -> "PolicyDocument":
        """Build a document from in-code constraints with explicit rule IDs.

        Rule IDs are required, never auto-generated: an ID invented from
        position or content would silently change meaning when rules are
        inserted or edited, which is exactly what stable IDs exist to
        prevent. Constraints with non-JSON bounds raise
        :class:`PolicyValidationError`.
        """
        if len(constraints) != len(rule_ids):
            raise _fail(
                f"rule_ids has {len(rule_ids)} entries for {len(constraints)} "
                "constraints; every rule needs an explicit stable ID",
                "rule_ids",
            )
        rules: List[PolicyRule] = []
        for index, (constraint, rule_id) in enumerate(zip(constraints, rule_ids)):
            if not isinstance(constraint, Constraint):
                raise _fail(
                    f"expected a Constraint, got {type(constraint).__name__}",
                    f"rules[{index}]",
                )
            try:
                rules.append(
                    PolicyRule(
                        rule_id=rule_id,
                        field=constraint.field,
                        op=constraint.op,
                        bound=constraint.bound,
                        mode=constraint.mode,
                        reason=constraint.reason,
                        required=constraint.required,
                        path=constraint.path,
                    )
                )
            except PolicyValidationError as exc:
                if exc.path:
                    raise PolicyValidationError(
                        str(exc).split(": ", 1)[-1], f"rules[{index}].{exc.path}"
                    ) from exc
                raise
        return cls(
            policy_id=policy_id,
            version=version,
            rules=tuple(rules),
            description=description,
        )

    def canonical_json(self) -> str:
        """The canonical JSON rendering the digest is taken over.

        Object keys are sorted, whitespace is minimal, and rule order is
        preserved. ``PolicyDocument.from_json(doc.canonical_json())``
        reproduces ``doc`` exactly.
        """
        return _canonical_json(self.to_dict())

    @property
    def digest(self) -> str:
        """``sha256:<hex>`` over the UTF-8 canonical JSON. Identity, not a signature."""
        return f"sha256:{hashlib.sha256(self.canonical_json().encode('utf-8')).hexdigest()}"

    @property
    def identity(self) -> str:
        """``<policy_id>@<version>#sha256:<hex>`` — what traces record."""
        return f"{self.policy_id}@{self.version}#{self.digest}"

    def constraints(self) -> Tuple[Constraint, ...]:
        """The document's rules as enforceable constraints, in rule order."""
        return tuple(rule.to_constraint() for rule in self.rules)

    def to_constraint_engine(self) -> ConstraintEngine:
        """An engine bound to this document.

        The engine's ``policy_identity`` is this document's
        :attr:`identity`, and it refuses ``add_constraint``: an engine that
        could drift from its document would make that identity a lie.
        Build a new document (and engine) to change policy.
        """
        return ConstraintEngine(policy_document=self)

    def __hash__(self) -> int:
        return hash(self.canonical_json())


@dataclass(frozen=True)
class PolicySnapshot:
    """One policy document captured for one decision, with its freshness.

    A snapshot is the unit of consistency: ``SafeAgent`` captures exactly
    one snapshot at the start of ``decide()`` and enforces
    :attr:`engine` for the whole decision, so a refresh that lands while
    the proposal function is running cannot change the rules halfway
    through a decision. The next decision captures the new document.

    ``age_seconds`` and ``stale`` are evaluated at capture time.
    ``stale`` is true only when the store was configured with
    ``max_stale_seconds`` and the age at capture exceeded it (an age
    exactly equal to the limit is not stale). ``loaded_at`` is the
    wall-clock time the document last loaded or was last confirmed by a
    successful refresh; age is measured on a monotonic clock, so
    wall-clock adjustments do not change freshness.
    """

    document: PolicyDocument
    engine: ConstraintEngine = field(compare=False, repr=False)
    generation: int = 1
    loaded_at: float = 0.0
    age_seconds: float = 0.0
    stale: bool = False
    max_stale_seconds: Optional[float] = None
    consecutive_refresh_failures: int = 0
    last_refresh_error: Optional[str] = None

    @property
    def identity(self) -> str:
        """The captured document's identity, as recorded in traces."""
        return self.document.identity

    @property
    def policy_id(self) -> str:
        return self.document.policy_id

    @property
    def version(self) -> int:
        return self.document.version


@dataclass(frozen=True)
class PolicyRefreshResult:
    """The outcome of one refresh attempt.

    ``success`` is true when the loader produced an acceptable document
    (including the identical document, which re-confirms freshness
    without changing policy). ``changed`` is true only when a different
    document was swapped in. On failure ``error`` says why and
    ``snapshot`` is the preserved last-known-good policy: a failed
    refresh never leaves the store empty or half-updated.
    """

    success: bool
    changed: bool
    snapshot: PolicySnapshot
    error: Optional[str] = None


def _validate_seconds(value: Any, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{label} must be a positive finite number of seconds, got {value!r}")
    return float(value)


class PolicyStore:
    """Holds the active policy document and refreshes it fail-closed.

    The store starts from an already-validated ``initial`` document:
    there is no empty state that would silently allow everything, so a
    caller whose first load fails never gets a store at all. Refresh is
    caller-driven (the store spawns no thread and fetches nothing):
    call :meth:`refresh` with a loader, :meth:`refresh_json_file` or
    :meth:`refresh_yaml_file` for a policy file, or :meth:`update` with a
    document built elsewhere.

    Refresh semantics, all preserving the last-known-good document:

    * A loader exception, a non-:class:`PolicyDocument` result, a
      document for a different ``policy_id``, a version rollback, or a
      same-version document whose content differs from the active one
      is a failed refresh: the active document is untouched, the
      failure is counted in ``consecutive_refresh_failures`` and
      described in ``last_refresh_error``, and the returned
      :class:`PolicyRefreshResult` reports ``success=False`` instead of
      raising into the caller's refresh loop. Pass
      ``allow_rollback=True`` for a deliberate, operator-approved
      rollback (or same-version replacement); a different ``policy_id``
      is rejected even then, because that is a different policy, not a
      new version of this one.
    * Refreshing with the identical document succeeds without a swap
      and resets the freshness clock: the source has re-confirmed that
      this exact policy is current.
    * A newer version swaps atomically. Decisions already in flight
      keep the snapshot they captured; later decisions see the new
      document. Concurrent refreshes are serialized, and the loader
      runs outside the snapshot lock, so capturing a snapshot never
      waits on a slow loader. The loader must not call back into this
      store's refresh methods.

    ``max_stale_seconds`` bounds how long the last-known-good document
    may govern decisions without a successful refresh. With it set, a
    snapshot captured past the limit is ``stale`` and ``SafeAgent``
    denies with reason ``"policy_stale"`` rather than enforcing a
    policy that may have been superseded during a partition. Without
    it, snapshots are never stale and freshness is recorded only.
    Choosing the limit is a deployment decision: too short denies
    during brief outages, too long enforces superseded rules.

    Age is measured on ``monotonic_clock`` and ``loaded_at`` on
    ``wall_clock``; both are injectable for tests. A clock returning a
    non-finite value raises ``ValueError`` rather than producing a
    snapshot of unknown freshness.
    """

    def __init__(
        self,
        initial: PolicyDocument,
        *,
        max_stale_seconds: Optional[float] = None,
        monotonic_clock: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        if not isinstance(initial, PolicyDocument):
            raise TypeError(
                f"initial must be a PolicyDocument, got {type(initial).__name__}; "
                "load and validate the first policy before constructing the store"
            )
        if not callable(monotonic_clock) or not callable(wall_clock):
            raise TypeError("monotonic_clock and wall_clock must be callable")
        self._max_stale_seconds = (
            None if max_stale_seconds is None else _validate_seconds(max_stale_seconds, "max_stale_seconds")
        )
        self._monotonic_clock = monotonic_clock
        self._wall_clock = wall_clock
        self._lock = threading.Lock()
        self._refresh_lock = threading.Lock()
        self._document = initial
        self._engine = initial.to_constraint_engine()
        self._generation = 1
        self._loaded_monotonic = self._now(self._monotonic_clock, "monotonic_clock")
        self._loaded_at = self._now(self._wall_clock, "wall_clock")
        self._last_refresh_attempt_at: Optional[float] = None
        self._last_successful_refresh_at: Optional[float] = self._loaded_at
        self._consecutive_refresh_failures = 0
        self._last_refresh_error: Optional[str] = None

    @staticmethod
    def _now(clock: Callable[[], float], label: str) -> float:
        value = clock()
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            raise ValueError(f"{label} returned a non-finite time: {value!r}")
        return float(value)

    @property
    def policy_id(self) -> str:
        with self._lock:
            return self._document.policy_id

    @property
    def max_stale_seconds(self) -> Optional[float]:
        return self._max_stale_seconds

    @property
    def current_document(self) -> PolicyDocument:
        """The active (last-known-good) document."""
        with self._lock:
            return self._document

    @property
    def generation(self) -> int:
        """How many distinct documents have been active, counting the initial."""
        with self._lock:
            return self._generation

    @property
    def consecutive_refresh_failures(self) -> int:
        with self._lock:
            return self._consecutive_refresh_failures

    @property
    def last_refresh_error(self) -> Optional[str]:
        with self._lock:
            return self._last_refresh_error

    @property
    def last_refresh_attempt_at(self) -> Optional[float]:
        with self._lock:
            return self._last_refresh_attempt_at

    @property
    def last_successful_refresh_at(self) -> Optional[float]:
        with self._lock:
            return self._last_successful_refresh_at

    def snapshot(self) -> PolicySnapshot:
        """Capture the active document and its freshness, atomically.

        This is the one capture a decision is governed by; see
        :class:`PolicySnapshot`.
        """
        now = self._now(self._monotonic_clock, "monotonic_clock")
        with self._lock:
            return self._snapshot_locked(now)

    def _snapshot_locked(self, now_monotonic: float) -> PolicySnapshot:
        age = max(0.0, now_monotonic - self._loaded_monotonic)
        return PolicySnapshot(
            document=self._document,
            engine=self._engine,
            generation=self._generation,
            loaded_at=self._loaded_at,
            age_seconds=age,
            stale=self._max_stale_seconds is not None and age > self._max_stale_seconds,
            max_stale_seconds=self._max_stale_seconds,
            consecutive_refresh_failures=self._consecutive_refresh_failures,
            last_refresh_error=self._last_refresh_error,
        )

    def update(
        self, document: PolicyDocument, *, allow_rollback: bool = False
    ) -> PolicyRefreshResult:
        """Offer a candidate document; swap it in only if it is acceptable.

        See the class docstring for the acceptance rules. Rejection is
        reported in the result, not raised, and preserves the
        last-known-good document.
        """
        with self._refresh_lock:
            return self._apply(document, allow_rollback=allow_rollback)

    def refresh(
        self,
        loader: Callable[[], PolicyDocument],
        *,
        allow_rollback: bool = False,
    ) -> PolicyRefreshResult:
        """Run ``loader`` and apply its document under the refresh rules.

        A loader exception is a failed refresh (last-known-good
        preserved, failure recorded), not an exception into the
        caller's refresh loop. ``KeyboardInterrupt`` and other
        ``BaseException``\\ s still propagate.
        """
        if not callable(loader):
            raise TypeError(f"loader must be callable, got {type(loader).__name__}")
        with self._refresh_lock:
            try:
                candidate = loader()
            except Exception as exc:
                return self._record_failure(f"{type(exc).__name__}: {exc}")
            return self._apply(candidate, allow_rollback=allow_rollback)

    def refresh_json(
        self,
        data: Union[str, bytes, bytearray],
        *,
        max_bytes: int = DEFAULT_POLICY_JSON_MAX_BYTES,
        allow_rollback: bool = False,
    ) -> PolicyRefreshResult:
        """Refresh from strict JSON text/bytes (see ``PolicyDocument.from_json``)."""
        return self.refresh(
            lambda: PolicyDocument.from_json(data, max_bytes=max_bytes),
            allow_rollback=allow_rollback,
        )

    def refresh_json_file(
        self,
        path: Union[str, "os.PathLike[str]"],
        *,
        max_bytes: int = DEFAULT_POLICY_JSON_MAX_BYTES,
        allow_rollback: bool = False,
    ) -> PolicyRefreshResult:
        """Refresh from a strict JSON policy file.

        A missing, oversized, malformed, or schema-invalid file is a
        failed refresh: the last-known-good document stays active and
        the failure is recorded, instead of the file error crashing
        the refresh loop or, worse, being read as an empty policy.
        """
        return self.refresh(
            lambda: PolicyDocument.from_json_file(path, max_bytes=max_bytes),
            allow_rollback=allow_rollback,
        )

    def refresh_yaml(
        self,
        data: Union[str, bytes, bytearray],
        *,
        max_bytes: int = DEFAULT_POLICY_YAML_MAX_BYTES,
        allow_rollback: bool = False,
    ) -> PolicyRefreshResult:
        """Refresh from strict YAML text/bytes (see ``PolicyDocument.from_yaml``).

        A malformed or schema-invalid document, and a missing PyYAML
        install, are failed refreshes: the last-known-good document
        stays active and the failure is recorded.
        """
        return self.refresh(
            lambda: PolicyDocument.from_yaml(data, max_bytes=max_bytes),
            allow_rollback=allow_rollback,
        )

    def refresh_yaml_file(
        self,
        path: Union[str, "os.PathLike[str]"],
        *,
        max_bytes: int = DEFAULT_POLICY_YAML_MAX_BYTES,
        allow_rollback: bool = False,
    ) -> PolicyRefreshResult:
        """Refresh from a strict YAML policy file.

        Same failed-refresh semantics as :meth:`refresh_json_file`.
        """
        return self.refresh(
            lambda: PolicyDocument.from_yaml_file(path, max_bytes=max_bytes),
            allow_rollback=allow_rollback,
        )

    def _apply(self, candidate: Any, *, allow_rollback: bool) -> PolicyRefreshResult:
        # Caller holds _refresh_lock, so acceptance checks and the swap
        # are one serialized step against other refreshes. The snapshot
        # lock is held only for the state read/swap itself.
        if not isinstance(candidate, PolicyDocument):
            return self._record_failure(
                f"TypeError: refresh produced {type(candidate).__name__}, not a PolicyDocument"
            )
        with self._lock:
            current = self._document
        if candidate.policy_id != current.policy_id:
            return self._record_failure(
                f"policy_id mismatch: store holds {current.policy_id!r}, "
                f"refresh produced {candidate.policy_id!r}; a different policy "
                "needs a new store, not a refresh"
            )
        if candidate.digest == current.digest:
            return self._record_success(changed=False)
        if not allow_rollback and candidate.version < current.version:
            return self._record_failure(
                f"version rollback rejected: active version is {current.version}, "
                f"refresh produced version {candidate.version}; pass "
                "allow_rollback=True for a deliberate operator-approved rollback"
            )
        if not allow_rollback and candidate.version == current.version:
            return self._record_failure(
                f"same-version replacement rejected: version {current.version} is "
                "already active with different content; increment the version, "
                "or pass allow_rollback=True for a deliberate replacement"
            )
        # Build the engine before the swap so a construction failure
        # cannot leave the store half-updated. (A validated document's
        # engine construction is not expected to fail.)
        engine = candidate.to_constraint_engine()
        now_monotonic = self._now(self._monotonic_clock, "monotonic_clock")
        now_wall = self._now(self._wall_clock, "wall_clock")
        with self._lock:
            self._document = candidate
            self._engine = engine
            self._generation += 1
            self._loaded_monotonic = now_monotonic
            self._loaded_at = now_wall
            self._last_refresh_attempt_at = now_wall
            self._last_successful_refresh_at = now_wall
            self._consecutive_refresh_failures = 0
            self._last_refresh_error = None
            snapshot = self._snapshot_locked(now_monotonic)
        return PolicyRefreshResult(success=True, changed=True, snapshot=snapshot)

    def _record_success(self, *, changed: bool) -> PolicyRefreshResult:
        # Identical-document re-confirmation: policy does not change,
        # but the freshness clock resets because the source has just
        # confirmed this exact document is current.
        now_monotonic = self._now(self._monotonic_clock, "monotonic_clock")
        now_wall = self._now(self._wall_clock, "wall_clock")
        with self._lock:
            self._loaded_monotonic = now_monotonic
            self._loaded_at = now_wall
            self._last_refresh_attempt_at = now_wall
            self._last_successful_refresh_at = now_wall
            self._consecutive_refresh_failures = 0
            self._last_refresh_error = None
            snapshot = self._snapshot_locked(now_monotonic)
        return PolicyRefreshResult(success=True, changed=changed, snapshot=snapshot)

    def _record_failure(self, error: str) -> PolicyRefreshResult:
        now_wall = self._now(self._wall_clock, "wall_clock")
        now_monotonic = self._now(self._monotonic_clock, "monotonic_clock")
        with self._lock:
            self._last_refresh_attempt_at = now_wall
            self._consecutive_refresh_failures += 1
            self._last_refresh_error = error
            snapshot = self._snapshot_locked(now_monotonic)
        return PolicyRefreshResult(success=False, changed=False, snapshot=snapshot, error=error)
