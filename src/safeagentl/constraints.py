"""Constraint enforcement at the governed boundary.

``ConstraintEngine`` checks proposed actions against configured,
machine-readable rules and rejects or clips violations before execution,
rather than trusting the agent to follow prompt-level instructions. This
enforces only actions routed through the engine; code that bypasses the
engine is outside its control.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import operator
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Dict, List, Optional, Tuple

if TYPE_CHECKING:
    from .policy import PolicyDocument


class EnforcementMode(str, Enum):
    """How a violated constraint is handled."""

    REJECT = "reject"  #: deny the action outright
    CLIP = "clip"       #: coerce the value to the nearest permitted bound


def _length(value: Any) -> int:
    """Length of a value a length constraint may measure.

    Only sequences count: ``str``, ``bytes``, ``list``, and ``tuple``.
    A mapping's key count, a number, or ``None`` has no length this
    library will vouch for, so measuring one raises ``TypeError`` and
    enforcement fails closed instead of guessing.
    """
    if isinstance(value, (str, bytes, list, tuple)):
        return len(value)
    raise TypeError(f"value of type {type(value).__name__} has no measurable length")


_COMPARATORS = {
    "gte": operator.ge,
    "lte": operator.le,
    "gt": operator.gt,
    "lt": operator.lt,
    "eq": operator.eq,
    "in": lambda value, bound: value in bound,
    "not_in": lambda value, bound: value not in bound,
    # Length bounds: bound is a non-negative int; see _length for which
    # values can be measured at all.
    "len_gte": lambda value, bound: _length(value) >= bound,
    "len_lte": lambda value, bound: _length(value) <= bound,
}

#: Operators whose bound is a length (a non-negative integer).
LENGTH_OPERATORS = frozenset({"len_gte", "len_lte"})

# Only non-strict bounds are clippable: clipping to the bound itself satisfies
# gte/lte, but a strict gt/lt bound has no well-defined "nearest" satisfying
# value (it depends on the value type's granularity), so strict + CLIP is an
# invalid configuration, rejected in Constraint.__post_init__. len_lte clips
# by truncation, which is well-defined for every measurable type; len_gte
# cannot clip, because padding a value up to a minimum length would invent
# content the agent never proposed.
_CLIPPABLE_OPS = {"gte", "lte", "len_lte"}

#: Deepest nested path a constraint may name (segments below ``field``).
#: Real actions nest a handful of levels; the cap keeps a pathological
#: configuration from turning path resolution into unbounded work.
MAX_PATH_DEPTH = 16


def validate_path(path: Any) -> Tuple[str, ...]:
    """Validate explicit mapping-key path segments; return them as a tuple.

    Segments are literal keys, never parsed: a segment ``"a.b"`` names the
    key ``"a.b"``, not ``a`` then ``b``. There is no index syntax, no
    wildcard, and no expression language.
    """
    if isinstance(path, (str, bytes)) or not isinstance(path, (list, tuple)):
        raise InvalidConstraintError(
            f"path must be a list or tuple of mapping-key strings, got {path!r}"
        )
    if len(path) > MAX_PATH_DEPTH:
        raise InvalidConstraintError(
            f"path has {len(path)} segments; the maximum is {MAX_PATH_DEPTH}"
        )
    for segment in path:
        if (
            not isinstance(segment, str)
            or not segment
            or segment.strip() != segment
            or "\x00" in segment
        ):
            raise InvalidConstraintError(
                f"path segments must be non-empty strings without surrounding "
                f"whitespace, got {segment!r}"
            )
    return tuple(path)


def _is_non_finite(value: Any) -> bool:
    return isinstance(value, float) and not math.isfinite(value)


def _check(constraint: "Constraint", value: Any) -> str:
    """Classify ``value`` against ``constraint``: 'ok', 'violated', or 'invalid'.

    'invalid' means the comparison cannot establish compliance: the value or
    bound is non-finite (NaN / infinity), or the values are incomparable
    (the comparator raised). Invalid inputs are always denied, never clipped
    into apparent compliance.
    """
    if _is_non_finite(value) or _is_non_finite(constraint.bound):
        return "invalid"
    try:
        return "ok" if constraint.is_satisfied(value) else "violated"
    except (TypeError, ValueError, ArithmeticError):
        return "invalid"


class InvalidConstraintError(ValueError):
    """Raised when a constraint is malformed or cannot be enforced as configured."""


@dataclass(frozen=True)
class Constraint:
    """A single machine-readable policy rule restricting one field of an action.

    Example: a contractual minimum-advertised-price rule is expressed as
    ``Constraint(field="price", op="gte", bound=19.99, mode=EnforcementMode.REJECT)``.

    ``path`` names explicit mapping keys below ``field`` for nested
    actions: ``Constraint(field="customer", path=("address", "city"),
    op="in", bound=[...])`` restricts ``action["customer"]["address"]["city"]``.
    Segments are literal keys (a segment containing a dot is one key, not
    two), there is no list-index or wildcard syntax, and resolution fails
    closed: a missing key follows ``required``, but a non-mapping value
    where the path expects a mapping always denies, because compliance
    cannot be established through it.

    Length operators ``len_gte`` / ``len_lte`` bound the length of a
    ``str``, ``bytes``, ``list``, or ``tuple`` value; their bound is a
    non-negative integer. Any other value type (including a mapping) is
    unmeasurable and denies. ``len_lte`` may clip by truncation;
    ``len_gte`` never clips, since padding would invent content.
    """

    field: str
    op: str
    bound: Any
    mode: EnforcementMode = EnforcementMode.REJECT
    reason: str = ""
    required: bool = False
    path: Tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.op not in _COMPARATORS:
            raise InvalidConstraintError(
                f"Unknown constraint operator '{self.op}'. Valid operators: {sorted(_COMPARATORS)}"
            )
        if self.mode == EnforcementMode.CLIP and self.op not in _CLIPPABLE_OPS:
            raise InvalidConstraintError(
                f"Operator '{self.op}' cannot be used with EnforcementMode.CLIP "
                f"(only {sorted(_CLIPPABLE_OPS)} define a well-defined nearest bound)."
            )
        if self.op in LENGTH_OPERATORS and (type(self.bound) is not int or self.bound < 0):
            raise InvalidConstraintError(
                f"Operator '{self.op}' needs a non-negative integer length bound, "
                f"got {self.bound!r}."
            )
        object.__setattr__(self, "path", validate_path(self.path))

    @property
    def location(self) -> str:
        """Human-readable location: ``field`` plus any ``['key']`` segments."""
        return self.field + "".join(f"[{segment!r}]" for segment in self.path)

    def is_satisfied(self, value: Any) -> bool:
        return _COMPARATORS[self.op](value, self.bound)

    def clip(self, value: Any) -> Any:
        if self.op == "len_lte":
            return value if self.is_satisfied(value) else value[: self.bound]
        if self.op in ("gte", "gt", "lte", "lt"):
            return self.bound if not self.is_satisfied(value) else value
        raise InvalidConstraintError(f"Operator '{self.op}' is not clippable")

    def describe(self) -> str:
        label = f"{self.location} {self.op} {self.bound!r}"
        return f"{label} ({self.reason})" if self.reason else label

    def describe_missing(self) -> str:
        return f"required field '{self.location}' is missing (constraint: {self.describe()})"


@dataclass
class EnforcementResult:
    """The outcome of running an action through a :class:`ConstraintEngine`."""

    action: Dict[str, Any]
    original_action: Dict[str, Any]
    applied_constraints: List[str] = field(default_factory=list)
    violations: List[str] = field(default_factory=list)
    allowed: bool = True

    def __post_init__(self) -> None:
        # Snapshot isolation: the enforced and original actions must be deep,
        # independent copies, so later mutation of the caller's action (or of
        # the returned action) cannot rewrite what was recorded.
        self.action = copy.deepcopy(self.action)
        self.original_action = copy.deepcopy(self.original_action)
        self.applied_constraints = list(self.applied_constraints)
        self.violations = list(self.violations)


class ConstraintEngine:
    """Restricts an agent's action space to what organization policy permits.

    Constraints are additive and independent per field: an action is only
    allowed through unmodified if every applicable constraint is satisfied.
    Every enforcement call is retained in :attr:`history` for auditability.
    """

    def __init__(
        self,
        constraints: List[Constraint] | None = None,
        policy_document: Optional["PolicyDocument"] = None,
    ) -> None:
        if constraints and policy_document is not None:
            raise ValueError(
                "pass either constraints or policy_document, not both: a "
                "document-bound engine enforces exactly its document"
            )
        self._constraints: Dict[Tuple[str, Tuple[str, ...]], List[Constraint]] = {}
        self._policy_document = policy_document
        self.history: List[EnforcementResult] = []
        if policy_document is not None:
            for constraint in policy_document.constraints():
                self._constraints.setdefault((constraint.field, constraint.path), []).append(constraint)
        for constraint in constraints or []:
            self.add_constraint(constraint)

    @property
    def policy_document(self) -> Optional["PolicyDocument"]:
        """The immutable document this engine is bound to, if any."""
        return self._policy_document

    @property
    def constraints(self) -> Tuple[Constraint, ...]:
        """Every registered constraint, grouped by field in registration order."""
        return tuple(
            constraint
            for field_constraints in self._constraints.values()
            for constraint in field_constraints
        )

    def add_constraint(self, constraint: Constraint) -> None:
        if self._policy_document is not None:
            raise InvalidConstraintError(
                f"this engine is bound to immutable policy document "
                f"{self._policy_document.identity}; adding a constraint "
                "would make its policy identity false. Build a new "
                "document and engine to change policy."
            )
        self._constraints.setdefault((constraint.field, constraint.path), []).append(constraint)

    def constraints_for(
        self, field_name: str, path: Tuple[str, ...] = ()
    ) -> List[Constraint]:
        return list(self._constraints.get((field_name, tuple(path)), []))

    @property
    def policy_identity(self) -> str:
        """A stable identity for the configured policy (the constraint set).

        For an engine bound to a
        :class:`~safeagentl.policy.PolicyDocument`, this is the document's
        identity (``<policy_id>@<version>#sha256:<digest>``). Otherwise it
        is derived from a canonical rendering of every registered
        constraint, so two engines with the same configuration share an
        identity and any configuration change produces a different one.
        Decision traces carry this identity so an auditor can tell which
        policy governed a decision.
        """
        if self._policy_document is not None:
            return self._policy_document.identity

        def canonical_bound(bound: Any) -> Any:
            if isinstance(bound, (set, frozenset)):
                return sorted(repr(item) for item in bound)
            if isinstance(bound, dict):
                return {str(key): canonical_bound(bound[key]) for key in sorted(bound, key=str)}
            if isinstance(bound, (list, tuple)):
                return [canonical_bound(item) for item in bound]
            return repr(bound)

        entries = [
            {
                "field": constraint.field,
                **({"path": list(constraint.path)} if constraint.path else {}),
                "op": constraint.op,
                "bound": canonical_bound(constraint.bound),
                "mode": constraint.mode.value,
                "required": constraint.required,
            }
            for location in sorted(self._constraints)
            for constraint in self._constraints[location]
        ]
        canonical = json.dumps(entries, sort_keys=True, default=str)
        return f"constraints:sha256:{hashlib.sha256(canonical.encode('utf-8')).hexdigest()}"

    def __len__(self) -> int:
        return len(self._constraints)

    def verify_configuration(self) -> List[str]:
        """Pre-deployment check for contradictory constraints on the same field.

        Returns a list of human-readable problems; an empty list means the
        configured action space is not provably empty for any field.
        """
        problems: List[str] = []
        for constraints in self._constraints.values():
            location = constraints[0].location
            lower_bounds = [c.bound for c in constraints if c.op in ("gte", "gt")]
            upper_bounds = [c.bound for c in constraints if c.op in ("lte", "lt")]
            if lower_bounds and upper_bounds and max(lower_bounds) > min(upper_bounds):
                problems.append(
                    f"Field '{location}' has contradictory bounds: "
                    f"minimum {max(lower_bounds)} exceeds maximum {min(upper_bounds)}"
                )
            min_lengths = [c.bound for c in constraints if c.op == "len_gte"]
            max_lengths = [c.bound for c in constraints if c.op == "len_lte"]
            if min_lengths and max_lengths and max(min_lengths) > min(max_lengths):
                problems.append(
                    f"Field '{location}' has contradictory length bounds: "
                    f"minimum length {max(min_lengths)} exceeds maximum "
                    f"length {min(max_lengths)}"
                )
            eq_values = {c.bound for c in constraints if c.op == "eq"}
            if len(eq_values) > 1:
                problems.append(
                    f"Field '{location}' has conflicting equality constraints: {sorted(eq_values, key=str)}"
                )
        return problems

    @staticmethod
    def _resolve(
        action: Dict[str, Any], constraint: Constraint
    ) -> Tuple[str, Any, Optional[Dict[str, Any]], str]:
        """Resolve a constraint's location inside ``action``.

        Returns ``(status, value, parent, key)`` where status is ``"ok"``
        (value found; ``parent[key]`` is where a clip writes back),
        ``"missing"`` (some key along the path is absent), or
        ``"blocked"`` (a non-mapping value sits where the path expects a
        mapping, so compliance cannot be established through it).
        """
        segments = (constraint.field, *constraint.path)
        parent: Any = action
        for segment in segments[:-1]:
            if not isinstance(parent, dict):
                return "blocked", None, None, segment
            if segment not in parent:
                return "missing", None, None, segment
            parent = parent[segment]
        key = segments[-1]
        if not isinstance(parent, dict):
            return "blocked", None, None, key
        if key not in parent:
            return "missing", None, None, key
        return "ok", parent[key], parent, key

    def enforce(self, action: Dict[str, Any]) -> EnforcementResult:
        """Apply every registered constraint to ``action`` and return the result.

        Fields with no registered constraints pass through unchanged. A
        field is rejected (``allowed=False``) if any REJECT-mode constraint
        on it is violated; CLIP-mode constraints instead coerce the value.
        Missing fields (including a missing key along a nested ``path``)
        are ignored unless a constraint is marked ``required=True``. A
        non-mapping value where a nested path expects a mapping always
        rejects, required or not: the rule cannot be checked through it,
        so enforcement fails closed rather than skipping the rule.
        """
        enforced = copy.deepcopy(action)
        applied: List[str] = []
        violations: List[str] = []
        allowed = True

        for constraints in self._constraints.values():
            location = constraints[0].location
            status, value, parent, key = self._resolve(enforced, constraints[0])
            if status == "missing":
                for constraint in constraints:
                    if constraint.required:
                        message = constraint.describe_missing()
                        violations.append(message)
                        allowed = False
                        applied.append(f"rejected: '{location}' violates {message}")
                continue
            if status == "blocked":
                for constraint in constraints:
                    message = (
                        f"{constraint.describe()}: path is blocked by a "
                        f"non-mapping value, so compliance cannot be established"
                    )
                    violations.append(message)
                    allowed = False
                    applied.append(f"rejected: '{location}' violates {constraint.describe()}")
                continue

            denied: set = set()
            for constraint in constraints:
                check = _check(constraint, value)
                if check == "ok":
                    continue
                if check == "invalid":
                    violations.append(
                        f"{constraint.describe()}: value {value!r} is incomparable, "
                        f"non-finite, or has no measurable length"
                    )
                    allowed = False
                    denied.add(id(constraint))
                    applied.append(f"rejected: '{location}' violates {constraint.describe()}")
                elif constraint.mode == EnforcementMode.CLIP:
                    violations.append(constraint.describe())
                    value = constraint.clip(value)
                    assert parent is not None  # status == "ok" guarantees a parent
                    parent[key] = value
                    applied.append(f"clipped '{location}' to satisfy {constraint.describe()}")
                else:
                    violations.append(constraint.describe())
                    allowed = False
                    denied.add(id(constraint))
                    applied.append(f"rejected: '{location}' violates {constraint.describe()}")

            # Final-candidate revalidation: clipping for one rule can move a
            # value out of compliance with another rule on the same field.
            # An action may only be allowed if the value that would actually
            # leave the system satisfies every rule, not each rule in isolation.
            final_status, final_value, _, _ = self._resolve(enforced, constraints[0])
            for constraint in constraints:
                if id(constraint) in denied:
                    continue
                if final_status != "ok" or _check(constraint, final_value) != "ok":
                    allowed = False
                    if constraint.describe() not in violations:
                        violations.append(constraint.describe())
                    applied.append(
                        f"rejected: final value for '{location}' violates "
                        f"{constraint.describe()} after enforcement"
                    )

        result = EnforcementResult(
            action=enforced,
            original_action=copy.deepcopy(action),
            applied_constraints=applied,
            violations=violations,
            allowed=allowed,
        )
        # History holds its own snapshot: mutating the returned result must
        # not rewrite the audit record.
        self.history.append(copy.deepcopy(result))
        return result
