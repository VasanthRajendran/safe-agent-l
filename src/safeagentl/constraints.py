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


_COMPARATORS = {
    "gte": operator.ge,
    "lte": operator.le,
    "gt": operator.gt,
    "lt": operator.lt,
    "eq": operator.eq,
    "in": lambda value, bound: value in bound,
    "not_in": lambda value, bound: value not in bound,
}

# Only non-strict bounds are clippable: clipping to the bound itself satisfies
# gte/lte, but a strict gt/lt bound has no well-defined "nearest" satisfying
# value (it depends on the value type's granularity), so strict + CLIP is an
# invalid configuration, rejected in Constraint.__post_init__.
_CLIPPABLE_OPS = {"gte", "lte"}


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
    """

    field: str
    op: str
    bound: Any
    mode: EnforcementMode = EnforcementMode.REJECT
    reason: str = ""
    required: bool = False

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

    def is_satisfied(self, value: Any) -> bool:
        return _COMPARATORS[self.op](value, self.bound)

    def clip(self, value: Any) -> Any:
        if self.op in ("gte", "gt"):
            return self.bound if not self.is_satisfied(value) else value
        if self.op in ("lte", "lt"):
            return self.bound if not self.is_satisfied(value) else value
        raise InvalidConstraintError(f"Operator '{self.op}' is not clippable")

    def describe(self) -> str:
        label = f"{self.field} {self.op} {self.bound!r}"
        return f"{label} ({self.reason})" if self.reason else label

    def describe_missing(self) -> str:
        return f"required field '{self.field}' is missing (constraint: {self.describe()})"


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
        self._constraints: Dict[str, List[Constraint]] = {}
        self._policy_document = policy_document
        self.history: List[EnforcementResult] = []
        if policy_document is not None:
            for constraint in policy_document.constraints():
                self._constraints.setdefault(constraint.field, []).append(constraint)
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
        self._constraints.setdefault(constraint.field, []).append(constraint)

    def constraints_for(self, field_name: str) -> List[Constraint]:
        return list(self._constraints.get(field_name, []))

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
                "op": constraint.op,
                "bound": canonical_bound(constraint.bound),
                "mode": constraint.mode.value,
                "required": constraint.required,
            }
            for field_name in sorted(self._constraints)
            for constraint in self._constraints[field_name]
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
        for field_name, constraints in self._constraints.items():
            lower_bounds = [c.bound for c in constraints if c.op in ("gte", "gt")]
            upper_bounds = [c.bound for c in constraints if c.op in ("lte", "lt")]
            if lower_bounds and upper_bounds and max(lower_bounds) > min(upper_bounds):
                problems.append(
                    f"Field '{field_name}' has contradictory bounds: "
                    f"minimum {max(lower_bounds)} exceeds maximum {min(upper_bounds)}"
                )
            eq_values = {c.bound for c in constraints if c.op == "eq"}
            if len(eq_values) > 1:
                problems.append(
                    f"Field '{field_name}' has conflicting equality constraints: {sorted(eq_values, key=str)}"
                )
        return problems

    def enforce(self, action: Dict[str, Any]) -> EnforcementResult:
        """Apply every registered constraint to ``action`` and return the result.

        Fields with no registered constraints pass through unchanged. A
        field is rejected (``allowed=False``) if any REJECT-mode constraint
        on it is violated; CLIP-mode constraints instead coerce the value.
        Missing fields are ignored unless a constraint is marked ``required=True``.
        """
        enforced = copy.deepcopy(action)
        applied: List[str] = []
        violations: List[str] = []
        allowed = True

        for field_name, constraints in self._constraints.items():
            if field_name not in enforced:
                missing_required = [constraint for constraint in constraints if constraint.required]
                for constraint in missing_required:
                    message = constraint.describe_missing()
                    violations.append(message)
                    allowed = False
                    applied.append(f"rejected: '{field_name}' violates {message}")
                continue

            value = enforced[field_name]
            denied: set = set()
            for constraint in constraints:
                status = _check(constraint, value)
                if status == "ok":
                    continue
                if status == "invalid":
                    violations.append(
                        f"{constraint.describe()}: value {value!r} is incomparable or non-finite"
                    )
                    allowed = False
                    denied.add(id(constraint))
                    applied.append(f"rejected: '{field_name}' violates {constraint.describe()}")
                elif constraint.mode == EnforcementMode.CLIP:
                    violations.append(constraint.describe())
                    value = constraint.clip(value)
                    enforced[field_name] = value
                    applied.append(f"clipped '{field_name}' to satisfy {constraint.describe()}")
                else:
                    violations.append(constraint.describe())
                    allowed = False
                    denied.add(id(constraint))
                    applied.append(f"rejected: '{field_name}' violates {constraint.describe()}")

            # Final-candidate revalidation: clipping for one rule can move a
            # value out of compliance with another rule on the same field.
            # An action may only be allowed if the value that would actually
            # leave the system satisfies every rule, not each rule in isolation.
            final_value = enforced[field_name]
            for constraint in constraints:
                if id(constraint) in denied:
                    continue
                if _check(constraint, final_value) != "ok":
                    allowed = False
                    if constraint.describe() not in violations:
                        violations.append(constraint.describe())
                    applied.append(
                        f"rejected: final value for '{field_name}' violates "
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
