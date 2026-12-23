"""SafeAgent — composes the four SAFE-AGENT-L pillars around one decision.

This module does not add new invariants of its own; it is the reference
wiring showing how the four pillars interact, as called for by the
proposed IEEE Recommended Practice's "reference architecture" requirement.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Any, Callable, Dict, List, Optional, Tuple

if TYPE_CHECKING:
    from .authorization import Authority, Credential, ExecutionResult
    from .policy import PolicySnapshot
    from .receipts import Receipt

from .constraints import ConstraintEngine, EnforcementResult
from .explainability import DecisionLogger, DecisionTrace
from .network import PartitionTolerantCache, TimeoutToSafeDefault
from .policy import PolicyStore
from .safety import SafetyCheckResult, SafetyStack


class ConformanceLevel(str, Enum):
    """Legacy configuration-heuristic labels.

    These describe which optional components are configured. They are not
    a standards-conformance assessment and establish neither conformance
    nor legal compliance.
    """

    NONE = "none"
    MINIMUM = "minimum"
    RECOMMENDED = "recommended"
    EXEMPLARY = "exemplary"


@dataclass
class Decision:
    allowed: bool
    action: Dict[str, Any]
    trace: Optional[DecisionTrace]
    reason: str = ""
    # Authorization path only. permit_id is a lookup handle; the authority's
    # internal record, not this mutable object, establishes what may execute.
    permit_id: Optional[str] = field(default=None, compare=False)
    authorization_receipt: Optional["Receipt"] = field(default=None, compare=False, repr=False)

    def __post_init__(self) -> None:
        # The returned action is an independent snapshot: mutating it must
        # not rewrite the trace's recorded output, and vice versa.
        self.action = copy.deepcopy(self.action)


class SafeAgent:
    """Runs a proposed action through all four pillars before it is executed.

    Pipeline order matters: a network-aware timeout guard wraps the
    proposal step itself (Pillar 4), then the proposed action is
    constrained to the legal action space (Pillar 1), then checked by the
    independent safety layers (Pillar 3); every outcome — allowed or
    denied — is logged as a complete, reconstructable trace (Pillar 2).
    """

    def __init__(
        self,
        agent_id: str,
        constraint_engine: Optional[ConstraintEngine] = None,
        logger: Optional[DecisionLogger] = None,
        safety_stack: Optional[SafetyStack] = None,
        policy_cache: Optional[PartitionTolerantCache] = None,
        timeout_guard: Optional[TimeoutToSafeDefault] = None,
        authorization: Optional["Authority"] = None,
        policy_store: Optional[PolicyStore] = None,
    ) -> None:
        if policy_store is not None and constraint_engine is not None:
            raise ValueError(
                "pass either constraint_engine or policy_store, not both: "
                "exactly one source may govern a decision"
            )
        if policy_store is not None and policy_cache is not None:
            raise ValueError(
                "pass either policy_cache or policy_store, not both: "
                "policy_store enforces its snapshot and stale limit, "
                "policy_cache is caller-managed and not enforced"
            )
        if policy_store is not None and not isinstance(policy_store, PolicyStore):
            raise TypeError(f"policy_store must be a PolicyStore, got {type(policy_store).__name__}")
        self.agent_id = agent_id
        self.policy_store = policy_store
        # NB: deliberately `is not None` rather than `x or Default()` — both
        # ConstraintEngine and DecisionLogger define __len__, so an empty
        # (but valid) instance passed in would be falsy and silently
        # replaced by `or`.
        self._constraint_engine = constraint_engine if constraint_engine is not None else ConstraintEngine()
        self.logger = logger if logger is not None else DecisionLogger()
        self.safety_stack = safety_stack if safety_stack is not None else SafetyStack()
        self.policy_cache = policy_cache
        self.timeout_guard = timeout_guard
        self.authorization = authorization

    @property
    def constraint_engine(self) -> ConstraintEngine:
        """The engine that would govern a decision captured right now.

        With a ``policy_store`` this is the active snapshot's engine and
        changes when a refresh swaps policy; a decision in flight keeps
        the snapshot it captured at its start. Without a store it is the
        fixed engine passed at construction (or assigned later).
        """
        if self.policy_store is not None:
            return self.policy_store.snapshot().engine
        return self._constraint_engine

    @constraint_engine.setter
    def constraint_engine(self, engine: ConstraintEngine) -> None:
        if self.policy_store is not None:
            raise ValueError(
                "constraint_engine is governed by policy_store; refresh the "
                "store instead of assigning an engine"
            )
        self._constraint_engine = engine

    def decide(
        self,
        input_state: Dict[str, Any],
        propose_fn: Callable[[Dict[str, Any]], Dict[str, Any]],
        *,
        credential: Optional["Credential"] = None,
        grant_id: Optional[str] = None,
    ) -> Decision:
        """Produce a governed decision for ``input_state`` using ``propose_fn``
        as the underlying (unconstrained) agent policy.

        Every outcome is traced with explicit ``allowed`` / ``reason`` /
        ``original_action`` / ``policy_identity`` fields. If the configured
        audit sink cannot be written, ``TraceWriteError`` propagates
        instead of returning a decision: an allowed decision is never
        returned without its audit record.

        With a ``policy_store`` configured, exactly one policy snapshot
        is captured at the start of the decision and governs the whole
        decision, even if a refresh lands while ``propose_fn`` runs.
        If that snapshot is past the store's stale limit, the decision
        is denied with reason ``"policy_stale"`` and ``propose_fn`` is
        not called: last-known-good policy governs through refresh
        failures only inside the stale limit. Traces record the
        snapshot's identity, generation, age, and staleness.

        With an ``authorization`` authority configured, ``credential`` and
        ``grant_id`` are required, the proposed action must be
        ``{"operation": name, "params": {...}}``, and an allowed decision
        carries a one-use ``permit_id`` for :meth:`execute`. Without an
        authority, passing either argument raises instead of silently
        falling back to the unauthenticated pipeline.
        """
        if self.authorization is None:
            if credential is not None or grant_id is not None:
                from .authorization import AuthorizationConfigurationError

                raise AuthorizationConfigurationError(
                    "credential/grant_id supplied but no authorization authority is configured"
                )
        # One snapshot per decision, captured before anything else can
        # observe or change policy.
        snapshot = self.policy_store.snapshot() if self.policy_store is not None else None
        if self.authorization is not None:
            return self._decide_authorized(input_state, propose_fn, credential, grant_id, snapshot)
        reasoning: List[str] = []
        if snapshot is not None:
            reasoning.append(_snapshot_reasoning(snapshot))
            if snapshot.stale:
                trace = self._log(
                    copy.deepcopy(input_state),
                    [],
                    {},
                    reasoning,
                    allowed=False,
                    reason="policy_stale",
                    original_action={},
                    snapshot=snapshot,
                )
                return Decision(allowed=False, action={}, trace=trace, reason="policy_stale")
        # Snapshot the input before the proposal step: the proposal function
        # receives its own copy, so it cannot mutate what gets traced.
        input_snapshot = copy.deepcopy(input_state)

        if self.policy_cache is not None:
            _, stale = self.policy_cache.get()
            if stale:
                reasoning.append(
                    "policy cache stale: last-known-good value available "
                    "but not enforced by SafeAgent (caller-managed)"
                )

        try:
            if self.timeout_guard is not None:
                proposed, timed_out = self.timeout_guard.run(propose_fn, copy.deepcopy(input_state))
                if timed_out:
                    reasoning.append("proposal exceeded timeout budget; defaulted to safe (deny) state")
                    trace = self._log(
                        input_snapshot,
                        [],
                        {},
                        reasoning,
                        allowed=False,
                        reason="timeout_to_safe_default",
                        original_action={},
                        snapshot=snapshot,
                    )
                    return Decision(allowed=False, action={}, trace=trace, reason="timeout_to_safe_default")
            else:
                proposed = propose_fn(copy.deepcopy(input_state))
        except Exception as exc:  # a failing proposal is a traced denial, never a crash or an allow
            reasoning.append(f"proposal failed: {type(exc).__name__}: {exc}")
            trace = self._log(
                input_snapshot, [], {}, reasoning, allowed=False, reason="proposal_failed",
                original_action={}, snapshot=snapshot
            )
            return Decision(allowed=False, action={}, trace=trace, reason="proposal_failed")

        if not isinstance(proposed, Mapping):
            reasoning.append(f"proposal returned a non-mapping result: {type(proposed).__name__}")
            trace = self._log(
                input_snapshot, [], {}, reasoning, allowed=False, reason="invalid_proposal",
                original_action={}, snapshot=snapshot
            )
            return Decision(allowed=False, action={}, trace=trace, reason="invalid_proposal")

        engine = snapshot.engine if snapshot is not None else self._constraint_engine
        enforcement: EnforcementResult = engine.enforce(copy.deepcopy(dict(proposed)))
        reasoning.extend(enforcement.applied_constraints)

        if not enforcement.allowed:
            trace = self._log(
                input_snapshot,
                enforcement.applied_constraints,
                enforcement.action,
                reasoning,
                allowed=False,
                reason="constraint_violation",
                original_action=enforcement.original_action,
                snapshot=snapshot,
            )
            return Decision(allowed=False, action=enforcement.action, trace=trace, reason="constraint_violation")

        safety_result: SafetyCheckResult = self.safety_stack.check(enforcement.action)
        if not safety_result.safe:
            reasoning.append(f"safety layers denied action: {safety_result.failed_layers}")
            trace = self._log(
                input_snapshot,
                enforcement.applied_constraints,
                enforcement.action,
                reasoning,
                allowed=False,
                reason="safety_control_triggered",
                original_action=enforcement.original_action,
                snapshot=snapshot,
            )
            return Decision(allowed=False, action=enforcement.action, trace=trace, reason="safety_control_triggered")

        trace = self._log(
            input_snapshot,
            enforcement.applied_constraints,
            enforcement.action,
            reasoning,
            allowed=True,
            reason="",
            original_action=enforcement.original_action,
            snapshot=snapshot,
        )
        return Decision(allowed=True, action=enforcement.action, trace=trace, reason="")

    def execute(self, permit_id: str, *, credential: Optional["Credential"] = None) -> "ExecutionResult":
        """Execute a one-use permit from an allowed authorized decision.

        The registered handler receives the approved action snapshot stored
        by the authority. Editing the returned Decision cannot change what
        runs. Revocation committed before admission blocks execution; a
        handler already admitted is not cancelled.
        """
        if self.authorization is None:
            from .authorization import AuthorizationConfigurationError

            raise AuthorizationConfigurationError("execute() requires a configured authorization authority")
        return self.authorization.execute_permit(permit_id, credential)

    def _decide_authorized(
        self,
        input_state: Dict[str, Any],
        propose_fn: Callable[[Dict[str, Any]], Dict[str, Any]],
        credential: Optional["Credential"],
        grant_id: Optional[str],
        snapshot: Optional["PolicySnapshot"] = None,
    ) -> Decision:
        from .authorization import AuthzReason

        authority = self.authorization
        assert authority is not None
        input_snapshot = copy.deepcopy(input_state)
        precheck = authority._precheck(credential, grant_id)
        if not precheck.allowed:
            assert precheck.reason is not None
            return self._authz_denial(
                input_snapshot, precheck.reason, precheck.caller, precheck.grant_chain, None, None,
                snapshot=snapshot,
            )
        assert grant_id is not None and precheck.caller is not None

        reasoning: List[str] = []
        if snapshot is not None:
            reasoning.append(_snapshot_reasoning(snapshot))
            if snapshot.stale:
                return self._authz_denial(
                    input_snapshot,
                    AuthzReason.POLICY_STALE,
                    precheck.caller,
                    precheck.grant_chain,
                    None,
                    None,
                    evidence=reasoning,
                    snapshot=snapshot,
                )
        try:
            if self.timeout_guard is not None:
                proposed, timed_out = self.timeout_guard.run(propose_fn, copy.deepcopy(input_state))
                if timed_out:
                    return self._authz_denial(
                        input_snapshot,
                        AuthzReason.INVALID_ACTION,
                        precheck.caller,
                        precheck.grant_chain,
                        None,
                        None,
                        reason_override="timeout_to_safe_default",
                        snapshot=snapshot,
                    )
            else:
                proposed = propose_fn(copy.deepcopy(input_state))
        except Exception as exc:
            return self._authz_denial(
                input_snapshot,
                AuthzReason.INVALID_ACTION,
                precheck.caller,
                precheck.grant_chain,
                None,
                None,
                reason_override=f"proposal_failed:{type(exc).__name__}",
                snapshot=snapshot,
            )

        parsed = _parse_authorized_action(proposed)
        if parsed is None:
            return self._authz_denial(
                input_snapshot, AuthzReason.INVALID_ACTION, precheck.caller, precheck.grant_chain, None, None,
                snapshot=snapshot,
            )
        operation_name, params = parsed

        # Grant check before constraint clipping: clipping must never make
        # an over-grant proposal legal.
        reason = authority._check_action(grant_id, operation_name, params)
        if reason is not None:
            return self._authz_denial(
                input_snapshot, reason, precheck.caller, precheck.grant_chain, operation_name, params,
                snapshot=snapshot,
            )

        engine = snapshot.engine if snapshot is not None else self._constraint_engine
        enforcement = engine.enforce(copy.deepcopy(params))
        reasoning.extend(enforcement.applied_constraints)
        if not enforcement.allowed:
            return self._authz_denial(
                input_snapshot,
                AuthzReason.INVALID_PARAMS,
                precheck.caller,
                precheck.grant_chain,
                operation_name,
                params,
                reason_override="constraint_violation",
                evidence=enforcement.applied_constraints,
                snapshot=snapshot,
            )
        final_params = enforcement.action
        if not _clip_only_downward(params, final_params):
            return self._authz_denial(
                input_snapshot, AuthzReason.ACTION_CHANGED, precheck.caller, precheck.grant_chain,
                operation_name, params, snapshot=snapshot,
            )
        reason = authority._check_action(grant_id, operation_name, final_params)
        if reason is not None:
            return self._authz_denial(
                input_snapshot, reason, precheck.caller, precheck.grant_chain, operation_name, final_params,
                evidence=reasoning, original_params=params, snapshot=snapshot,
            )

        safety_result = self.safety_stack.check(copy.deepcopy(final_params))
        if not safety_result.safe:
            return self._authz_denial(
                input_snapshot,
                AuthzReason.INVALID_PARAMS,
                precheck.caller,
                precheck.grant_chain,
                operation_name,
                final_params,
                reason_override="safety_control_triggered",
                evidence=reasoning + [f"safety layers denied action: {safety_result.failed_layers}"],
                original_params=params, snapshot=snapshot,
            )

        action = {"operation": operation_name, "params": dict(final_params)}
        original_action = {"operation": operation_name, "params": dict(params)}
        try:
            trace = self._log(
                input_snapshot, reasoning, action, reasoning, allowed=True, reason="", original_action=original_action,
                snapshot=snapshot
            )
        except Exception:
            authority.close_on_audit_failure()
            raise
        # Permit becomes usable only after trace and decision receipt
        # succeed; the id is reserved first so the receipt can reference it.
        permit_id = authority._new_permit_id()
        receipt = authority._record_decision(
            allowed=True,
            reason=None,
            caller=precheck.caller,
            grant_chain=precheck.grant_chain,
            operation_name=operation_name,
            params=final_params,
            permit_id=permit_id,
        )
        authority._issue_permit(
            permit_id=permit_id,
            principal_id=precheck.caller,
            grant_id=grant_id,
            operation_name=operation_name,
            params=final_params,
            decision_seq=receipt.seq,
        )
        return Decision(
            allowed=True, action=action, trace=trace, reason="",
            permit_id=permit_id, authorization_receipt=receipt,
        )

    def _authz_denial(
        self,
        input_snapshot: Dict[str, Any],
        reason: Any,
        caller: Optional[str],
        grant_chain: Tuple[str, ...],
        operation_name: Optional[str],
        params: Optional[Dict[str, Any]],
        *,
        reason_override: Optional[str] = None,
        evidence: Optional[List[str]] = None,
        original_params: Optional[Dict[str, Any]] = None,
        snapshot: Optional["PolicySnapshot"] = None,
    ) -> Decision:
        authority = self.authorization
        assert authority is not None
        reason_text = reason_override if reason_override is not None else str(reason.value)
        action: Dict[str, Any] = (
            {"operation": operation_name, "params": dict(params)}
            if operation_name is not None and params is not None
            else {}
        )
        try:
            trace = self._log(
                input_snapshot,
                list(evidence or []),
                action,
                [f"authorization denied: {reason_text}"] + list(evidence or []),
                allowed=False,
                reason=reason_text,
                original_action=(
                    {"operation": operation_name, "params": dict(original_params)}
                    if operation_name is not None and original_params is not None
                    else action
                ),
                snapshot=snapshot,
            )
        except Exception:
            authority.close_on_audit_failure()
            raise
        if authority.receipts.closed:
            # Latched closed after an audit failure: deny without a receipt,
            # because no receipt can be written. Documented in README.
            return Decision(allowed=False, action=action, trace=trace, reason=reason_text)
        receipt = authority._record_decision(
            allowed=False,
            reason=reason_text,
            caller=caller,
            grant_chain=grant_chain,
            operation_name=operation_name,
            params=params,
            permit_id=None,
        )
        return Decision(
            allowed=False, action=action, trace=trace, reason=reason_text,
            permit_id=None, authorization_receipt=receipt,
        )


    def _log(
        self,
        input_state: Dict[str, Any],
        applied_constraints: List[str],
        output: Dict[str, Any],
        reasoning: List[str],
        allowed: bool,
        reason: str = "",
        original_action: Optional[Dict[str, Any]] = None,
        snapshot: Optional["PolicySnapshot"] = None,
    ) -> DecisionTrace:
        trace = DecisionTrace(
            agent_id=self.agent_id,
            input_state=dict(input_state),
            applied_constraints=list(applied_constraints),
            output=dict(output),
            reasoning=list(reasoning) + [f"allowed={allowed}"],
            allowed=allowed,
            reason=reason,
            original_action=original_action,
            policy_identity=snapshot.identity if snapshot is not None else self._constraint_engine.policy_identity,
            policy_generation=snapshot.generation if snapshot is not None else None,
            policy_age_seconds=snapshot.age_seconds if snapshot is not None else None,
            policy_stale=snapshot.stale if snapshot is not None else None,
            policy_loaded_at=snapshot.loaded_at if snapshot is not None else None,
        )
        return self.logger.log(trace)

    def assess_conformance(self) -> ConformanceLevel:
        """Legacy configuration heuristic, kept for compatibility.

        Reports which optional components are configured. It is not a
        conformance assessment and establishes neither standards
        conformance nor legal compliance.
        """
        has_constraints = len(self.constraint_engine) > 0
        has_full_logging = self.logger.min_completeness >= 1.0
        has_defense_in_depth = len(self.safety_stack.layers) >= 2
        has_network_awareness = (
            self.policy_cache is not None or self.policy_store is not None
        ) and self.timeout_guard is not None

        if not (has_constraints and has_full_logging):
            return ConformanceLevel.NONE
        if not has_defense_in_depth:
            return ConformanceLevel.MINIMUM
        if not has_network_awareness:
            return ConformanceLevel.RECOMMENDED
        return ConformanceLevel.EXEMPLARY


def _snapshot_reasoning(snapshot: "PolicySnapshot") -> str:
    # Freshness facts for the trace, without the raw refresh error text:
    # loader errors can carry paths or upstream detail that does not
    # belong in every decision record. The store keeps the full error
    # for operators (PolicyStore.last_refresh_error).
    limit = "none" if snapshot.max_stale_seconds is None else f"{snapshot.max_stale_seconds:g}s"
    return (
        f"policy snapshot {snapshot.identity} generation={snapshot.generation} "
        f"age={snapshot.age_seconds:.3f}s stale={snapshot.stale} "
        f"max_stale={limit} refresh_failures={snapshot.consecutive_refresh_failures}"
    )


def _parse_authorized_action(proposed: Any) -> Optional[Tuple[str, Dict[str, Any]]]:
    if not isinstance(proposed, Mapping) or set(proposed.keys()) != {"operation", "params"}:
        return None
    operation = proposed["operation"]
    params = proposed["params"]
    if not isinstance(operation, str) or not isinstance(params, Mapping):
        return None
    return operation, dict(params)


def _clip_only_downward(proposed: Dict[str, Any], final: Dict[str, Any]) -> bool:
    """Constraints may clip integer params downward; everything else exact."""
    if set(proposed.keys()) != set(final.keys()):
        return False
    for name, value in proposed.items():
        final_value = final[name]
        if type(value) is int and type(final_value) is int:
            if final_value > value:
                return False
        elif final_value != value or type(final_value) is not type(value):
            return False
    return True
