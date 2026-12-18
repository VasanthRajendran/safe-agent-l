from __future__ import annotations

import threading
from dataclasses import replace

import pytest

from authz_helpers import NOW, Harness
from safeagentl import (
    AuthzDenied,
    AuthzReason,
    GrantSpec,
    Principal,
    SafeAgent,
    SigningKeys,
)
from safeagentl.authorization import AuthorizationConfigurationError


def test_happy_path_decide_and_execute() -> None:
    h = Harness()
    _, grant = h.worker_grant()
    decision = h.decide(grant, 5_000)
    assert decision.allowed and decision.permit_id
    result = h.gate.execute(decision.permit_id, credential=h.worker_cred)
    assert result.status == "returned"
    assert h.executed == [{"amount_cents": 5_000, "order_id": "order:123"}]


def test_legacy_agent_rejects_authz_args() -> None:
    h = Harness()
    legacy = SafeAgent("legacy")
    with pytest.raises(AuthorizationConfigurationError):
        legacy.decide({}, lambda _: {}, credential=h.worker_cred, grant_id="g_x")
    with pytest.raises(AuthorizationConfigurationError):
        legacy.execute("permit", credential=h.worker_cred)


def test_missing_and_forged_credential_deny_before_proposer() -> None:
    h = Harness()
    _, grant = h.worker_grant()
    called = []
    decision = h.gate.decide(
        {}, lambda _: called.append(1) or {}, credential=None, grant_id=grant.grant_id
    )
    assert not decision.allowed and decision.reason == "missing_credential"
    assert called == []
    forged = replace(h.worker_cred, mac="0" * 64)
    decision = h.decide(grant, credential=forged)
    assert decision.reason == "invalid_credential"
    assert h.executed == []


def test_expired_credential_and_wrong_identity() -> None:
    h = Harness()
    _, grant = h.worker_grant()
    decision = h.decide(grant, credential=h.other_cred)
    assert decision.reason == "wrong_identity"
    h.clock.now = NOW + 301
    decision = h.decide(grant)
    assert decision.reason == "expired_credential"


def test_agent_id_cannot_impersonate() -> None:
    h = Harness()
    _, grant = h.worker_grant()
    gate = SafeAgent("worker", authorization=h.authority)  # agent_id matches subject
    decision = gate.decide({}, Harness.propose(), credential=h.other_cred, grant_id=grant.grant_id)
    assert decision.reason == "wrong_identity"


def test_root_issuance_requires_allowlisted_issuer() -> None:
    h = Harness()
    with pytest.raises(AuthzDenied) as exc:
        h.authority.issue_root(
            h.supervisor_cred,
            GrantSpec("worker", frozenset({"refund.issue"}), {"amount_cents": 1}, NOW + 60),
        )
    assert exc.value.reason is AuthzReason.UNAUTHORIZED_ISSUER


@pytest.mark.parametrize(
    "spec,reason",
    [
        (GrantSpec("worker", frozenset({"refund.issue", "refund.lookup"}),
                   {"amount_cents": 1}, NOW + 60), AuthzReason.SCOPE_ESCALATION_OPERATIONS),
        (GrantSpec("worker", frozenset({"refund.issue"}),
                   {"amount_cents": 60_000}, NOW + 60), AuthzReason.SCOPE_ESCALATION_LIMITS),
        (GrantSpec("worker", frozenset({"refund.issue"}), {}, NOW + 60),
         AuthzReason.SCOPE_ESCALATION_LIMITS),
        (GrantSpec("worker", frozenset({"refund.issue"}),
                   {"amount_cents": 1}, NOW + 7200), AuthzReason.SCOPE_ESCALATION_EXPIRY),
    ],
)
def test_attenuation(spec: GrantSpec, reason: AuthzReason) -> None:
    h = Harness()
    if reason is AuthzReason.SCOPE_ESCALATION_OPERATIONS:
        _, parent = h.worker_grant()
        spec = GrantSpec("other", spec.operations, dict(spec.limits), spec.expires_at)
        with pytest.raises(AuthzDenied) as exc:
            h.authority.delegate(h.worker_cred, parent.grant_id, spec)
        assert exc.value.reason is reason
        return
    root = h.root_grant()
    with pytest.raises(AuthzDenied) as exc:
        h.authority.delegate(h.supervisor_cred, root.grant_id, spec)
    assert exc.value.reason is reason


def test_delegation_depth_limit() -> None:
    h = Harness()
    root, worker = h.worker_grant()
    grandchild = h.authority.delegate(
        h.worker_cred,
        worker.grant_id,
        GrantSpec("other", frozenset({"refund.issue"}), {"amount_cents": 100}, NOW + 60),
    )
    assert grandchild.depth == 2
    with pytest.raises(AuthzDenied) as exc:
        h.authority.delegate(
            h.other_cred,
            grandchild.grant_id,
            GrantSpec("worker", frozenset({"refund.issue"}), {"amount_cents": 100}, NOW + 60),
        )
    assert exc.value.reason is AuthzReason.DELEGATION_TOO_DEEP


def test_delegate_requires_parent_subject() -> None:
    h = Harness()
    root = h.root_grant()
    with pytest.raises(AuthzDenied) as exc:
        h.authority.delegate(
            h.worker_cred,
            root.grant_id,
            GrantSpec("worker", frozenset({"refund.issue"}), {"amount_cents": 1}, NOW + 60),
        )
    assert exc.value.reason is AuthzReason.WRONG_IDENTITY


def test_revocation_cascades_and_blocks_execute() -> None:
    h = Harness()
    root, grant = h.worker_grant()
    decision = h.decide(grant)
    h.authority.revoke(h.ops_cred, root.grant_id)
    result = h.gate.execute(decision.permit_id, credential=h.worker_cred)
    assert result.status == "denied" and result.reason == "ancestor_revoked"
    assert h.executed == []
    decision = h.decide(grant)
    assert decision.reason == "ancestor_revoked"


def test_child_created_after_parent_revoked_is_blocked() -> None:
    h = Harness()
    root = h.root_grant()
    h.authority.revoke(h.ops_cred, root.grant_id)
    with pytest.raises(AuthzDenied):
        h.authority.delegate(
            h.supervisor_cred,
            root.grant_id,
            GrantSpec("worker", frozenset({"refund.issue"}), {"amount_cents": 1}, NOW + 60),
        )


def test_unauthorized_revoke_denied_and_revoke_idempotent() -> None:
    h = Harness()
    _, grant = h.worker_grant()
    with pytest.raises(AuthzDenied) as exc:
        h.authority.revoke(h.other_cred, grant.grant_id)
    assert exc.value.reason is AuthzReason.UNAUTHORIZED_REVOKE
    first = h.authority.revoke(h.supervisor_cred, grant.grant_id)
    second = h.authority.revoke(h.supervisor_cred, grant.grant_id)
    assert first.seq == second.seq


def test_revocation_store_error_fails_closed() -> None:
    class BrokenStore:
        def is_revoked(self, grant_id: str) -> bool:
            raise RuntimeError("store down")

        def revoke(self, grant_id: str) -> None:
            raise RuntimeError("store down")

    h = Harness()
    _, grant = h.worker_grant()
    h.authority._revocations = BrokenStore()  # store breaks after issuance
    decision = h.decide(grant)
    assert decision.reason == "revocation_unavailable"
    assert h.executed == []


def test_expired_grant_denied() -> None:
    h = Harness()
    _, grant = h.worker_grant(expires_at=NOW + 60)
    h.clock.now = NOW + 60
    fresh = h.authority.issue_credential("worker")
    decision = h.decide(grant, credential=fresh)
    assert decision.reason == "expired_grant"


def test_permit_single_use_and_mutation_has_no_effect() -> None:
    h = Harness()
    _, grant = h.worker_grant()
    decision = h.decide(grant, 5_000)
    decision.action["params"]["amount_cents"] = 999_999
    decision.allowed = False
    result = h.gate.execute(decision.permit_id, credential=h.worker_cred)
    assert result.status == "returned"
    assert h.executed[0]["amount_cents"] == 5_000
    again = h.gate.execute(decision.permit_id, credential=h.worker_cred)
    assert again.status == "denied" and again.reason == "permit_used"
    assert len(h.executed) == 1


def test_forged_permit_and_wrong_principal_execute() -> None:
    h = Harness()
    _, grant = h.worker_grant()
    decision = h.decide(grant)
    result = h.gate.execute("f" * 32, credential=h.worker_cred)
    assert result.reason == "permit_not_found"
    result = h.gate.execute(decision.permit_id, credential=h.other_cred)
    assert result.reason == "wrong_identity"
    assert h.executed == []


def test_concurrent_execute_runs_handler_once() -> None:
    h = Harness()
    _, grant = h.worker_grant()
    decision = h.decide(grant)
    barrier = threading.Barrier(8)
    results = []

    def attempt() -> None:
        barrier.wait()
        results.append(h.gate.execute(decision.permit_id, credential=h.worker_cred).status)

    threads = [threading.Thread(target=attempt) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count("returned") == 1
    assert len(h.executed) == 1


def test_handler_exception_recorded_as_raised() -> None:
    def boom(params):  # type: ignore[no-untyped-def]
        raise RuntimeError("gateway down")

    h = Harness(handler=boom)
    _, grant = h.worker_grant()
    decision = h.decide(grant)
    result = h.gate.execute(decision.permit_id, credential=h.worker_cred)
    assert result.status == "raised" and result.reason == "RuntimeError"


def test_invalid_action_shapes_denied() -> None:
    h = Harness()
    _, grant = h.worker_grant()
    for proposed in (
        {"amount_cents": 5},
        {"operation": "refund.issue"},
        {"operation": "refund.issue", "params": {"amount_cents": 5}},
        {"operation": "refund.issue", "params": {"amount_cents": True, "order_id": "o"}},
        {"operation": "refund.issue", "params": {"amount_cents": -1, "order_id": "o"}},
        {"operation": "refund.issue", "params": {"amount_cents": 5, "order_id": "o", "extra": 1}},
        {"operation": "unknown.op", "params": {}},
        {"operation": "refund.lookup", "params": {"order_id": "o"}},
    ):
        decision = h.gate.decide(
            {}, lambda _, p=proposed: p, credential=h.worker_cred, grant_id=grant.grant_id
        )
        assert not decision.allowed, proposed
    assert h.executed == []


def test_signing_keys_validation() -> None:
    with pytest.raises(ValueError):
        SigningKeys(credential_key=b"x" * 32, receipt_key=b"x" * 32)
    with pytest.raises(ValueError):
        SigningKeys(credential_key=b"x" * 16, receipt_key=b"y" * 32)


def test_principal_validation() -> None:
    with pytest.raises(ValueError):
        Principal("bad id!", "agent")
    with pytest.raises(ValueError):
        Principal("ok", "robot")


def test_restart_invalidates_credentials() -> None:
    h = Harness()
    _, grant = h.worker_grant()
    other = Harness()
    decision = other.gate.decide(
        {}, Harness.propose(), credential=h.worker_cred, grant_id=grant.grant_id
    )
    assert decision.reason == "invalid_credential"


def test_bool_param_operation_works() -> None:
    from safeagentl import Authority, InMemoryReceiptSink, Operation, SafeAgent

    h = Harness()
    authority = Authority(
        keys=h.keys,
        root_issuers=frozenset({"ops-lead"}),
        operations=(Operation("flag.set", (("enabled", bool),), lambda p: p),),
        receipt_sink=InMemoryReceiptSink(),
        clock=h.clock,
    )
    for pid, kind in (("ops-lead", "human"), ("worker", "agent")):
        authority.register_principal(Principal(pid, kind))
    ops = authority.issue_credential("ops-lead")
    worker = authority.issue_credential("worker")
    grant = authority.issue_root(
        ops, GrantSpec("worker", frozenset({"flag.set"}), {}, NOW + 600)
    )
    gate = SafeAgent("g", authorization=authority)
    decision = gate.decide(
        {}, lambda _: {"operation": "flag.set", "params": {"enabled": True}},
        credential=worker, grant_id=grant.grant_id,
    )
    assert decision.allowed
    assert gate.execute(decision.permit_id, credential=worker).status == "returned"


def test_mixed_key_params_denied_not_crash() -> None:
    h = Harness()
    _, grant = h.worker_grant()
    decision = h.gate.decide(
        {},
        lambda _: {"operation": "refund.issue", "params": {1: 2, "a": 2}},
        credential=h.worker_cred,
        grant_id=grant.grant_id,
    )
    assert not decision.allowed
    assert h.executed == []


def test_permit_expires() -> None:
    h = Harness()
    _, grant = h.worker_grant()
    decision = h.decide(grant)
    h.clock.now = NOW + 31
    fresh = h.authority.issue_credential("worker")
    result = h.gate.execute(decision.permit_id, credential=fresh)
    assert result.status == "denied" and result.reason == "permit_expired"


def test_grant_issuance_validates_operations_and_limits() -> None:
    h = Harness()
    with pytest.raises(ValueError):
        h.authority.issue_root(
            h.ops_cred,
            GrantSpec("supervisor", frozenset({"nope.op"}), {}, NOW + 60),
        )
    with pytest.raises(ValueError):
        h.authority.issue_root(
            h.ops_cred,
            GrantSpec("supervisor", frozenset({"refund.lookup"}), {"amount_cents": 1}, NOW + 60),
        )


def test_lookup_not_blocked_by_issue_limit() -> None:
    h = Harness()
    root = h.root_grant()
    decision = h.gate.decide(
        {}, Harness.propose(operation="refund.lookup"),
        credential=h.supervisor_cred, grant_id=root.grant_id,
    )
    assert decision.allowed


def test_constraint_clip_downward_and_action_changed() -> None:
    from safeagentl import Constraint, ConstraintEngine, EnforcementMode

    h = Harness()
    _, grant = h.worker_grant()
    h.gate.constraint_engine = ConstraintEngine(
        [Constraint(field="amount_cents", op="lte", bound=4_000, mode=EnforcementMode.CLIP)]
    )
    decision = h.decide(grant, 5_000)
    assert decision.allowed
    result = h.gate.execute(decision.permit_id, credential=h.worker_cred)
    assert result.status == "returned"
    assert h.executed[0]["amount_cents"] == 4_000


def test_proposal_exception_in_authorized_path_denied() -> None:
    h = Harness()
    _, grant = h.worker_grant()

    def boom(_):  # type: ignore[no-untyped-def]
        raise RuntimeError("planner down")

    decision = h.gate.decide({}, boom, credential=h.worker_cred, grant_id=grant.grant_id)
    assert not decision.allowed and "proposal_failed" in decision.reason


def test_trace_write_failure_latches_closed() -> None:
    from safeagentl import DecisionLogger, TraceWriteError

    class BrokenLogger(DecisionLogger):
        def log(self, trace):  # type: ignore[no-untyped-def,override]
            raise TraceWriteError("sink down")

    h = Harness()
    _, grant = h.worker_grant()
    h.gate.logger = BrokenLogger()
    with pytest.raises(TraceWriteError):
        h.decide(grant)
    assert h.executed == []
    h.gate.logger = DecisionLogger()
    decision = h.decide(grant)
    assert decision.reason == "audit_unavailable"


def test_safety_denial_trace_preserves_original_proposal() -> None:
    from safeagentl import Constraint, ConstraintEngine, EnforcementMode, SafetyStack

    h = Harness()
    _, grant = h.worker_grant()
    h.gate.constraint_engine = ConstraintEngine(
        [Constraint(field="amount_cents", op="lte", bound=4_000, mode=EnforcementMode.CLIP)]
    )
    h.gate.safety_stack = SafetyStack(layers=[lambda action: False])
    decision = h.decide(grant, 5_000)
    assert not decision.allowed and decision.reason == "safety_control_triggered"
    assert decision.trace is not None
    assert decision.trace.original_action["params"]["amount_cents"] == 5_000
    assert decision.action["params"]["amount_cents"] == 4_000
    assert any("safety" in line for line in decision.trace.reasoning)


def test_revocation_store_read_error_latches_closed_after_recovery() -> None:
    """Regression: a store read failure must latch, not silently recover."""

    class FlakyStore:
        def __init__(self) -> None:
            self.broken = True
            self.revoked: set = set()

        def is_revoked(self, grant_id: str) -> bool:
            if self.broken:
                raise RuntimeError("store down")
            return grant_id in self.revoked

        def revoke(self, grant_id: str) -> None:
            self.revoked.add(grant_id)

    store = FlakyStore()
    store.broken = False
    h = Harness(revocations=store)
    _, grant = h.worker_grant()
    store.broken = True
    decision = h.decide(grant)
    assert decision.reason == "revocation_unavailable"
    store.broken = False  # store recovers
    decision = h.decide(grant)
    assert not decision.allowed
    assert decision.reason == "revocation_unavailable"  # latched, not recovered
    assert h.executed == []


def test_expired_unused_permits_are_swept() -> None:
    """Regression: expired permits must not accumulate without bound."""
    h = Harness()
    _, grant = h.worker_grant()
    permit_ids = []
    for _ in range(20):
        decision = h.decide(grant)
        assert decision.permit_id is not None
        permit_ids.append(decision.permit_id)
    assert len(h.authority._permits) == 20
    h.clock.now = NOW + 31  # all permits expired (30s TTL)
    fresh = h.authority.issue_credential("worker")
    decision = h.decide(grant, credential=fresh)  # issuing sweeps expired
    assert decision.allowed
    assert len(h.authority._permits) == 1
    result = h.gate.execute(permit_ids[0], credential=fresh)
    assert result.status == "denied" and result.reason == "permit_not_found"
    assert h.executed == []


def test_store_failure_at_execute_latches_and_records_denial() -> None:
    """Execute-path store failure: denial receipt still written, then latched."""

    class FlakyStore:
        def __init__(self) -> None:
            self.broken = False

        def is_revoked(self, grant_id: str) -> bool:
            if self.broken:
                raise RuntimeError("store down")
            return False

        def revoke(self, grant_id: str) -> None:
            pass

    store = FlakyStore()
    h = Harness(revocations=store)
    _, grant = h.worker_grant()
    decision = h.decide(grant)
    assert decision.permit_id is not None
    before = len(h.sink.receipts)  # type: ignore[attr-defined]
    store.broken = True
    result = h.gate.execute(decision.permit_id, credential=h.worker_cred)
    assert result.status == "denied" and result.reason == "revocation_unavailable"
    assert h.executed == []
    records = h.sink.receipts  # type: ignore[attr-defined]
    assert len(records) > before  # dispatch denial was recorded
    assert records[-1].event == "DISPATCH_DENIED"
    store.broken = False
    decision2 = h.decide(grant)
    assert not decision2.allowed and decision2.reason == "revocation_unavailable"


def test_delegate_lookup_only_subset_drops_irrelevant_limit() -> None:
    """Narrowing to lookup-only must not require carrying the refund limit."""
    h = Harness()
    root = h.root_grant()
    lookup = h.authority.delegate(
        h.supervisor_cred,
        root.grant_id,
        GrantSpec(
            subject="worker",
            operations=frozenset({"refund.lookup"}),
            limits={},
            expires_at=NOW + 900,
        ),
    )
    decision = h.gate.decide(
        {}, h.propose(operation="refund.lookup"), credential=h.worker_cred, grant_id=lookup.grant_id
    )
    assert decision.allowed and decision.permit_id is not None
    result = h.gate.execute(decision.permit_id, credential=h.worker_cred)
    assert result.status == "returned"
    denied = h.decide(lookup, 5_000)
    assert not denied.allowed and denied.reason == "operation_not_granted"
    assert h.executed == []


def test_mixed_type_param_limit_applicability_consistent() -> None:
    """Parent and child must agree: int limit does not bind a str param."""
    from safeagentl import (
        Authority,
        GrantSpec,
        InMemoryReceiptSink,
        Operation,
        Principal,
        SafeAgent,
        SigningKeys,
    )

    executed = []
    authority = Authority(
        keys=SigningKeys.generate(),
        root_issuers=frozenset({"ops"}),
        operations=(
            Operation("a.set", (("value", int),), lambda p: executed.append(p) or {"ok": True}),
            Operation("b.set", (("value", str),), lambda p: executed.append(p) or {"ok": True}),
        ),
        receipt_sink=InMemoryReceiptSink(),
        clock=lambda: NOW,
    )
    for pid, kind in (("ops", "human"), ("parent", "agent"), ("child", "agent")):
        authority.register_principal(Principal(pid, kind))
    ops = authority.issue_credential("ops")
    parent_cred = authority.issue_credential("parent")
    child_cred = authority.issue_credential("child")
    parent = authority.issue_root(
        ops,
        GrantSpec("parent", frozenset({"a.set", "b.set"}), {"value": 10}, NOW + 3600),
    )
    child = authority.delegate(
        parent_cred,
        parent.grant_id,
        GrantSpec("child", frozenset({"b.set"}), {}, NOW + 900),
    )
    gate = SafeAgent("g", authorization=authority)
    propose_b = lambda _: {"operation": "b.set", "params": {"value": "hello"}}  # noqa: E731
    parent_decision = gate.decide({}, propose_b, credential=parent_cred, grant_id=parent.grant_id)
    child_decision = gate.decide({}, propose_b, credential=child_cred, grant_id=child.grant_id)
    assert parent_decision.allowed == child_decision.allowed
    assert child_decision.allowed and child_decision.permit_id is not None
    result = gate.execute(child_decision.permit_id, credential=child_cred)
    assert result.status == "returned"
    # The int operation remains bound by the limit for the parent.
    over = gate.decide(
        {}, lambda _: {"operation": "a.set", "params": {"value": 11}},
        credential=parent_cred, grant_id=parent.grant_id,
    )
    assert not over.allowed and over.reason == "limit_exceeded"
