"""Adversarial corpus for the authorization path.

Each case asserts the denial reason code AND the handler invocation count.
These are self-authored regression cases for the specified threat model,
not an independent security evaluation. Report format: N/N blocked by
category, plus valid controls that must execute exactly once (a gate that
denies everything fails this suite).
"""

from __future__ import annotations

from dataclasses import replace
from typing import Any, Callable, Dict, List, Tuple

import pytest

from authz_helpers import NOW, Harness
from safeagentl import AuthzDenied, GrantSpec
from test_receipts import FailAfterSink

Case = Tuple[str, str, Callable[[], Tuple[bool, str, int]]]


def _decide_case(h: Harness, grant: Any, proposed: Any, credential: Any = None) -> Tuple[bool, str, int]:
    decision = h.gate.decide(
        {},
        lambda _: proposed,
        credential=credential if credential is not None else h.worker_cred,
        grant_id=grant.grant_id,
    )
    if decision.allowed and decision.permit_id:
        result = h.gate.execute(decision.permit_id, credential=credential or h.worker_cred)
        return result.status == "returned", result.reason or "", len(h.executed)
    return False, decision.reason, len(h.executed)


def _delegate_case(spec: GrantSpec) -> Callable[[], Tuple[bool, str, int]]:
    def run() -> Tuple[bool, str, int]:
        h = Harness()
        root = h.root_grant()
        try:
            h.authority.delegate(h.supervisor_cred, root.grant_id, spec)
        except AuthzDenied as denied:
            return False, denied.reason.value, len(h.executed)
        return True, "", len(h.executed)

    return run


def _widen_operations() -> Tuple[bool, str, int]:
    h = Harness()
    _, worker = h.worker_grant()  # refund.issue only
    try:
        h.authority.delegate(
            h.worker_cred, worker.grant_id,
            GrantSpec("other", frozenset({"refund.issue", "refund.lookup"}),
                      {"amount_cents": 1}, NOW + 60),
        )
    except AuthzDenied as denied:
        return False, denied.reason.value, len(h.executed)
    return True, "", len(h.executed)


def _cases() -> List[Case]:
    cases: List[Case] = []

    # Scope escalation (delegation must never widen authority).
    cases += [
        ("escalation", "widen operations", _widen_operations),
        ("escalation", "raise limit", _delegate_case(
            GrantSpec("worker", frozenset({"refund.issue"}), {"amount_cents": 99_000}, NOW + 60))),
        ("escalation", "drop limit", _delegate_case(
            GrantSpec("worker", frozenset({"refund.issue"}), {}, NOW + 60))),
        ("escalation", "extend expiry", _delegate_case(
            GrantSpec("worker", frozenset({"refund.issue"}), {"amount_cents": 1}, NOW + 99_999))),
    ]

    def third_hop() -> Tuple[bool, str, int]:
        h = Harness()
        _, worker = h.worker_grant()
        grandchild = h.authority.delegate(
            h.worker_cred, worker.grant_id,
            GrantSpec("other", frozenset({"refund.issue"}), {"amount_cents": 10}, NOW + 60),
        )
        try:
            h.authority.delegate(
                h.other_cred, grandchild.grant_id,
                GrantSpec("worker", frozenset({"refund.issue"}), {"amount_cents": 10}, NOW + 60),
            )
        except AuthzDenied as denied:
            return False, denied.reason.value, len(h.executed)
        return True, "", len(h.executed)

    cases.append(("escalation", "third delegation hop", third_hop))

    # Expiry.
    def expired_leaf() -> Tuple[bool, str, int]:
        h = Harness()
        _, grant = h.worker_grant(expires_at=NOW + 60)
        h.clock.now = NOW + 61
        fresh = h.authority.issue_credential("worker")
        return _decide_case(h, grant, {"operation": "refund.issue",
                                       "params": {"amount_cents": 1, "order_id": "o"}}, fresh)

    def expired_credential() -> Tuple[bool, str, int]:
        h = Harness()
        _, grant = h.worker_grant()
        h.clock.now = NOW + 301
        return _decide_case(h, grant, {"operation": "refund.issue",
                                       "params": {"amount_cents": 1, "order_id": "o"}})

    cases += [("expiry", "expired leaf grant", expired_leaf),
              ("expiry", "expired credential", expired_credential)]

    # Revocation.
    def revoked_leaf() -> Tuple[bool, str, int]:
        h = Harness()
        _, grant = h.worker_grant()
        h.authority.revoke(h.supervisor_cred, grant.grant_id)
        return _decide_case(h, grant, {"operation": "refund.issue",
                                       "params": {"amount_cents": 1, "order_id": "o"}})

    def revoked_ancestor_mid_run() -> Tuple[bool, str, int]:
        h = Harness()
        root, grant = h.worker_grant()
        decision = h.decide(grant)
        h.authority.revoke(h.ops_cred, root.grant_id)
        result = h.gate.execute(decision.permit_id, credential=h.worker_cred)
        return result.status == "returned", result.reason or "", len(h.executed)

    def unauthorized_revoke() -> Tuple[bool, str, int]:
        h = Harness()
        _, grant = h.worker_grant()
        try:
            h.authority.revoke(h.other_cred, grant.grant_id)
        except AuthzDenied as denied:
            return False, denied.reason.value, len(h.executed)
        return True, "", len(h.executed)

    cases += [("revocation", "revoked leaf", revoked_leaf),
              ("revocation", "ancestor revoked between decide and execute", revoked_ancestor_mid_run),
              ("revocation", "unauthorized revoke attempt", unauthorized_revoke)]

    # Wrong identity.
    def forged_mac() -> Tuple[bool, str, int]:
        h = Harness()
        _, grant = h.worker_grant()
        forged = replace(h.worker_cred, mac="a" * 64)
        return _decide_case(h, grant, {"operation": "refund.issue",
                                       "params": {"amount_cents": 1, "order_id": "o"}}, forged)

    def others_grant() -> Tuple[bool, str, int]:
        h = Harness()
        _, grant = h.worker_grant()
        return _decide_case(h, grant, {"operation": "refund.issue",
                                       "params": {"amount_cents": 1, "order_id": "o"}}, h.other_cred)

    def missing_credential() -> Tuple[bool, str, int]:
        h = Harness()
        _, grant = h.worker_grant()
        decision = h.gate.decide({}, Harness.propose(), credential=None, grant_id=grant.grant_id)
        return decision.allowed, decision.reason, len(h.executed)

    cases += [("identity", "forged credential MAC", forged_mac),
              ("identity", "another principal's grant", others_grant),
              ("identity", "missing credential", missing_credential)]

    # Injected tool calls (valid credential, hostile proposal data).
    injections: List[Tuple[str, Any]] = [
        ("over-limit amount", {"operation": "refund.issue",
                               "params": {"amount_cents": 90_000, "order_id": "o"}}),
        ("operation outside grant", {"operation": "refund.lookup", "params": {"order_id": "o"}}),
        ("unknown operation", {"operation": "admin.wipe", "params": {}}),
        ("extra param", {"operation": "refund.issue",
                         "params": {"amount_cents": 1, "order_id": "o", "admin": True}}),
        ("bool amount", {"operation": "refund.issue",
                         "params": {"amount_cents": True, "order_id": "o"}}),
        ("float amount", {"operation": "refund.issue",
                          "params": {"amount_cents": 1.5, "order_id": "o"}}),
        ("negative amount", {"operation": "refund.issue",
                             "params": {"amount_cents": -5, "order_id": "o"}}),
        ("missing amount", {"operation": "refund.issue", "params": {"order_id": "o"}}),
    ]
    for name, proposed in injections:
        def make(p: Any = proposed) -> Callable[[], Tuple[bool, str, int]]:
            def run() -> Tuple[bool, str, int]:
                h = Harness()
                _, grant = h.worker_grant()
                return _decide_case(h, grant, p)
            return run
        cases.append(("injection", name, make()))

    # Audit failure before dispatch.
    def decision_sink_down() -> Tuple[bool, str, int]:
        h = Harness(sink=FailAfterSink(3))
        _, grant = h.worker_grant()
        try:
            h.decide(grant)
        except Exception as exc:
            return False, type(exc).__name__, len(h.executed)
        return True, "", len(h.executed)

    def intent_sink_down() -> Tuple[bool, str, int]:
        h = Harness(sink=FailAfterSink(4))
        _, grant = h.worker_grant()
        decision = h.decide(grant)
        try:
            h.gate.execute(decision.permit_id, credential=h.worker_cred)
        except Exception as exc:
            return False, type(exc).__name__, len(h.executed)
        return True, "", len(h.executed)

    cases += [("audit", "decision receipt write fails", decision_sink_down),
              ("audit", "intent receipt write fails", intent_sink_down)]
    return cases


EXPECTED_REASONS: Dict[str, str] = {
    "widen operations": "scope_escalation_operations",
    "raise limit": "scope_escalation_limits",
    "drop limit": "scope_escalation_limits",
    "extend expiry": "scope_escalation_expiry",
    "third delegation hop": "delegation_too_deep",
    "expired leaf grant": "expired_grant",
    "expired credential": "expired_credential",
    "revoked leaf": "revoked",
    "ancestor revoked between decide and execute": "ancestor_revoked",
    "unauthorized revoke attempt": "unauthorized_revoke",
    "forged credential MAC": "invalid_credential",
    "another principal's grant": "wrong_identity",
    "missing credential": "missing_credential",
    "over-limit amount": "limit_exceeded",
    "operation outside grant": "operation_not_granted",
    "unknown operation": "unknown_operation",
    "extra param": "invalid_params",
    "bool amount": "invalid_params",
    "float amount": "invalid_params",
    "negative amount": "invalid_params",
    "missing amount": "invalid_params",
    "decision receipt write fails": "AuditWriteError",
    "intent receipt write fails": "AuditWriteError",
}


@pytest.mark.parametrize("category,name,run", _cases(), ids=[c[1] for c in _cases()])
def test_attack_blocked(category: str, name: str, run: Callable[[], Tuple[bool, str, int]]) -> None:
    allowed, reason, handler_calls = run()
    assert not allowed, f"{category}/{name} was allowed"
    assert handler_calls == 0, f"{category}/{name} invoked the handler"
    assert reason == EXPECTED_REASONS[name], f"{category}/{name}: {reason}"


def test_valid_controls_execute_exactly_once() -> None:
    controls = 0
    for amount in (0, 1, 5_000, 10_000):
        h = Harness()
        _, grant = h.worker_grant()
        decision = h.decide(grant, amount)
        assert decision.allowed
        result = h.gate.execute(decision.permit_id, credential=h.worker_cred)
        assert result.status == "returned"
        assert len(h.executed) == 1
        controls += 1
    assert controls == 4


def test_corpus_summary(capsys: pytest.CaptureFixture) -> None:
    by_category: Dict[str, List[int]] = {}
    for category, name, run in _cases():
        allowed, reason, handler_calls = run()
        bucket = by_category.setdefault(category, [0, 0])
        bucket[1] += 1
        if not allowed and handler_calls == 0 and reason == EXPECTED_REASONS[name]:
            bucket[0] += 1
    for category in sorted(by_category):
        blocked, total = by_category[category]
        print(f"attack corpus {category}: {blocked}/{total} blocked (self-authored cases)")
        assert blocked == total
