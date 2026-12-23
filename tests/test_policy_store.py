"""PolicyStore snapshots: refresh failures, stale limits, one snapshot
per decision (roadmap item 7)."""

from __future__ import annotations

import json
import threading

import pytest

from authz_helpers import Harness
from safeagentl import PolicyDocument, PolicyStore, SafeAgent
from safeagentl.constraints import Constraint, ConstraintEngine
from safeagentl.network import PartitionTolerantCache


class FakeClock:
    def __init__(self, now: float = 1_000.0) -> None:
        self.now = now

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def make_doc(version: int = 1, floor: float = 10.0, policy_id: str = "pricing") -> PolicyDocument:
    return PolicyDocument.from_dict(
        {
            "policy_id": policy_id,
            "version": version,
            "schema_version": 1,
            "rules": [
                {
                    "rule_id": "price-floor",
                    "field": "price",
                    "op": "gte",
                    "bound": floor,
                    "required": True,
                }
            ],
        }
    )


def make_store(**kwargs):
    mono = FakeClock()
    wall = FakeClock(1_700_000_000.0)
    store = PolicyStore(
        make_doc(), monotonic_clock=mono, wall_clock=wall, **kwargs
    )
    return store, mono, wall


# --- construction -----------------------------------------------------------


def test_store_requires_a_validated_initial_document():
    with pytest.raises(TypeError):
        PolicyStore({"policy_id": "pricing"})  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        PolicyStore(None)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", [0, -1, float("inf"), float("nan"), True, "60"])
def test_store_rejects_invalid_max_stale(bad):
    with pytest.raises(ValueError):
        PolicyStore(make_doc(), max_stale_seconds=bad)


def test_store_rejects_non_callable_or_non_finite_clocks():
    with pytest.raises(TypeError):
        PolicyStore(make_doc(), monotonic_clock=123)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        PolicyStore(make_doc(), monotonic_clock=lambda: float("nan"))
    with pytest.raises(ValueError):
        PolicyStore(make_doc(), wall_clock=lambda: float("inf"))


def test_initial_snapshot_is_generation_one_and_fresh():
    store, mono, wall = make_store(max_stale_seconds=60)
    snap = store.snapshot()
    assert snap.generation == 1
    assert snap.identity == make_doc().identity
    assert snap.policy_id == "pricing"
    assert snap.version == 1
    assert snap.age_seconds == 0
    assert snap.stale is False
    assert snap.loaded_at == wall.now
    assert snap.engine.policy_identity == snap.identity
    assert store.current_document == make_doc()
    assert store.generation == 1
    assert store.consecutive_refresh_failures == 0
    assert store.last_refresh_error is None
    assert store.policy_id == "pricing"
    assert store.max_stale_seconds == 60
    assert store.last_refresh_attempt_at is None
    assert store.last_successful_refresh_at == wall.now


# --- refresh acceptance -----------------------------------------------------


def test_update_to_newer_version_swaps_atomically():
    store, mono, _ = make_store()
    mono.advance(30)
    result = store.update(make_doc(version=2, floor=20.0))
    assert result.success is True
    assert result.changed is True
    assert result.error is None
    assert result.snapshot.generation == 2
    assert result.snapshot.age_seconds == 0
    assert store.current_document.version == 2
    assert store.snapshot().engine.enforce({"price": 15.0}).allowed is False
    assert store.snapshot().engine.enforce({"price": 25.0}).allowed is True


def test_identical_refresh_reconfirms_freshness_without_a_swap():
    store, mono, _ = make_store(max_stale_seconds=60)
    store.refresh(lambda: (_ for _ in ()).throw(RuntimeError("partition")))
    mono.advance(50)
    result = store.update(make_doc())  # identical content
    assert result.success is True
    assert result.changed is False
    assert result.snapshot.generation == 1
    assert result.snapshot.age_seconds == 0
    assert store.consecutive_refresh_failures == 0
    assert store.last_refresh_error is None
    mono.advance(59)
    assert store.snapshot().stale is False


def test_loader_exception_preserves_last_known_good_and_records_failure():
    store, mono, wall = make_store()
    mono.advance(10)

    def boom():
        raise ConnectionError("control plane unreachable")

    result = store.refresh(boom)
    assert result.success is False
    assert result.changed is False
    assert "ConnectionError" in result.error
    assert result.snapshot.identity == make_doc().identity
    assert store.current_document.version == 1
    assert store.consecutive_refresh_failures == 1
    assert "control plane unreachable" in store.last_refresh_error
    assert store.last_refresh_attempt_at == wall.now
    # Age keeps counting from the last successful load, not the failure.
    mono.advance(5)
    assert store.snapshot().age_seconds == 15
    # A later success resets the failure state.
    assert store.update(make_doc(version=2)).success is True
    assert store.consecutive_refresh_failures == 0
    assert store.last_refresh_error is None


def test_refresh_returning_non_document_is_a_failure_not_a_crash():
    store, _, _ = make_store()
    result = store.refresh(lambda: {"policy_id": "pricing"})  # type: ignore[return-value]
    assert result.success is False
    assert "not a PolicyDocument" in result.error
    assert store.current_document.version == 1


def test_refresh_rejects_non_callable_loader():
    store, _, _ = make_store()
    with pytest.raises(TypeError):
        store.refresh(make_doc(version=2))  # type: ignore[arg-type]


def test_policy_id_mismatch_is_rejected_even_with_allow_rollback():
    store, _, _ = make_store()
    result = store.update(make_doc(version=9, policy_id="other"), allow_rollback=True)
    assert result.success is False
    assert "policy_id mismatch" in result.error
    assert store.current_document.policy_id == "pricing"


def test_version_rollback_rejected_unless_explicitly_allowed():
    store, _, _ = make_store()
    assert store.update(make_doc(version=3)).success is True
    result = store.update(make_doc(version=2))
    assert result.success is False
    assert "rollback" in result.error
    assert store.current_document.version == 3
    allowed = store.update(make_doc(version=2), allow_rollback=True)
    assert allowed.success is True
    assert allowed.changed is True
    assert store.current_document.version == 2
    assert store.generation == 3


def test_same_version_different_content_rejected_unless_allowed():
    store, _, _ = make_store()
    result = store.update(make_doc(version=1, floor=99.0))
    assert result.success is False
    assert "same-version" in result.error
    assert store.snapshot().engine.enforce({"price": 50.0}).allowed is True
    allowed = store.update(make_doc(version=1, floor=99.0), allow_rollback=True)
    assert allowed.success is True
    assert store.snapshot().engine.enforce({"price": 50.0}).allowed is False


def test_version_jump_is_accepted():
    store, _, _ = make_store()
    assert store.update(make_doc(version=10)).success is True
    assert store.current_document.version == 10


def test_refresh_json_and_json_file(tmp_path):
    store, _, _ = make_store()
    result = store.refresh_json(make_doc(version=2).canonical_json())
    assert result.success is True and result.changed is True

    path = tmp_path / "pricing.policy.json"
    path.write_text(make_doc(version=3).canonical_json(), encoding="utf-8")
    result = store.refresh_json_file(path)
    assert result.success is True
    assert store.current_document.version == 3


def test_refresh_json_file_failures_preserve_last_known_good(tmp_path):
    store, _, _ = make_store()
    missing = store.refresh_json_file(tmp_path / "nope.json")
    assert missing.success is False
    assert "FileNotFoundError" in missing.error

    bad = tmp_path / "bad.json"
    bad.write_text('{"policy_id": "pricing", "policy_id": "pricing"}', encoding="utf-8")
    duplicate = store.refresh_json_file(bad)
    assert duplicate.success is False
    assert "PolicyLoadError" in duplicate.error

    invalid = tmp_path / "invalid.json"
    invalid.write_text(json.dumps({"policy_id": "pricing", "version": 2,
                                     "schema_version": 1, "rules": []}), encoding="utf-8")
    schema = store.refresh_json_file(invalid)
    assert schema.success is False
    assert "PolicyValidationError" in schema.error

    assert store.current_document.version == 1
    assert store.consecutive_refresh_failures == 3


# --- staleness --------------------------------------------------------------


def test_stale_boundary_age_equal_to_limit_is_not_stale():
    store, mono, _ = make_store(max_stale_seconds=60)
    mono.advance(60)
    assert store.snapshot().stale is False
    mono.advance(0.001)
    snap = store.snapshot()
    assert snap.stale is True
    assert snap.age_seconds == pytest.approx(60.001)
    assert snap.max_stale_seconds == 60


def test_no_stale_limit_never_goes_stale_but_age_is_recorded():
    store, mono, _ = make_store()
    mono.advance(10_000_000)
    snap = store.snapshot()
    assert snap.stale is False
    assert snap.max_stale_seconds is None
    assert snap.age_seconds == 10_000_000


def test_snapshot_capture_does_not_wait_on_a_slow_loader():
    store, _, _ = make_store()
    started = threading.Event()
    release = threading.Event()

    def slow_loader():
        started.set()
        assert release.wait(timeout=10)
        return make_doc(version=2)

    thread = threading.Thread(target=lambda: store.refresh(slow_loader))
    thread.start()
    try:
        assert started.wait(timeout=10)
        # While the refresh is in flight, snapshots still capture the
        # last-known-good document immediately.
        snap = store.snapshot()
        assert snap.version == 1
    finally:
        release.set()
        thread.join(timeout=10)
    assert store.current_document.version == 2


# --- SafeAgent integration ---------------------------------------------------


def test_agent_denies_stale_snapshot_without_calling_propose():
    store, mono, _ = make_store(max_stale_seconds=60)
    agent = SafeAgent("pricing-agent", policy_store=store)
    mono.advance(61)
    calls = []
    decision = agent.decide({}, propose_fn=lambda s: calls.append(1) or {"price": 25.0})
    assert decision.allowed is False
    assert decision.reason == "policy_stale"
    assert calls == []
    assert decision.trace.policy_identity == make_doc().identity
    assert decision.trace.policy_stale is True
    assert decision.trace.policy_age_seconds == pytest.approx(61)
    assert decision.trace.policy_generation == 1


def test_agent_recovers_after_successful_refresh_past_stale_limit():
    store, mono, _ = make_store(max_stale_seconds=60)
    agent = SafeAgent("pricing-agent", policy_store=store)
    mono.advance(3600)
    assert agent.decide({}, propose_fn=lambda s: {"price": 25.0}).reason == "policy_stale"
    # Even re-confirming the identical policy restores freshness.
    assert store.refresh(lambda: make_doc()).success is True
    decision = agent.decide({}, propose_fn=lambda s: {"price": 25.0})
    assert decision.allowed is True
    assert decision.trace.policy_stale is False
    assert decision.trace.policy_age_seconds == 0


def test_agent_enforces_last_known_good_through_refresh_failures_within_limit():
    store, mono, _ = make_store(max_stale_seconds=600)
    agent = SafeAgent("pricing-agent", policy_store=store)
    store.refresh(lambda: (_ for _ in ()).throw(RuntimeError("secret-path /etc/policy")))
    mono.advance(120)
    denied = agent.decide({}, propose_fn=lambda s: {"price": 5.0})
    assert denied.allowed is False
    assert denied.reason == "constraint_violation"
    allowed = agent.decide({}, propose_fn=lambda s: {"price": 25.0})
    assert allowed.allowed is True
    assert allowed.trace.policy_age_seconds == pytest.approx(120)
    assert allowed.trace.policy_stale is False
    assert allowed.trace.policy_loaded_at is not None
    # Freshness facts are traced; the raw loader error is not.
    assert any("refresh_failures=1" in line for line in allowed.trace.reasoning)
    assert not any("secret-path" in line for line in allowed.trace.reasoning)


def test_one_snapshot_governs_the_whole_decision():
    store, _, _ = make_store()
    agent = SafeAgent("pricing-agent", policy_store=store)

    def propose_and_refresh(state):
        # A stricter policy lands mid-decision; this decision must
        # still be governed by the snapshot captured at its start.
        assert store.update(make_doc(version=2, floor=100.0)).success is True
        return {"price": 25.0}

    decision = agent.decide({}, propose_fn=propose_and_refresh)
    assert decision.allowed is True
    assert decision.trace.policy_identity == make_doc(version=1).identity
    assert decision.trace.policy_generation == 1
    # The next decision captures the new policy.
    nxt = agent.decide({}, propose_fn=lambda s: {"price": 25.0})
    assert nxt.allowed is False
    assert nxt.reason == "constraint_violation"
    assert nxt.trace.policy_identity == make_doc(version=2, floor=100.0).identity
    assert nxt.trace.policy_generation == 2


def test_agent_configuration_conflicts_are_rejected():
    store, _, _ = make_store()
    engine = ConstraintEngine([Constraint(field="price", op="gte", bound=1.0)])
    with pytest.raises(ValueError):
        SafeAgent("a", constraint_engine=engine, policy_store=store)
    with pytest.raises(ValueError):
        SafeAgent("a", policy_cache=PartitionTolerantCache(), policy_store=store)
    with pytest.raises(TypeError):
        SafeAgent("a", policy_store=make_doc())  # type: ignore[arg-type]


def test_agent_constraint_engine_property_follows_the_store():
    store, _, _ = make_store()
    agent = SafeAgent("pricing-agent", policy_store=store)
    assert agent.constraint_engine.policy_identity == make_doc(version=1).identity
    store.update(make_doc(version=2))
    assert agent.constraint_engine.policy_identity == make_doc(version=2).identity
    with pytest.raises(ValueError):
        agent.constraint_engine = ConstraintEngine()


def test_fixed_engine_traces_have_no_freshness_fields():
    agent = SafeAgent(
        "a",
        constraint_engine=ConstraintEngine([Constraint(field="price", op="gte", bound=1.0)]),
    )
    decision = agent.decide({}, propose_fn=lambda s: {"price": 25.0})
    assert decision.trace.policy_generation is None
    assert decision.trace.policy_age_seconds is None
    assert decision.trace.policy_stale is None
    assert decision.trace.policy_loaded_at is None
    record = decision.trace.to_dict()
    assert record["policy_stale"] is None


def test_trace_dict_carries_freshness_for_store_decisions():
    store, mono, wall = make_store(max_stale_seconds=60)
    agent = SafeAgent("pricing-agent", policy_store=store)
    mono.advance(5)
    decision = agent.decide({}, propose_fn=lambda s: {"price": 25.0})
    record = decision.trace.to_dict()
    assert record["policy_generation"] == 1
    assert record["policy_age_seconds"] == pytest.approx(5)
    assert record["policy_stale"] is False
    assert record["policy_loaded_at"] == wall.now


# --- authorized path ----------------------------------------------------------


def amount_doc(version: int = 1) -> PolicyDocument:
    return PolicyDocument.from_dict(
        {
            "policy_id": "refunds",
            "version": version,
            "schema_version": 1,
            "rules": [
                {"rule_id": "amount-cap", "field": "amount_cents", "op": "lte",
                 "bound": 10_000, "required": True}
            ],
        }
    )


def test_authorized_decision_denied_when_policy_stale():
    harness = Harness()
    mono = FakeClock()
    store = PolicyStore(amount_doc(), max_stale_seconds=60, monotonic_clock=mono,
                        wall_clock=FakeClock(1_700_000_000.0))
    gate = SafeAgent("refund-gateway", authorization=harness.authority, policy_store=store)
    _, grant = harness.worker_grant()
    mono.advance(61)
    calls = []
    decision = gate.decide(
        {},
        lambda s: calls.append(1) or {"operation": "refund.issue",
                                      "params": {"amount_cents": 5_000, "order_id": "order:1"}},
        credential=harness.worker_cred,
        grant_id=grant.grant_id,
    )
    assert decision.allowed is False
    assert decision.reason == "policy_stale"
    assert decision.permit_id is None
    assert calls == []
    assert harness.executed == []
    assert decision.trace.policy_identity == amount_doc().identity
    assert decision.trace.policy_stale is True
    assert decision.authorization_receipt is not None
    assert decision.authorization_receipt.payload["reason"] == "policy_stale"


def test_authorized_decision_uses_snapshot_and_traces_freshness():
    harness = Harness()
    store = PolicyStore(amount_doc())
    gate = SafeAgent("refund-gateway", authorization=harness.authority, policy_store=store)
    _, grant = harness.worker_grant()
    decision = gate.decide(
        {},
        Harness.propose(5_000),
        credential=harness.worker_cred,
        grant_id=grant.grant_id,
    )
    assert decision.allowed is True
    assert decision.permit_id is not None
    assert decision.trace.policy_identity == amount_doc().identity
    assert decision.trace.policy_generation == 1
    assert decision.trace.policy_stale is False
