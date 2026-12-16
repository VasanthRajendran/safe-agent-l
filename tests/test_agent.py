import time

import pytest

from safeagentl.agent import ConformanceLevel, SafeAgent
from safeagentl.constraints import Constraint, ConstraintEngine
from safeagentl.explainability import DecisionLogger
from safeagentl.network import PartitionTolerantCache, TimeoutToSafeDefault
from safeagentl.safety import CircuitBreaker, SafetyStack


def build_agent(**overrides):
    defaults = dict(
        agent_id="pricing-agent-1",
        constraint_engine=ConstraintEngine([Constraint(field="price", op="gte", bound=10.0)]),
        logger=DecisionLogger(),
        safety_stack=SafetyStack(layers=[lambda action: action.get("price", 0) < 10_000]),
    )
    defaults.update(overrides)
    return SafeAgent(**defaults)


def test_decide_allows_compliant_action_and_logs_it():
    agent = build_agent()
    decision = agent.decide({"sku": "A1"}, propose_fn=lambda state: {"price": 25.0})
    assert decision.allowed is True
    assert decision.action == {"price": 25.0}
    assert decision.trace is not None
    assert agent.logger.reconstruct(decision.trace.decision_id).output == {"price": 25.0}


def test_decide_denies_action_violating_constraint():
    agent = build_agent()
    decision = agent.decide({"sku": "A1"}, propose_fn=lambda state: {"price": 1.0})
    assert decision.allowed is False
    assert decision.reason == "constraint_violation"
    assert decision.trace is not None  # denial is still traced


def test_decide_denies_action_flagged_unsafe():
    agent = build_agent()
    decision = agent.decide({"sku": "A1"}, propose_fn=lambda state: {"price": 999_999})
    assert decision.allowed is False
    assert decision.reason == "safety_control_triggered"


def test_decide_times_out_to_safe_default_under_network_degradation():
    guard = TimeoutToSafeDefault(timeout=0.05, safe_default={})
    agent = build_agent(timeout_guard=guard)
    try:
        decision = agent.decide({"sku": "A1"}, propose_fn=lambda state: time.sleep(0.5) or {"price": 25.0})
        assert decision.allowed is False
        assert decision.reason == "timeout_to_safe_default"
    finally:
        guard.shutdown()


def test_decide_notes_stale_policy_cache_in_reasoning():
    cache = PartitionTolerantCache(ttl_seconds=60)  # never synced -> stale
    agent = build_agent(policy_cache=cache)
    decision = agent.decide({"sku": "A1"}, propose_fn=lambda state: {"price": 25.0})
    assert any("stale" in line for line in decision.trace.reasoning)


def test_decide_uses_the_passed_in_empty_logger_and_engine_instances():
    # Regression test: `x or Default()` is a bug when `x` defines __len__,
    # since a freshly constructed, still-empty ConstraintEngine/DecisionLogger
    # is falsy and would be silently replaced by the `or` fallback.
    engine = ConstraintEngine()
    logger = DecisionLogger()
    agent = SafeAgent(agent_id="a", constraint_engine=engine, logger=logger)
    assert agent.constraint_engine is engine
    assert agent.logger is logger
    agent.decide({"sku": "A1"}, propose_fn=lambda state: {"price": 25.0})
    assert len(logger) == 1


def test_decision_snapshots_are_isolated_from_caller_mutation():
    agent = build_agent()
    input_state = {"ctx": {"flags": ["a"]}}
    proposed = {"price": 25.0, "meta": {"tags": ["x"]}}
    decision = agent.decide(input_state, propose_fn=lambda state: proposed)
    # Mutating every object the caller still holds must not rewrite the trace.
    proposed["meta"]["tags"].append("mutated-proposal")
    input_state["ctx"]["flags"].append("mutated-input")
    decision.action["meta"]["tags"].append("mutated-decision")
    assert decision.trace.input_state == {"ctx": {"flags": ["a"]}}
    assert decision.trace.output == {"price": 25.0, "meta": {"tags": ["x"]}}
    # And mutating the trace must not rewrite the returned action.
    decision.trace.output["meta"]["tags"].append("mutated-trace")
    assert decision.action == {"price": 25.0, "meta": {"tags": ["x", "mutated-decision"]}}


def test_propose_fn_cannot_mutate_the_traced_input_state():
    agent = build_agent()
    input_state = {"ctx": {"flags": ["a"]}}

    def propose(state):
        state["ctx"]["flags"].append("mutated-by-proposal")
        return {"price": 25.0}

    decision = agent.decide(input_state, propose_fn=propose)
    assert decision.trace.input_state == {"ctx": {"flags": ["a"]}}


def test_proposal_exception_becomes_a_traced_denial():
    agent = build_agent()

    def propose(state):
        raise RuntimeError("model exploded")

    decision = agent.decide({"sku": "A1"}, propose_fn=propose)
    assert decision.allowed is False
    assert decision.reason == "proposal_failed"
    assert decision.action == {}
    assert decision.trace is not None
    assert len(agent.logger) == 1
    assert any("model exploded" in line for line in decision.trace.reasoning)


def test_proposal_exception_under_timeout_guard_becomes_a_traced_denial():
    guard = TimeoutToSafeDefault(timeout=5.0, safe_default={})
    agent = build_agent(timeout_guard=guard)
    try:
        decision = agent.decide({"sku": "A1"}, propose_fn=lambda state: 1 / 0)
        assert decision.allowed is False
        assert decision.reason == "proposal_failed"
        assert decision.trace is not None
    finally:
        guard.shutdown()


@pytest.mark.parametrize("bad_proposal", [[1, 2], None, "price=25", 42])
def test_non_mapping_proposal_becomes_a_traced_denial(bad_proposal):
    agent = build_agent()
    decision = agent.decide({"sku": "A1"}, propose_fn=lambda state: bad_proposal)
    assert decision.allowed is False
    assert decision.reason == "invalid_proposal"
    assert decision.trace is not None
    assert len(agent.logger) == 1


def test_trace_carries_explicit_outcome_reason_and_original_action():
    agent = build_agent()
    decision = agent.decide({"sku": "A1"}, propose_fn=lambda state: {"price": 1.0})
    assert decision.allowed is False
    assert decision.trace.allowed is False
    assert decision.trace.reason == "constraint_violation"
    assert decision.trace.original_action == {"price": 1.0}
    assert decision.trace.output == {"price": 1.0}
    assert decision.trace.policy_identity  # identifies the enforcing policy configuration


def test_trace_original_action_shows_pre_clip_proposal():
    from safeagentl.constraints import EnforcementMode

    engine = ConstraintEngine([Constraint(field="price", op="lte", bound=100.0, mode=EnforcementMode.CLIP)])
    agent = build_agent(constraint_engine=engine)
    decision = agent.decide({"sku": "A1"}, propose_fn=lambda state: {"price": 150.0})
    assert decision.allowed is True
    assert decision.action == {"price": 100.0}
    assert decision.trace.allowed is True
    assert decision.trace.reason == ""
    assert decision.trace.original_action == {"price": 150.0}
    assert decision.trace.output == {"price": 100.0}


def test_policy_identity_is_stable_and_configuration_sensitive():
    agent_a = build_agent()
    agent_b = build_agent()
    other = build_agent(
        constraint_engine=ConstraintEngine([Constraint(field="price", op="gte", bound=999.0)])
    )
    id_a = agent_a.decide({}, propose_fn=lambda s: {"price": 25.0}).trace.policy_identity
    id_b = agent_b.decide({}, propose_fn=lambda s: {"price": 25.0}).trace.policy_identity
    id_other = other.decide({}, propose_fn=lambda s: {"price": 25.0}).trace.policy_identity
    assert id_a == id_b
    assert id_a != id_other


def test_failed_audit_write_never_returns_an_allowed_decision(tmp_path):
    from safeagentl.explainability import TraceWriteError

    logger = DecisionLogger(sink_path=tmp_path / "missing-dir" / "audit.jsonl")
    agent = build_agent(logger=logger)
    with pytest.raises(TraceWriteError):
        agent.decide({"sku": "A1"}, propose_fn=lambda state: {"price": 25.0})
    assert len(logger) == 0  # the un-persisted trace is not kept as if audited


def test_conformance_none_without_constraints_or_logging():
    agent = SafeAgent(agent_id="bare")
    assert agent.assess_conformance() == ConformanceLevel.NONE


def test_conformance_minimum_with_constraints_and_logging_only():
    agent = SafeAgent(
        agent_id="a",
        constraint_engine=ConstraintEngine([Constraint(field="price", op="gte", bound=1.0)]),
        logger=DecisionLogger(min_completeness=1.0),
    )
    assert agent.assess_conformance() == ConformanceLevel.MINIMUM


def test_conformance_recommended_with_defense_in_depth():
    agent = SafeAgent(
        agent_id="a",
        constraint_engine=ConstraintEngine([Constraint(field="price", op="gte", bound=1.0)]),
        logger=DecisionLogger(min_completeness=1.0),
        safety_stack=SafetyStack(layers=[lambda a: True, lambda a: True], breaker=CircuitBreaker()),
    )
    assert agent.assess_conformance() == ConformanceLevel.RECOMMENDED


def test_conformance_exemplary_with_all_four_pillars():
    guard = TimeoutToSafeDefault(timeout=1.0)
    try:
        agent = SafeAgent(
            agent_id="a",
            constraint_engine=ConstraintEngine([Constraint(field="price", op="gte", bound=1.0)]),
            logger=DecisionLogger(min_completeness=1.0),
            safety_stack=SafetyStack(layers=[lambda a: True, lambda a: True]),
            policy_cache=PartitionTolerantCache(),
            timeout_guard=guard,
        )
        assert agent.assess_conformance() == ConformanceLevel.EXEMPLARY
    finally:
        guard.shutdown()
