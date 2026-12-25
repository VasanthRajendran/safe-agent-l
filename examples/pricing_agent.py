"""End-to-end example: a retail pricing agent governed by all four
SAFE-AGENT-L pillars.

Run with:

    python examples/pricing_agent.py

The simulated agent is seeded per run, so every run prints the same
decisions, and the audit log is written to a temporary directory rather
than the current working directory. To retain an inspectable audit trail,
call ``run(Path("decision_audit.jsonl"))`` from Python instead.
"""

from __future__ import annotations

import random
import tempfile
from pathlib import Path

from safeagentl import (
    AnomalyDetector,
    Constraint,
    ConstraintEngine,
    DecisionLogger,
    EnforcementMode,
    PartitionTolerantCache,
    SafeAgent,
    SafetyStack,
    TimeoutToSafeDefault,
)

# Fixed seed so the "misbehaving" policy is reproducible run to run.
SEED = 7


def make_propose_price(rng: random.Random):
    """Return a proposal function drawing from ``rng``.

    This acts as a stand-in for an LLM- or RL-driven policy that may
    occasionally violate business rules, which is why the guardrails are
    applied before the action is accepted. Each run creates its own RNG
    seeded with ``SEED``, so repeated runs in one process reproduce the
    same decisions.
    """

    def propose_price(input_state: dict) -> dict:
        base = input_state["reference_price"]
        noisy_price = base * rng.uniform(0.6, 1.3)  # a policy that sometimes misbehaves
        return {"price": round(noisy_price, 2)}

    return propose_price


def fetch_policy_from_source_of_truth() -> dict:
    """Return the latest policy values used to enforce pricing boundaries."""
    return {"min_advertised_price": 19.99, "max_price": 499.99}


def main() -> None:
    """Run the end-to-end pricing example with all SAFE-AGENT-L safeguards enabled."""
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(tmp) / "decision_audit.jsonl")
        print("(temporary audit log removed on exit)")


def run(audit_path: Path) -> None:
    """Run the governed pricing loop, writing the audit trail to ``audit_path``."""
    # Pillar 1 — legal compliance by design: the agent cannot output a
    # price below the contractual MAP floor, and prices above the
    # catalog ceiling are clipped rather than rejected outright.
    constraint_engine = ConstraintEngine(
        [
            Constraint(field="price", op="gte", bound=19.99, reason="contractual MAP floor"),
            Constraint(field="price", op="lte", bound=499.99, mode=EnforcementMode.CLIP, reason="catalog ceiling"),
        ]
    )
    print("Pre-deployment constraint check:", constraint_engine.verify_configuration() or "OK")

    # Pillar 2 — explainability: every decision, allowed or denied, is
    # logged as a complete, reconstructable trace.
    logger = DecisionLogger(sink_path=str(audit_path))

    # Pillar 3 — defense in depth: an anomaly detector and a rule-based
    # layer are independent checks; either can veto the action.
    anomaly_detector = AnomalyDetector(window_size=10, z_threshold=2.5, min_samples=5)
    safety_stack = SafetyStack(
        layers=[
            anomaly_detector.as_layer("price"),
            lambda action: action.get("price", 0) > 0,
        ]
    )

    # Pillar 4 — network-aware resilience: the policy fetch is cached so
    # the agent keeps enforcing the last-known-good policy through a
    # partition, and the proposal step itself is timeout-guarded.
    policy_cache = PartitionTolerantCache(ttl_seconds=300)
    policy_cache.sync(fetch_policy_from_source_of_truth)
    timeout_guard = TimeoutToSafeDefault(timeout=0.25, safe_default={})

    agent = SafeAgent(
        agent_id="pricing-agent-1",
        constraint_engine=constraint_engine,
        logger=logger,
        safety_stack=safety_stack,
        policy_cache=policy_cache,
        timeout_guard=timeout_guard,
    )

    print("Conformance level:", agent.assess_conformance().value)

    propose_price = make_propose_price(random.Random(SEED))

    for sku in ["SKU-1", "SKU-2", "SKU-3", "SKU-4", "SKU-5"]:
        decision = agent.decide(
            {"sku": sku, "reference_price": 50.0},
            propose_fn=propose_price,
        )
        status = "ALLOWED" if decision.allowed else f"DENIED ({decision.reason})"
        print(f"{sku}: {status} -> {decision.action}")

    timeout_guard.shutdown()
    print(f"\n{len(logger)} decisions logged to {audit_path}")


if __name__ == "__main__":
    main()
