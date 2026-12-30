"""Runnable policy-file workflow: load, enforce, refresh, fail closed.

Run with:

    python examples/policy_file_agent.py

Unlike ``pricing_agent.py``, which builds its constraints in code, this
example loads a reviewed policy document from
``examples/pricing.policy.json`` (strict JSON loading), enforces it
through a ``PolicyStore``, and then walks the failure-handling path a
long-running deployment actually hits:

1. an allowed price and a price below the floor (denied);
2. a malformed refresh, which is reported in the refresh result and
   leaves the last-known-good policy enforcing;
3. a valid version-2 refresh that raises the floor, after which a
   previously allowed price is denied;
4. the policy source going silent past the stale limit, after which
   decisions deny with ``policy_stale`` and the proposal function is
   not called at all.

A manual clock makes step 4 deterministic and instant; a real
deployment would use the default monotonic clock and refresh on its own
cadence. The store spawns no thread and fetches nothing.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from safeagentl import DecisionLogger, PolicyDocument, PolicyStore, SafeAgent

POLICY_PATH = Path(__file__).with_name("pricing.policy.json")
MAX_STALE_SECONDS = 900.0


class ManualClock:
    """A monotonic clock the example advances by hand (no sleeping)."""

    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def _price_decision(agent: SafeAgent, price: float) -> Dict[str, Any]:
    decision = agent.decide(
        {"sku": "ABC123"},
        propose_fn=lambda state: {"price": price, "currency": "USD"},
    )
    return {
        "proposed_price": price,
        "allowed": decision.allowed,
        "reason": decision.reason,
        "action": decision.action,
        "policy_identity": decision.trace.policy_identity,
    }


def run(policy_path: Path = POLICY_PATH) -> Dict[str, Any]:
    """Run the workflow and return a structured summary (used by tests)."""
    clock = ManualClock()
    initial = PolicyDocument.from_json_file(policy_path)
    store = PolicyStore(
        initial,
        max_stale_seconds=MAX_STALE_SECONDS,
        monotonic_clock=clock,
        wall_clock=lambda: 0.0,
    )
    logger = DecisionLogger()
    agent = SafeAgent(agent_id="pricing-agent", policy_store=store, logger=logger)
    steps: List[Dict[str, Any]] = []

    print(f"Loaded policy {initial.identity}")
    for price in (49.99, 9.99):
        step = _price_decision(agent, price)
        steps.append(step)
        status = "ALLOWED" if step["allowed"] else f"DENIED ({step['reason']})"
        print(f"price {price}: {status} -> {step['action']}")

    # A malformed refresh must not crash the loop or clear the policy:
    # it is reported in the result and last-known-good keeps enforcing.
    bad = store.refresh_json('{"policy_id": "pricing", "version": 2, "version": 2}')
    print(f"Malformed refresh: success={bad.success}, active={store.current_document.identity}")
    print(f"  error: {bad.error}")
    step = _price_decision(agent, 49.99)
    steps.append(step)
    print(f"price 49.99 after failed refresh: {'ALLOWED' if step['allowed'] else 'DENIED'}")

    # A valid version 2 raises the floor to 59.99. Building it from the
    # loaded document's canonical form keeps every other rule identical.
    document = json.loads(initial.canonical_json())
    document["version"] = 2
    document["rules"][0]["bound"] = 59.99
    good = store.refresh_json(json.dumps(document))
    print(
        f"Version-2 refresh: success={good.success}, changed={good.changed}, "
        f"active={store.current_document.identity}"
    )
    step = _price_decision(agent, 49.99)
    steps.append(step)
    print(f"price 49.99 under version 2: DENIED ({step['reason']})" if not step["allowed"] else "price 49.99: ALLOWED")

    # The source then goes silent. Past the stale limit the agent stops
    # trusting last-known-good and denies without proposing at all.
    clock.now += MAX_STALE_SECONDS + 1
    proposals = []

    def propose(state: Dict[str, Any]) -> Dict[str, Any]:
        proposals.append(state)
        return {"price": 99.99, "currency": "USD"}

    decision = agent.decide({"sku": "ABC123"}, propose_fn=propose)
    print(f"Stale policy: allowed={decision.allowed}, reason={decision.reason}, proposals={len(proposals)}")

    return {
        "initial_identity": initial.identity,
        "steps": steps,
        "bad_refresh": {"success": bad.success, "error": bad.error},
        "good_refresh": {"success": good.success, "changed": good.changed},
        "active_identity": store.current_document.identity,
        "consecutive_refresh_failures": store.consecutive_refresh_failures,
        "stale": {
            "allowed": decision.allowed,
            "reason": decision.reason,
            "proposals": len(proposals),
            "policy_stale": decision.trace.policy_stale,
        },
        "decisions_logged": len(logger),
    }


def main() -> None:
    """Run the policy-file example."""
    run()


if __name__ == "__main__":
    main()
