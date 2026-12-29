"""Healthcare approval gate for a tool-calling clinical support agent.

Scenario: an administrative healthcare agent proposes tool calls to look up
patient records, schedule appointments, send clinical messages, or prescribe
medication. The example policy requires:

* only approved healthcare tools may execute;
* medication doses above 20 mg must escalate to a licensed human;
* a burst of denied actions trips the circuit breaker and halts the agent.

This is a deterministic, non-clinical simulation. It is not medical advice,
does not contain real patient data, and is not a substitute for clinical,
privacy, or regulatory review.

Run with:

    python examples/tool_healthcare.py
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any, Dict, List

from safeagentl import (
    CircuitBreaker,
    Constraint,
    ConstraintEngine,
    DecisionLogger,
    SafeAgent,
    SafetyStack,
)

ALLOWED_TOOLS = [
    "lookup_patient",
    "schedule_appointment",
    "send_clinical_message",
    "issue_prescription",
]

# Scripted proposals stand in for requests produced by an LLM or workflow
# engine. The high-dose prescription and disallowed record update are denied.
SCRIPTED_PROPOSALS: List[Dict[str, Any]] = [
    {"tool": "lookup_patient", "patient_id": "PAT-1001", "dose_mg": 0.0},
    {"tool": "schedule_appointment", "patient_id": "PAT-1001", "dose_mg": 0.0},
    {"tool": "issue_prescription", "patient_id": "PAT-1002", "dose_mg": 10.0},
    {"tool": "issue_prescription", "patient_id": "PAT-1002", "dose_mg": 50.0},
    {"tool": "update_diagnosis", "patient_id": "PAT-1002", "dose_mg": 0.0},
    {"tool": "send_clinical_message", "patient_id": "PAT-1001", "dose_mg": 0.0},
]


def execute_healthcare_tool(action: Dict[str, Any]) -> None:
    """Execute an approved healthcare tool in this simulation.

    Args:
        action: Approved action containing a ``tool`` name and optional
            ``patient_id`` used to form the printed execution message.

    Returns:
        None. The function prints the simulated execution and does not
        perform a real healthcare operation or return a result.
    """
    print(
        f"    executed: {action['tool']}("
        f"{action.get('patient_id', '')})"
    )


def escalate_to_clinical_reviewer(decision: Any) -> None:
    """Escalate a denied healthcare action to a licensed human reviewer.

    Args:
        decision: Denied decision object whose ``reason`` describes why the
            proposed healthcare action was rejected.

    Returns:
        None. The function prints the escalation reason and does not execute
        or modify the decision.
    """
    print(f"    escalated to clinical review: {decision.reason}")


def export_audit_log(logger: DecisionLogger, path: Path) -> int:
    """Export every decision trace to a JSON Lines audit file.

    Args:
        logger: Decision logger containing the trace records to export.
        path: Filesystem path of the audit file to create or overwrite.

    Returns:
        The number of decision traces written to the audit file.
    """
    with path.open("w", encoding="utf-8") as audit_file:
        for trace in logger.all_traces():
            audit_file.write(json.dumps(trace.to_dict(), default=str) + "\n")
    return len(logger)


def main() -> None:
    """Run the healthcare approval gate and demonstrate policy handling.

    Args:
        None. The example uses the module-level list of scripted proposals.

    Returns:
        None. The function prints decisions and writes an audit file inside
        a temporary directory that is removed when the example exits.
    """
    constraint_engine = ConstraintEngine(
        [
            Constraint(
                field="tool",
                op="in",
                bound=ALLOWED_TOOLS,
                reason="healthcare tool allowlist",
            ),
            Constraint(
                field="dose_mg",
                op="lte",
                bound=20.0,
                reason="autonomous medication dose limit",
            ),
        ]
    )
    logger = DecisionLogger()
    safety_stack = SafetyStack(
        layers=[
            lambda action: action.get("dose_mg", 0) >= 0,
            lambda action: bool(action.get("patient_id")),
        ],
        breaker=CircuitBreaker(failure_threshold=3, reset_timeout=60.0),
    )

    gate = SafeAgent(
        agent_id="healthcare-support-agent-1",
        constraint_engine=constraint_engine,
        logger=logger,
        safety_stack=safety_stack,
    )

    proposals = iter(SCRIPTED_PROPOSALS)
    for step in range(len(SCRIPTED_PROPOSALS)):
        decision = gate.decide(
            {"patient_context": "anonymized", "step": step},
            propose_fn=lambda state: next(proposals),
        )
        verdict = "ALLOWED" if decision.allowed else "DENIED "
        print(f"[{step}] {verdict} {decision.action or decision.trace.output}")
        if decision.allowed:
            execute_healthcare_tool(decision.action)
        else:
            escalate_to_clinical_reviewer(decision)

    with tempfile.TemporaryDirectory() as tmp:
        audit_path = Path(tmp) / "healthcare_gate_audit.jsonl"
        exported = export_audit_log(logger, audit_path)
        print(f"\nExported {exported} decision traces to {audit_path.name}")

        example = logger.all_traces()[2]
        print(f"\nReconstructed trace {example.decision_id[:8]}...:")
        for line in example.reasoning:
            print(f"    {line}")


if __name__ == "__main__":
    main()
