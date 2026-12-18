"""Refund supervisor: bounded delegation, revocation, and receipts.

Deterministic simulated handler; no payment or model API. Run:
    python examples/refund_supervisor.py
"""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any, Dict, List

from safeagentl import (
    Authority,
    GrantSpec,
    JsonlReceiptSink,
    Operation,
    Principal,
    SafeAgent,
    SigningKeys,
    read_receipts,
    verify_receipts,
)

NOW = 1_800_000_000


def main() -> List[str]:
    lines: List[str] = []
    executed: List[Dict[str, Any]] = []

    def refund_handler(params: Dict[str, Any]) -> Dict[str, Any]:
        executed.append(dict(params))
        return {"refunded": params["amount_cents"], "order_id": params["order_id"]}

    keys = SigningKeys.generate()
    with tempfile.TemporaryDirectory() as tmp:
        sink = JsonlReceiptSink(str(Path(tmp) / "receipts.jsonl"))
        authority = Authority(
            keys=keys,
            root_issuers=frozenset({"ops-lead"}),
            operations=(
                Operation(
                    name="refund.issue",
                    param_types=(("amount_cents", int), ("order_id", str)),
                    handler=refund_handler,
                ),
            ),
            receipt_sink=sink,
            clock=lambda: NOW,
        )
        for principal_id, kind in (
            ("ops-lead", "human"),
            ("supervisor-agent", "agent"),
            ("refund-worker", "agent"),
        ):
            authority.register_principal(Principal(principal_id, kind))

        ops_cred = authority.issue_credential("ops-lead")
        supervisor_cred = authority.issue_credential("supervisor-agent")
        worker_cred = authority.issue_credential("refund-worker")

        root = authority.issue_root(
            ops_cred,
            GrantSpec(
                subject="supervisor-agent",
                operations=frozenset({"refund.issue"}),
                limits={"amount_cents": 50_000},
                expires_at=NOW + 3600,
            ),
        )
        worker_grant = authority.delegate(
            supervisor_cred,
            root.grant_id,
            GrantSpec(
                subject="refund-worker",
                operations=frozenset({"refund.issue"}),
                limits={"amount_cents": 10_000},
                expires_at=NOW + 900,
            ),
        )
        gate = SafeAgent("refund-gateway", authorization=authority)

        def propose(amount: int) -> Any:
            return lambda _: {
                "operation": "refund.issue",
                "params": {"amount_cents": amount, "order_id": "order:123"},
            }

        decision = gate.decide({}, propose(5_000), credential=worker_cred, grant_id=worker_grant.grant_id)
        lines.append(f"refund 5000 decision allowed={decision.allowed}")
        assert decision.permit_id is not None
        result = gate.execute(decision.permit_id, credential=worker_cred)
        lines.append(f"refund 5000 execution status={result.status} executed={len(executed)}")

        injected = gate.decide({}, propose(90_000), credential=worker_cred, grant_id=worker_grant.grant_id)
        lines.append(f"injected refund 90000 allowed={injected.allowed} reason={injected.reason}")

        try:
            authority.delegate(
                worker_cred,
                worker_grant.grant_id,
                GrantSpec(
                    subject="supervisor-agent",
                    operations=frozenset({"refund.issue"}),
                    limits={"amount_cents": 99_000},
                    expires_at=NOW + 900,
                ),
            )
            lines.append("escalation delegate allowed=True")
        except Exception as exc:  # AuthzDenied with reason code
            lines.append(f"escalation delegate denied reason={getattr(getattr(exc, 'reason', exc), 'value', exc)}")

        pending = gate.decide({}, propose(1_000), credential=worker_cred, grant_id=worker_grant.grant_id)
        authority.revoke(ops_cred, root.grant_id, reason="incident")
        assert pending.permit_id is not None
        blocked = gate.execute(pending.permit_id, credential=worker_cred)
        lines.append(f"after root revocation execution status={blocked.status} reason={blocked.reason}")
        lines.append(f"handler invocations total={len(executed)}")

        sink.close()
        records = read_receipts(str(Path(tmp) / "receipts.jsonl"))
        verification = verify_receipts(records, receipt_key=keys.receipt_key, expected_head=authority.receipts.head)
        lines.append(f"receipts checked={verification.checked} valid={verification.valid}")

    for line in lines:
        print(line)
    return lines


if __name__ == "__main__":
    main()
