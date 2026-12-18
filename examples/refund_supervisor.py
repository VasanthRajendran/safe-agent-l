"""Refund supervisor: bounded delegation, revocation, and receipts.

Deterministic simulated handler; no payment or model API. Run:
    python examples/refund_supervisor.py
"""

from __future__ import annotations

import tempfile
import threading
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


def build_refund_handler(cap_cents: int = 6_000, interleave_hook: Any = None) -> Any:
    """Application policy the library does NOT provide, shown honestly.

    Grants carry per-call limits only and do not bind an order. The host
    application must enforce order binding and accumulation. This handler
    checks an approved-order allowlist (which does not authenticate a
    customer) and a cumulative per-order cap, atomically under a lock so
    concurrent handlers cannot both pass the cap.
    """
    approved_orders = {"order:123": {"cap_cents": cap_cents}}
    refunded_by_order: Dict[str, int] = {}
    handler_entries: List[Dict[str, Any]] = []
    executed: List[Dict[str, Any]] = []
    ledger_lock = threading.Lock()

    def refund_handler(params: Dict[str, Any]) -> Dict[str, Any]:
        with ledger_lock:
            handler_entries.append(dict(params))
            order = approved_orders.get(params["order_id"])
            if order is None:
                raise ValueError(f"order not approved for refund: {params['order_id']}")
            total = refunded_by_order.get(params["order_id"], 0) + params["amount_cents"]
            if total > order["cap_cents"]:
                raise ValueError(
                    f"cumulative refund {total} exceeds order cap {order['cap_cents']}"
                )
            if interleave_hook is not None:
                interleave_hook()  # test seam: runs inside the lock
            refunded_by_order[params["order_id"]] = total
            executed.append(dict(params))
            return {"refunded": params["amount_cents"], "order_id": params["order_id"]}

    return refund_handler, handler_entries, executed, refunded_by_order


def main() -> List[str]:
    lines: List[str] = []
    refund_handler, handler_entries, executed, _refunded = build_refund_handler()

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

        def propose(amount: int, order_id: str = "order:123") -> Any:
            return lambda _: {
                "operation": "refund.issue",
                "params": {"amount_cents": amount, "order_id": order_id},
            }

        decision = gate.decide({}, propose(5_000), credential=worker_cred, grant_id=worker_grant.grant_id)
        lines.append(f"refund 5000 decision allowed={decision.allowed}")
        assert decision.permit_id is not None
        result = gate.execute(decision.permit_id, credential=worker_cred)
        lines.append(f"refund 5000 execution status={result.status} executed={len(executed)}")

        # Accumulation: a second under-limit refund would pass the grant's
        # per-call limit, but the application cumulative cap stops it.
        repeat = gate.decide({}, propose(5_000), credential=worker_cred, grant_id=worker_grant.grant_id)
        assert repeat.permit_id is not None
        repeat_result = gate.execute(repeat.permit_id, credential=worker_cred)
        lines.append(
            f"repeat refund 5000 execution status={repeat_result.status} "
            f"reason={repeat_result.reason} executed={len(executed)}"
        )

        # Order binding: the grant does not name an order, so an unapproved
        # order passes authorization and is stopped by application policy.
        wrong_order = gate.decide(
            {}, propose(1_000, "order:999"), credential=worker_cred, grant_id=worker_grant.grant_id
        )
        assert wrong_order.permit_id is not None
        wrong_result = gate.execute(wrong_order.permit_id, credential=worker_cred)
        lines.append(
            f"unapproved order refund execution status={wrong_result.status} "
            f"reason={wrong_result.reason} executed={len(executed)}"
        )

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
        lines.append(f"handler entries total={len(handler_entries)} successful refunds={len(executed)}")

        sink.close()
        records = read_receipts(str(Path(tmp) / "receipts.jsonl"))
        verification = verify_receipts(records, receipt_key=keys.receipt_key, expected_head=authority.receipts.head)
        lines.append(f"receipts checked={verification.checked} valid={verification.valid}")

    for line in lines:
        print(line)
    return lines


if __name__ == "__main__":
    main()
