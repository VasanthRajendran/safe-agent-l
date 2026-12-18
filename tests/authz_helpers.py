"""Shared fixtures for authorization tests (not a test module)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from safeagentl import (
    Authority,
    Grant,
    GrantSpec,
    InMemoryReceiptSink,
    Operation,
    Principal,
    SafeAgent,
    SigningKeys,
)
from safeagentl.receipts import ReceiptSink

NOW = 1_800_000_000


class Clock:
    def __init__(self, now: int = NOW) -> None:
        self.now = now

    def __call__(self) -> int:
        return self.now


class Harness:
    def __init__(
        self,
        sink: Optional[ReceiptSink] = None,
        revocations: Any = None,
        handler: Any = None,
    ) -> None:
        self.clock = Clock()
        self.executed: List[Dict[str, Any]] = []
        self.sink = sink if sink is not None else InMemoryReceiptSink()
        self.keys = SigningKeys.generate()

        def default_handler(params: Dict[str, Any]) -> Dict[str, Any]:
            self.executed.append(dict(params))
            return {"ok": True, **params}

        self.authority = Authority(
            keys=self.keys,
            root_issuers=frozenset({"ops-lead"}),
            operations=(
                Operation(
                    name="refund.issue",
                    param_types=(("amount_cents", int), ("order_id", str)),
                    handler=handler if handler is not None else default_handler,
                ),
                Operation(
                    name="refund.lookup",
                    param_types=(("order_id", str),),
                    handler=lambda params: {"found": params["order_id"]},
                ),
            ),
            receipt_sink=self.sink,
            revocations=revocations,
            clock=self.clock,
        )
        for principal_id, kind in (
            ("ops-lead", "human"),
            ("supervisor", "agent"),
            ("worker", "agent"),
            ("other", "agent"),
        ):
            self.authority.register_principal(Principal(principal_id, kind))
        self.ops_cred = self.authority.issue_credential("ops-lead")
        self.supervisor_cred = self.authority.issue_credential("supervisor")
        self.worker_cred = self.authority.issue_credential("worker")
        self.other_cred = self.authority.issue_credential("other")
        self.gate = SafeAgent("refund-gateway", authorization=self.authority)

    def root_grant(self, limit: int = 50_000, expires_at: int = NOW + 3600) -> Grant:
        return self.authority.issue_root(
            self.ops_cred,
            GrantSpec(
                subject="supervisor",
                operations=frozenset({"refund.issue", "refund.lookup"}),
                limits={"amount_cents": limit},
                expires_at=expires_at,
            ),
        )

    def worker_grant(
        self, root: Optional[Grant] = None, limit: int = 10_000, expires_at: int = NOW + 900
    ) -> Tuple[Grant, Grant]:
        root = root if root is not None else self.root_grant()
        grant = self.authority.delegate(
            self.supervisor_cred,
            root.grant_id,
            GrantSpec(
                subject="worker",
                operations=frozenset({"refund.issue"}),
                limits={"amount_cents": limit},
                expires_at=expires_at,
            ),
        )
        return root, grant

    @staticmethod
    def propose(amount: int = 5_000, order_id: str = "order:123", operation: str = "refund.issue") -> Any:
        params: Dict[str, Any] = {"order_id": order_id}
        if operation == "refund.issue":
            params["amount_cents"] = amount
        return lambda _: {"operation": operation, "params": params}

    def decide(self, grant: Grant, amount: int = 5_000, credential: Any = None) -> Any:
        return self.gate.decide(
            {},
            self.propose(amount),
            credential=credential if credential is not None else self.worker_cred,
            grant_id=grant.grant_id,
        )
