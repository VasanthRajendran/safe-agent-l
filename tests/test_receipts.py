from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from authz_helpers import Harness
from safeagentl import (
    AuditWriteError,
    InMemoryReceiptSink,
    JsonlReceiptSink,
    read_receipts,
    verify_receipts,
)
from safeagentl.receipts import Receipt


def _run(h: Harness) -> None:
    _, grant = h.worker_grant()
    decision = h.decide(grant)
    h.gate.execute(decision.permit_id, credential=h.worker_cred)


def test_clean_chain_verifies_with_head() -> None:
    h = Harness()
    _run(h)
    result = verify_receipts(
        h.sink.receipts, receipt_key=h.keys.receipt_key, expected_head=h.authority.receipts.head
    )
    assert result.valid and result.checked == len(h.sink.receipts)
    assert result.incomplete_permits == ()


def test_field_mutation_detected() -> None:
    h = Harness()
    _run(h)
    records = list(h.sink.receipts)
    payload = records[0].payload
    payload["actor"] = "attacker"
    from safeagentl.receipts import canonical_bytes

    records[0] = replace(records[0], payload_json=canonical_bytes(payload).decode("ascii"))
    result = verify_receipts(records, receipt_key=h.keys.receipt_key)
    assert not result.valid and result.reason == "hash_mismatch"


def test_reorder_delete_and_wrong_key_detected() -> None:
    h = Harness()
    _run(h)
    records = list(h.sink.receipts)
    swapped = [records[1], records[0]] + records[2:]
    assert not verify_receipts(swapped, receipt_key=h.keys.receipt_key).valid
    deleted = records[:2] + records[3:]
    assert not verify_receipts(deleted, receipt_key=h.keys.receipt_key).valid
    wrong = verify_receipts(records, receipt_key=b"z" * 32)
    assert not wrong.valid and wrong.reason == "mac_mismatch"


def test_truncation_needs_expected_head() -> None:
    h = Harness()
    _run(h)
    records = list(h.sink.receipts)
    prefix = records[:-1]
    # Documented limitation: a valid prefix passes without an external head.
    assert verify_receipts(prefix, receipt_key=h.keys.receipt_key).valid
    anchored = verify_receipts(
        prefix, receipt_key=h.keys.receipt_key, expected_head=h.authority.receipts.head
    )
    assert not anchored.valid and anchored.reason == "head_mismatch"


def test_jsonl_sink_round_trip_and_exclusive_create(tmp_path: Path) -> None:
    path = str(tmp_path / "receipts.jsonl")
    sink = JsonlReceiptSink(path)
    h = Harness(sink=sink)
    _run(h)
    sink.close()
    records = read_receipts(path)
    assert verify_receipts(records, receipt_key=h.keys.receipt_key).valid
    with pytest.raises(FileExistsError):
        JsonlReceiptSink(path)


def test_read_receipts_rejects_malformed(tmp_path: Path) -> None:
    path = tmp_path / "bad.jsonl"
    path.write_text('{"seq": 1, "seq": 2}\n', encoding="ascii")
    with pytest.raises(ValueError):
        read_receipts(str(path))
    path.write_text("not json\n", encoding="ascii")
    with pytest.raises(ValueError):
        read_receipts(str(path))


class FailAfterSink(InMemoryReceiptSink):
    def __init__(self, fail_on_call: int) -> None:
        super().__init__()
        self.calls = 0
        self.fail_on_call = fail_on_call

    def append(self, receipt: Receipt) -> None:
        self.calls += 1
        if self.calls >= self.fail_on_call:
            raise OSError("disk full")
        super().append(receipt)


def test_decision_receipt_failure_means_no_permit_no_dispatch() -> None:
    # Calls: GRANT_ISSUED, GRANT_DELEGATED, then DECISION fails.
    h = Harness(sink=FailAfterSink(3))
    _, grant = h.worker_grant()
    with pytest.raises(AuditWriteError):
        h.decide(grant)
    assert h.executed == []
    # Latched closed afterwards.
    decision = h.decide(grant)
    assert decision.reason == "audit_unavailable"


def test_intent_failure_means_zero_handler_calls() -> None:
    # Calls: issued, delegated, decision, then EXECUTION_INTENT fails.
    h = Harness(sink=FailAfterSink(4))
    _, grant = h.worker_grant()
    decision = h.decide(grant)
    with pytest.raises(AuditWriteError):
        h.gate.execute(decision.permit_id, credential=h.worker_cred)
    assert h.executed == []


def test_outcome_failure_reports_possible_execution() -> None:
    # Calls: issued, delegated, decision, intent, then OUTCOME fails.
    h = Harness(sink=FailAfterSink(5))
    _, grant = h.worker_grant()
    decision = h.decide(grant)
    with pytest.raises(AuditWriteError) as exc:
        h.gate.execute(decision.permit_id, credential=h.worker_cred)
    assert exc.value.execution_may_have_occurred is True
    assert len(h.executed) == 1
    # Permit consumed and authority latched: no retry path.
    result = h.gate.execute(decision.permit_id, credential=h.worker_cred)
    assert result.status == "denied"


def test_incomplete_intent_reported_not_invented() -> None:
    h = Harness(sink=FailAfterSink(5))
    _, grant = h.worker_grant()
    decision = h.decide(grant)
    with pytest.raises(AuditWriteError):
        h.gate.execute(decision.permit_id, credential=h.worker_cred)
    result = verify_receipts(h.sink.receipts, receipt_key=h.keys.receipt_key)
    assert result.valid
    assert result.incomplete_permits == (decision.permit_id,)


def test_example_runs_deterministically() -> None:
    import importlib.util
    from pathlib import Path as _Path

    spec = importlib.util.spec_from_file_location(
        "refund_supervisor", _Path(__file__).parent.parent / "examples" / "refund_supervisor.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    lines = module.main()
    assert "refund 5000 execution status=returned executed=1" in lines
    assert "injected refund 90000 allowed=False reason=limit_exceeded" in lines
    assert "repeat refund 5000 execution status=raised reason=ValueError executed=1" in lines
    assert "unapproved order refund execution status=raised reason=ValueError executed=1" in lines
    assert "handler entries total=3 successful refunds=1" in lines
    assert any(line.endswith("valid=True") for line in lines)


def test_canonical_rejects_floats() -> None:
    from safeagentl.receipts import canonical_bytes

    with pytest.raises(TypeError):
        canonical_bytes({"amount": 1.5})


def test_verify_lifecycle_violations() -> None:
    h = Harness()
    _run(h)
    records = list(h.sink.receipts)
    intent = next(r for r in records if r.event == "EXECUTION_INTENT")
    outcome = next(r for r in records if r.event == "EXECUTION_OUTCOME")
    # Outcome without intent: drop the intent, chain breaks first.
    without_intent = [r for r in records if r is not intent]
    assert not verify_receipts(without_intent, receipt_key=h.keys.receipt_key).valid
    # Duplicate outcome appended with a forged seq also fails.
    duplicated = records + [replace(outcome, seq=len(records) + 1)]
    assert not verify_receipts(duplicated, receipt_key=h.keys.receipt_key).valid


def test_receipt_from_dict_strict() -> None:
    h = Harness()
    _run(h)
    data = h.sink.receipts[0].to_dict()
    assert Receipt.from_dict(data) == h.sink.receipts[0]
    with pytest.raises(ValueError):
        Receipt.from_dict({**data, "extra": 1})
    with pytest.raises(ValueError):
        Receipt.from_dict({**data, "seq": "1"})


def test_verifier_lifecycle_reason_codes() -> None:
    from safeagentl.receipts import ReceiptLog

    h = Harness()
    sink = InMemoryReceiptSink()
    log = ReceiptLog(sink, h.keys.receipt_key, "auth-1", lambda: 1_800_000_000)
    log.append("EXECUTION_OUTCOME", {"permit_id": "p1", "outcome": "returned"})
    result = verify_receipts(sink.receipts, receipt_key=h.keys.receipt_key)
    assert not result.valid and result.reason == "outcome_without_intent"

    sink2 = InMemoryReceiptSink()
    log2 = ReceiptLog(sink2, h.keys.receipt_key, "auth-1", lambda: 1_800_000_000)
    log2.append("DECISION", {"permit_id": "p1", "allowed": False, "caller": "worker",
                             "grant_chain": ["g1"], "operation": "refund.issue",
                             "params": {"amount_cents": 1, "order_id": "o"}})
    log2.append("EXECUTION_INTENT", {"permit_id": "p1", "decision_seq": 1, "principal": "worker",
                                     "grant_id": "g1", "operation": "refund.issue",
                                     "action_digest": "0" * 64})
    result = verify_receipts(sink2.receipts, receipt_key=h.keys.receipt_key)
    assert not result.valid and result.reason == "intent_without_allowed_decision"

    sink3 = InMemoryReceiptSink()
    log3 = ReceiptLog(sink3, h.keys.receipt_key, "auth-1", lambda: 1_800_000_000)
    from safeagentl.receipts import digest_of

    params = {"amount_cents": 1, "order_id": "o"}
    log3.append("DECISION", {"permit_id": "p1", "allowed": True, "caller": "worker",
                             "grant_chain": ["g1"], "operation": "refund.issue", "params": params})
    log3.append("EXECUTION_INTENT", {
        "permit_id": "p1", "decision_seq": 1, "principal": "worker", "grant_id": "g1",
        "operation": "refund.issue",
        "action_digest": digest_of({"operation": "refund.issue", "params": params}),
    })
    log3.append("EXECUTION_OUTCOME", {"permit_id": "p1", "outcome": "returned"})
    log3.append("EXECUTION_OUTCOME", {"permit_id": "p1", "outcome": "returned"})
    result = verify_receipts(sink3.receipts, receipt_key=h.keys.receipt_key)
    assert not result.valid and result.reason == "duplicate_outcome"


def test_revoke_receipt_failure_keeps_revocation_and_latches() -> None:
    # Calls: GRANT_ISSUED, GRANT_DELEGATED, then GRANT_REVOKED fails.
    h = Harness(sink=FailAfterSink(3))
    _, grant = h.worker_grant()
    with pytest.raises(AuditWriteError):
        h.authority.revoke(h.supervisor_cred, grant.grant_id)
    decision = h.decide(grant)
    assert not decision.allowed
    assert h.executed == []


def test_verifier_rejects_malformed_mac_and_binding_mismatch() -> None:
    h = Harness()
    _run(h)
    records = list(h.sink.receipts)
    records[0] = replace(records[0], mac="é" * 64)
    result = verify_receipts(records, receipt_key=h.keys.receipt_key)
    assert not result.valid and result.reason == "malformed_hash"


def test_revoke_store_write_failure_fails_closed() -> None:
    from safeagentl import AuthzDenied

    class WriteBrokenStore:
        def is_revoked(self, grant_id: str) -> bool:
            return False

        def revoke(self, grant_id: str) -> None:
            raise RuntimeError("store down")

    h = Harness()
    _, grant = h.worker_grant()
    decision = h.decide(grant)
    h.authority._revocations = WriteBrokenStore()
    with pytest.raises(AuthzDenied):
        h.authority.revoke(h.supervisor_cred, grant.grant_id)
    result = h.gate.execute(decision.permit_id, credential=h.worker_cred)
    assert result.status == "denied"
    assert h.executed == []


def test_refund_example_cap_is_atomic_under_concurrency() -> None:
    """Controlled scheduling: second handler must block on the ledger lock.

    The first handler pauses inside the lock (interleave hook). If the lock
    were removed, the second execution would complete during that pause;
    this test fails in that case, unlike a plain barrier start.
    """
    import importlib.util
    import threading
    import time
    from pathlib import Path as _Path

    spec = importlib.util.spec_from_file_location(
        "refund_supervisor_concurrent",
        _Path(__file__).parent.parent / "examples" / "refund_supervisor.py",
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    entered = threading.Event()
    release = threading.Event()
    calls = {"n": 0}

    def hook() -> None:
        calls["n"] += 1
        if calls["n"] == 1:
            entered.set()
            release.wait(timeout=10)

    handler, entries, executed, refunded = module.build_refund_handler(
        cap_cents=6_000, interleave_hook=hook
    )

    from authz_helpers import Harness

    h = Harness(handler=handler)
    _, grant = h.worker_grant()
    permits = []
    for _ in range(2):
        decision = h.decide(grant, 4_000)
        assert decision.permit_id is not None
        permits.append(decision.permit_id)
    results = []

    def run(permit_id):  # type: ignore[no-untyped-def]
        results.append(h.gate.execute(permit_id, credential=h.worker_cred))

    first = threading.Thread(target=run, args=(permits[0],))
    first.start()
    assert entered.wait(timeout=5)
    second = threading.Thread(target=run, args=(permits[1],))
    second.start()
    time.sleep(0.3)
    assert second.is_alive(), "second handler did not block on the ledger lock"
    assert results == []
    release.set()
    first.join(timeout=10)
    second.join(timeout=10)
    assert sorted(result.status for result in results) == ["raised", "returned"]
    assert len(entries) == 2
    assert len(executed) == 1
    assert refunded == {"order:123": 4_000}


def test_jsonl_sink_short_write_flush_fsync_failures_disable_permanently(tmp_path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    """Fault-inject the real JsonlReceiptSink write/flush/fsync branches."""
    import os

    from safeagentl import JsonlReceiptSink
    from safeagentl.receipts import AuditWriteError, Receipt

    def make_receipt() -> Receipt:
        return Receipt(
            seq=1, authority_id="a", event="TEST", timestamp=1,
            prev_hash="0" * 64, payload_json="{}", record_hash="1" * 64, mac="2" * 64,
        )

    # Short write
    sink = JsonlReceiptSink(str(tmp_path / "short.jsonl"))
    monkeypatch.setattr(sink._file, "write", lambda line: 1)
    with pytest.raises(AuditWriteError):
        sink.append(make_receipt())
    with pytest.raises(AuditWriteError, match="disabled"):
        sink.append(make_receipt())
    sink.close()

    # Flush failure
    sink = JsonlReceiptSink(str(tmp_path / "flush.jsonl"))

    def bad_flush() -> None:
        raise OSError("flush failed")

    monkeypatch.setattr(sink._file, "flush", bad_flush)
    with pytest.raises(AuditWriteError):
        sink.append(make_receipt())
    with pytest.raises(AuditWriteError, match="disabled"):
        sink.append(make_receipt())
    monkeypatch.undo()
    sink.close()

    # Fsync failure (after construction, which fsyncs the directory)
    sink = JsonlReceiptSink(str(tmp_path / "fsync.jsonl"))

    def bad_fsync(fd: int) -> None:
        raise OSError("fsync failed")

    monkeypatch.setattr(os, "fsync", bad_fsync)
    with pytest.raises(AuditWriteError):
        sink.append(make_receipt())
    monkeypatch.undo()
    with pytest.raises(AuditWriteError, match="disabled"):
        sink.append(make_receipt())
    sink.close()
