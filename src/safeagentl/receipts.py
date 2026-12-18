"""Hash-chained, HMAC-authenticated receipts for the authorization path.

Honest scope: receipts detect modification, reordering, insertion, and
mid-chain deletion by anyone who does not hold the receipt key. Truncating
the tail is detected only against an independently retained expected head.
Anyone holding the receipt key can rewrite the whole chain. This is not
public verification and not non-repudiation. The legacy
:class:`~safeagentl.explainability.DecisionLogger` traces are unsigned and
are not tamper-evident; only receipts from this module carry the qualified
claim above, and only when verified with :func:`verify_receipts`.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from dataclasses import dataclass
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Protocol, Tuple

from .explainability import TraceWriteError

GENESIS_HASH = "0" * 64
_RECEIPT_PREFIX = b"SAFE-AGENT-L/receipt/v1\0"
_RECEIPT_MAC_PREFIX = b"SAFE-AGENT-L/receipt-mac/v1\0"

EVENTS = frozenset(
    {
        "GRANT_ISSUED",
        "GRANT_DELEGATED",
        "GRANT_REVOKED",
        "DECISION",
        "EXECUTION_INTENT",
        "DISPATCH_DENIED",
        "EXECUTION_OUTCOME",
    }
)


class AuditWriteError(TraceWriteError):
    """A receipt could not be durably recorded.

    ``execution_may_have_occurred`` is True only when the failure happened
    while recording the outcome of a handler that already ran. In that case
    the side effect may exist without a complete audit record; the library
    never retries the handler and never claims exactly-once auditing.
    """

    def __init__(
        self,
        message: str,
        *,
        execution_may_have_occurred: bool = False,
        permit_id: Optional[str] = None,
    ) -> None:
        super().__init__(message)
        self.execution_may_have_occurred = execution_may_have_occurred
        self.permit_id = permit_id


def canonical_bytes(value: Any) -> bytes:
    """Canonical JSON encoding used for every authenticated record.

    Floats are rejected: authorization records use integer minor units and
    integer timestamps, which removes float-representation ambiguity.
    """
    _reject_floats(value)
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _reject_floats(value: Any) -> None:
    if isinstance(value, float):
        raise TypeError("floats are not allowed in authorization records; use integer minor units")
    if isinstance(value, Mapping):
        for item in value.values():
            _reject_floats(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _reject_floats(item)


def digest_of(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


@dataclass(frozen=True)
class Receipt:
    seq: int
    authority_id: str
    event: str
    timestamp: int
    prev_hash: str
    payload_json: str
    record_hash: str
    mac: str

    @property
    def payload(self) -> Dict[str, Any]:
        parsed = json.loads(self.payload_json)
        if not isinstance(parsed, dict):  # pragma: no cover - payloads are built as dicts
            raise ValueError("receipt payload is not an object")
        return parsed

    def to_dict(self) -> Dict[str, Any]:
        return {
            "seq": self.seq,
            "authority_id": self.authority_id,
            "event": self.event,
            "timestamp": self.timestamp,
            "prev_hash": self.prev_hash,
            "payload": self.payload,
            "record_hash": self.record_hash,
            "mac": self.mac,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> "Receipt":
        expected = {"seq", "authority_id", "event", "timestamp", "prev_hash", "payload", "record_hash", "mac"}
        if set(data.keys()) != expected:
            raise ValueError(f"receipt fields must be exactly {sorted(expected)}")
        payload = data["payload"]
        if not isinstance(payload, dict):
            raise ValueError("receipt payload must be an object")
        return cls(
            seq=_require_int(data["seq"], "seq"),
            authority_id=_require_str(data["authority_id"], "authority_id"),
            event=_require_str(data["event"], "event"),
            timestamp=_require_int(data["timestamp"], "timestamp"),
            prev_hash=_require_str(data["prev_hash"], "prev_hash"),
            payload_json=canonical_bytes(payload).decode("ascii"),
            record_hash=_require_str(data["record_hash"], "record_hash"),
            mac=_require_str(data["mac"], "mac"),
        )


def _require_int(value: Any, name: str) -> int:
    if type(value) is not int:
        raise ValueError(f"receipt field {name} must be an integer")
    return value


def _require_str(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"receipt field {name} must be a string")
    return value


def _record_hash(seq: int, authority_id: str, event: str, timestamp: int, prev_hash: str, payload: Any) -> str:
    core = {
        "seq": seq,
        "authority_id": authority_id,
        "event": event,
        "timestamp": timestamp,
        "prev_hash": prev_hash,
        "payload": payload,
    }
    return hashlib.sha256(_RECEIPT_PREFIX + canonical_bytes(core)).hexdigest()


def _mac(key: bytes, record_hash: str) -> str:
    return hmac.new(key, _RECEIPT_MAC_PREFIX + bytes.fromhex(record_hash), hashlib.sha256).hexdigest()


class ReceiptSink(Protocol):
    def append(self, receipt: Receipt) -> None:
        """Persist one receipt or raise. Must not silently drop records."""
        ...


class InMemoryReceiptSink:
    """Test sink. Provides no crash durability; do not use in production."""

    def __init__(self) -> None:
        self.receipts: List[Receipt] = []

    def append(self, receipt: Receipt) -> None:
        self.receipts.append(receipt)


class JsonlReceiptSink:
    """Append-only JSONL sink: exclusive create, write, flush, fsync.

    A fresh file is created per authority instance; an existing file is
    refused rather than resumed. Any write failure permanently disables the
    sink: partial bytes may have reached storage, so continuing could
    produce conflicting records. There is no repair path.
    """

    def __init__(self, path: str) -> None:
        self.path = path
        self._file = open(path, "x", encoding="ascii")
        # Fsync the directory so the file's existence itself is durable.
        dir_fd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        self._disabled = False
        self._lock = threading.Lock()

    def append(self, receipt: Receipt) -> None:
        line = canonical_bytes(receipt.to_dict()).decode("ascii") + "\n"
        with self._lock:
            if self._disabled:
                raise AuditWriteError("receipt sink is disabled after an earlier write failure")
            try:
                written = self._file.write(line)
                if written != len(line):
                    raise OSError(f"short write: {written} of {len(line)} bytes")
                self._file.flush()
                os.fsync(self._file.fileno())
            except Exception as exc:
                self._disabled = True
                raise AuditWriteError(f"receipt write failed: {exc}") from exc

    def close(self) -> None:
        with self._lock:
            self._file.close()


class ReceiptLog:
    """Serializes receipt appends and latches closed on any failure."""

    def __init__(
        self,
        sink: ReceiptSink,
        receipt_key: bytes,
        authority_id: str,
        clock: Callable[[], int],
    ) -> None:
        if len(receipt_key) < 32:
            raise ValueError("receipt_key must be at least 32 bytes")
        self._sink = sink
        self._key = receipt_key
        self.authority_id = authority_id
        self._clock = clock
        self._seq = 0
        self._head_hash = GENESIS_HASH
        self._closed = False
        self._lock = threading.Lock()

    @property
    def closed(self) -> bool:
        return self._closed

    @property
    def head(self) -> Optional[Tuple[int, str]]:
        """(seq, record_hash) of the latest receipt, or None if empty.

        Retain this outside the process to detect tail truncation later.
        """
        with self._lock:
            if self._seq == 0:
                return None
            return (self._seq, self._head_hash)

    def append(self, event: str, payload: Mapping[str, Any]) -> Receipt:
        if event not in EVENTS:
            raise ValueError(f"unknown receipt event: {event}")
        with self._lock:
            if self._closed:
                raise AuditWriteError("receipt log is closed after an earlier write failure")
            seq = self._seq + 1
            timestamp = int(self._clock())
            payload_dict = dict(payload)
            record_hash = _record_hash(seq, self.authority_id, event, timestamp, self._head_hash, payload_dict)
            receipt = Receipt(
                seq=seq,
                authority_id=self.authority_id,
                event=event,
                timestamp=timestamp,
                prev_hash=self._head_hash,
                payload_json=canonical_bytes(payload_dict).decode("ascii"),
                record_hash=record_hash,
                mac=_mac(self._key, record_hash),
            )
            try:
                self._sink.append(receipt)
            except Exception as exc:
                self._closed = True
                if isinstance(exc, AuditWriteError):
                    raise
                raise AuditWriteError(f"receipt write failed: {exc}") from exc
            self._seq = seq
            self._head_hash = record_hash
            return receipt


@dataclass(frozen=True)
class VerificationResult:
    valid: bool
    checked: int
    reason: Optional[str]
    first_bad_seq: Optional[int]
    incomplete_permits: Tuple[str, ...]
    head: Optional[Tuple[int, str]]


def verify_receipts(
    records: Iterable[Receipt],
    *,
    receipt_key: bytes,
    expected_head: Optional[Tuple[int, str]] = None,
) -> VerificationResult:
    """Verify chain integrity and decision/intent/outcome lifecycle links.

    Without ``expected_head`` a truncated tail (a valid prefix) passes;
    that limitation is part of the documented claim, not a bug.
    """
    receipts = list(records)
    decisions: Dict[str, Dict[str, Any]] = {}
    intents: Dict[str, int] = {}
    outcomes: Dict[str, int] = {}
    prev_hash = GENESIS_HASH
    authority_id: Optional[str] = None

    def fail(reason: str, seq: Optional[int], checked: int) -> VerificationResult:
        incomplete = tuple(sorted(set(intents) - set(outcomes)))
        head = (receipts[-1].seq, receipts[-1].record_hash) if receipts else None
        return VerificationResult(False, checked, reason, seq, incomplete, head)

    for index, receipt in enumerate(receipts):
        expected_seq = index + 1
        if receipt.seq != expected_seq:
            return fail("seq_gap", receipt.seq, index)
        if authority_id is None:
            authority_id = receipt.authority_id
        elif receipt.authority_id != authority_id:
            return fail("authority_mismatch", receipt.seq, index)
        if receipt.event not in EVENTS:
            return fail("unknown_event", receipt.seq, index)
        if receipt.prev_hash != prev_hash:
            return fail("prev_hash_mismatch", receipt.seq, index)
        for hash_field in (receipt.record_hash, receipt.mac, receipt.prev_hash):
            if len(hash_field) != 64 or not hash_field.isascii() or any(
                c not in "0123456789abcdef" for c in hash_field
            ):
                return fail("malformed_hash", receipt.seq, index)
        try:
            payload = receipt.payload
            recomputed = _record_hash(
                receipt.seq, receipt.authority_id, receipt.event, receipt.timestamp, receipt.prev_hash, payload
            )
        except (ValueError, TypeError):
            return fail("malformed_payload", receipt.seq, index)
        if not hmac.compare_digest(recomputed, receipt.record_hash):
            return fail("hash_mismatch", receipt.seq, index)
        if not hmac.compare_digest(_mac(receipt_key, receipt.record_hash), receipt.mac):
            return fail("mac_mismatch", receipt.seq, index)

        permit_id = payload.get("permit_id")
        if receipt.event == "DECISION" and isinstance(permit_id, str):
            decisions[permit_id] = {**payload, "_seq": receipt.seq}
        elif receipt.event == "EXECUTION_INTENT":
            decision = decisions.get(permit_id) if isinstance(permit_id, str) else None
            if decision is None or decision.get("allowed") is not True:
                return fail("intent_without_allowed_decision", receipt.seq, index)
            if payload.get("decision_seq") != decision["_seq"]:
                return fail("intent_decision_mismatch", receipt.seq, index)
            if payload.get("principal") != decision.get("caller"):
                return fail("intent_principal_mismatch", receipt.seq, index)
            if payload.get("grant_id") not in (decision.get("grant_chain") or []):
                return fail("intent_grant_mismatch", receipt.seq, index)
            if payload.get("operation") != decision.get("operation"):
                return fail("intent_operation_mismatch", receipt.seq, index)
            expected_digest = digest_of(
                {"operation": decision.get("operation"), "params": decision.get("params")}
            )
            if payload.get("action_digest") != expected_digest:
                return fail("intent_action_mismatch", receipt.seq, index)
            if permit_id in intents:
                return fail("duplicate_intent", receipt.seq, index)
            assert isinstance(permit_id, str)
            intents[permit_id] = receipt.seq
        elif receipt.event == "EXECUTION_OUTCOME":
            if not isinstance(permit_id, str) or permit_id not in intents:
                return fail("outcome_without_intent", receipt.seq, index)
            if permit_id in outcomes:
                return fail("duplicate_outcome", receipt.seq, index)
            assert isinstance(permit_id, str)
            outcomes[permit_id] = receipt.seq
        prev_hash = receipt.record_hash

    head = (receipts[-1].seq, receipts[-1].record_hash) if receipts else None
    if expected_head is not None and head != expected_head:
        return fail("head_mismatch", head[0] if head else None, len(receipts))
    incomplete = tuple(sorted(set(intents) - set(outcomes)))
    return VerificationResult(True, len(receipts), None, None, incomplete, head)


def _reject_duplicate_keys(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
    result: Dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate key in receipt record: {key}")
        result[key] = value
    return result


def read_receipts(path: str) -> List[Receipt]:
    """Read a JSONL receipt file strictly; malformed lines raise ValueError."""
    receipts: List[Receipt] = []
    with open(path, encoding="ascii") as handle:
        for line_number, line in enumerate(handle, start=1):
            stripped = line.strip()
            if not stripped:
                raise ValueError(f"blank line {line_number} in receipt file")
            try:
                data = json.loads(stripped, object_pairs_hook=_reject_duplicate_keys)
            except ValueError as exc:
                raise ValueError(f"malformed receipt at line {line_number}: {exc}") from exc
            if not isinstance(data, dict):
                raise ValueError(f"receipt at line {line_number} is not an object")
            try:
                receipts.append(Receipt.from_dict(data))
            except (ValueError, TypeError) as exc:
                raise ValueError(f"malformed receipt at line {line_number}: {exc}") from exc
    return receipts
