"""Optional delegation and authorization layer, enforced on execute().

Threat model, stated plainly: one trusted host process. The authority holds
the signing keys, grant state, registered handlers, and receipt storage.
The adversary controls proposals and tool-call data (for example through
prompt injection). Arbitrary Python execution inside the host can bypass
this library entirely; nothing here prevents that.

What this provides, when configured and when execution goes through
:meth:`safeagentl.agent.SafeAgent.execute`:

* authority-issued, short-lived bearer credentials (HMAC-authenticated);
  identity comes only from a verified credential, never from ``agent_id``,
  input state, or action fields;
* grants with exact operation names and per-call integer limits, delegable
  at most two edges, never widening operations, limits, or expiry;
* revocation checked against every ancestor at decision and at execution
  admission, failing closed on store errors;
* one-use execution permits bound to the approved action snapshot and a
  handler registered at configuration time;
* hash-chained, HMAC-authenticated receipts (see
  :mod:`safeagentl.receipts` for the exact, qualified claim).

What it does not provide: cumulative budgets (per-call limits only, so
repeated calls can accumulate unlimited total cost), credential-theft or
prompt-injection detection, non-repudiation, distributed or cross-process
authorization, state recovery after restart (a fresh authority invalidates
all prior credentials, grants, and permits), cancellation of a running
handler, or exactly-once external side effects.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from types import MappingProxyType
from typing import Any, Callable, Dict, FrozenSet, List, Mapping, Optional, Protocol, Tuple

from .receipts import AuditWriteError, Receipt, ReceiptLog, ReceiptSink, canonical_bytes, digest_of

MAX_DEPTH = 2
_CREDENTIAL_PREFIX = b"SAFE-AGENT-L/credential/v1\0"
_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_MAX_LIMIT = 2**63 - 1


class AuthzReason(str, Enum):
    MISSING_CREDENTIAL = "missing_credential"
    INVALID_CREDENTIAL = "invalid_credential"
    EXPIRED_CREDENTIAL = "expired_credential"
    UNKNOWN_PRINCIPAL = "unknown_principal"
    UNKNOWN_GRANT = "unknown_grant"
    WRONG_IDENTITY = "wrong_identity"
    EXPIRED_GRANT = "expired_grant"
    REVOKED = "revoked"
    ANCESTOR_REVOKED = "ancestor_revoked"
    REVOCATION_UNAVAILABLE = "revocation_unavailable"
    OPERATION_NOT_GRANTED = "operation_not_granted"
    UNKNOWN_OPERATION = "unknown_operation"
    INVALID_ACTION = "invalid_action"
    INVALID_PARAMS = "invalid_params"
    LIMIT_EXCEEDED = "limit_exceeded"
    SCOPE_ESCALATION_OPERATIONS = "scope_escalation_operations"
    SCOPE_ESCALATION_LIMITS = "scope_escalation_limits"
    SCOPE_ESCALATION_EXPIRY = "scope_escalation_expiry"
    DELEGATION_TOO_DEEP = "delegation_too_deep"
    UNAUTHORIZED_REVOKE = "unauthorized_revoke"
    UNAUTHORIZED_ISSUER = "unauthorized_issuer"
    PERMIT_NOT_FOUND = "permit_not_found"
    PERMIT_EXPIRED = "permit_expired"
    PERMIT_USED = "permit_used"
    AUDIT_UNAVAILABLE = "audit_unavailable"
    ACTION_CHANGED = "action_changed"
    POLICY_STALE = "policy_stale"


class AuthorizationError(Exception):
    """Base class for authorization configuration and denial errors."""


class AuthorizationConfigurationError(AuthorizationError):
    """Authorization arguments were supplied to an unconfigured agent."""


class AuthzDenied(AuthorizationError):
    def __init__(self, reason: AuthzReason) -> None:
        super().__init__(reason.value)
        self.reason = reason


def _check_id(value: str, name: str) -> str:
    if not isinstance(value, str) or not _ID_RE.match(value):
        raise ValueError(f"{name} must match [A-Za-z0-9._:-]{{1,128}}")
    return value


@dataclass(frozen=True)
class Principal:
    principal_id: str
    kind: str  # descriptive metadata only: "human", "service", or "agent"

    def __post_init__(self) -> None:
        _check_id(self.principal_id, "principal_id")
        if self.kind not in ("human", "service", "agent"):
            raise ValueError("kind must be 'human', 'service', or 'agent'")


@dataclass(frozen=True)
class Credential:
    """Short-lived bearer credential. Stolen credentials impersonate until expiry."""

    authority_id: str
    credential_id: str
    principal_id: str
    issued_at: int
    expires_at: int
    mac: str = field(repr=False)


@dataclass(frozen=True)
class GrantSpec:
    subject: str
    operations: FrozenSet[str]
    limits: Mapping[str, int]
    expires_at: int

    def __post_init__(self) -> None:
        _check_id(self.subject, "subject")
        operations = frozenset(self.operations)
        if not operations or len(operations) > 64:
            raise ValueError("operations must be a non-empty set of at most 64 names")
        for operation in operations:
            _check_id(operation, "operation")
        limits = dict(self.limits)
        for name, value in limits.items():
            _check_id(name, "limit name")
            if type(value) is not int or value < 0 or value > _MAX_LIMIT:
                raise ValueError(f"limit {name} must be an integer in [0, 2**63)")
        if type(self.expires_at) is not int:
            raise ValueError("expires_at must be integer unix seconds")
        object.__setattr__(self, "operations", operations)
        object.__setattr__(self, "limits", MappingProxyType(limits))


@dataclass(frozen=True)
class Grant:
    grant_id: str
    issuer: str
    subject: str
    operations: FrozenSet[str]
    limits: Mapping[str, int]
    issued_at: int
    expires_at: int
    parent_id: Optional[str]
    depth: int

    def snapshot(self) -> Dict[str, Any]:
        return {
            "grant_id": self.grant_id,
            "issuer": self.issuer,
            "subject": self.subject,
            "operations": sorted(self.operations),
            "limits": dict(self.limits),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "parent_id": self.parent_id,
            "depth": self.depth,
        }


@dataclass(frozen=True)
class Operation:
    """A registered operation: exact name, flat typed params, trusted handler."""

    name: str
    param_types: Tuple[Tuple[str, type], ...]
    handler: Callable[[Dict[str, Any]], Any]

    def __post_init__(self) -> None:
        _check_id(self.name, "operation name")
        seen = set()
        for param_name, param_type in self.param_types:
            _check_id(param_name, "param name")
            if param_name in seen:
                raise ValueError(f"duplicate param: {param_name}")
            seen.add(param_name)
            if param_type not in (str, int, bool):
                raise ValueError("param types must be str, int, or bool")


@dataclass(frozen=True)
class AuthzResult:
    allowed: bool
    reason: Optional[AuthzReason]
    caller: Optional[str]
    grant_chain: Tuple[str, ...]


@dataclass(frozen=True)
class ExecutionResult:
    status: str  # "denied", "returned", or "raised"
    permit_id: str
    reason: Optional[str]
    value: Any = None
    receipt: Optional[Receipt] = None


@dataclass(frozen=True)
class SigningKeys:
    credential_key: bytes = field(repr=False)
    receipt_key: bytes = field(repr=False)

    def __post_init__(self) -> None:
        if len(self.credential_key) < 32 or len(self.receipt_key) < 32:
            raise ValueError("signing keys must be at least 32 bytes each")
        if self.credential_key == self.receipt_key:
            raise ValueError("credential and receipt keys must be independent")

    @classmethod
    def generate(cls) -> "SigningKeys":
        return cls(credential_key=secrets.token_bytes(32), receipt_key=secrets.token_bytes(32))


class RevocationStore(Protocol):
    def is_revoked(self, grant_id: str) -> bool:
        ...

    def revoke(self, grant_id: str) -> None:
        ...


class MemoryRevocationStore:
    """In-memory revocations. Restart invalidates all authority anyway."""

    def __init__(self) -> None:
        self._revoked: set = set()

    def is_revoked(self, grant_id: str) -> bool:
        return grant_id in self._revoked

    def revoke(self, grant_id: str) -> None:
        self._revoked.add(grant_id)


@dataclass
class _Permit:
    permit_id: str
    principal_id: str
    grant_id: str
    operation: str
    params: Dict[str, Any]
    action_digest: str
    decision_seq: int
    expires_at: int
    consumed: bool = False


class Authority:
    """Issues credentials and grants, checks them, and admits executions."""

    def __init__(
        self,
        *,
        keys: SigningKeys,
        root_issuers: FrozenSet[str],
        operations: Tuple[Operation, ...],
        receipt_sink: ReceiptSink,
        revocations: Optional[RevocationStore] = None,
        clock: Optional[Callable[[], int]] = None,
    ) -> None:
        self.authority_id = secrets.token_hex(16)
        self._keys = keys
        self._root_issuers = frozenset(root_issuers)
        self._operations: Dict[str, Operation] = {}
        for operation in operations:
            if operation.name in self._operations:
                raise ValueError(f"duplicate operation: {operation.name}")
            self._operations[operation.name] = operation
        self._clock = clock if clock is not None else (lambda: int(time.time()))
        self.receipts = ReceiptLog(receipt_sink, keys.receipt_key, self.authority_id, self._clock)
        self._revocations = revocations if revocations is not None else MemoryRevocationStore()
        self._principals: Dict[str, Principal] = {}
        self._grants: Dict[str, Grant] = {}
        self._permits: Dict[str, _Permit] = {}
        self._revoke_receipts: Dict[str, Receipt] = {}
        self._locally_revoked: set = set()
        self._closed = False
        self._closed_reason = AuthzReason.AUDIT_UNAVAILABLE
        self._lock = threading.RLock()

    # -- administration (trusted host code only, never agent tools) --

    def register_principal(self, principal: Principal) -> None:
        with self._lock:
            if principal.principal_id in self._principals:
                raise ValueError(f"duplicate principal: {principal.principal_id}")
            self._principals[principal.principal_id] = principal

    def issue_credential(self, principal_id: str, *, ttl_seconds: int = 300) -> Credential:
        """Trusted admin method. Credentials are bearer tokens; keep them
        outside model context and tool arguments."""
        with self._lock:
            if principal_id not in self._principals:
                raise AuthzDenied(AuthzReason.UNKNOWN_PRINCIPAL)
            if type(ttl_seconds) is not int or ttl_seconds < 1 or ttl_seconds > 3600:
                raise ValueError("ttl_seconds must be an integer in [1, 3600]")
            now = int(self._clock())
            credential = Credential(
                authority_id=self.authority_id,
                credential_id=secrets.token_hex(16),
                principal_id=principal_id,
                issued_at=now,
                expires_at=now + ttl_seconds,
                mac="",
            )
            mac = self._credential_mac(credential)
            return Credential(
                authority_id=credential.authority_id,
                credential_id=credential.credential_id,
                principal_id=credential.principal_id,
                issued_at=credential.issued_at,
                expires_at=credential.expires_at,
                mac=mac,
            )

    # -- grant lifecycle --

    def issue_root(self, credential: Optional[Credential], spec: GrantSpec) -> Grant:
        with self._lock:
            self._require_open()
            caller = self._authenticate(credential)
            if caller not in self._root_issuers:
                raise AuthzDenied(AuthzReason.UNAUTHORIZED_ISSUER)
            self._require_subject(spec.subject)
            self._validate_spec(spec)
            now = int(self._clock())
            if spec.expires_at <= now:
                raise AuthzDenied(AuthzReason.SCOPE_ESCALATION_EXPIRY)
            grant = self._new_grant(issuer=caller, spec=spec, parent=None, now=now)
            self.receipts.append("GRANT_ISSUED", {"grant": grant.snapshot(), "actor": caller})
            self._grants[grant.grant_id] = grant
            return grant

    def delegate(self, credential: Optional[Credential], parent_id: str, spec: GrantSpec) -> Grant:
        with self._lock:
            self._require_open()
            caller = self._authenticate(credential)
            parent = self._grants.get(parent_id)
            if parent is None:
                raise AuthzDenied(AuthzReason.UNKNOWN_GRANT)
            if caller != parent.subject:
                raise AuthzDenied(AuthzReason.WRONG_IDENTITY)
            self._require_subject(spec.subject)
            self._validate_spec(spec)
            chain_reason = self._chain_reason(parent)
            if chain_reason is not None:
                raise AuthzDenied(chain_reason)
            now = int(self._clock())
            reason = self._attenuation_reason(parent, spec, now)
            if reason is not None:
                raise AuthzDenied(reason)
            grant = self._new_grant(issuer=caller, spec=spec, parent=parent, now=now)
            self.receipts.append(
                "GRANT_DELEGATED",
                {"grant": grant.snapshot(), "parent_id": parent.grant_id, "actor": caller},
            )
            self._grants[grant.grant_id] = grant
            return grant

    def revoke(self, credential: Optional[Credential], grant_id: str, *, reason: str = "") -> Receipt:
        if not isinstance(reason, str):
            raise ValueError("reason must be a string")
        with self._lock:
            caller = self._authenticate(credential)
            grant = self._grants.get(grant_id)
            if grant is None:
                raise AuthzDenied(AuthzReason.UNKNOWN_GRANT)
            if caller not in (grant.issuer, grant.subject) and caller not in self._root_issuers:
                raise AuthzDenied(AuthzReason.UNAUTHORIZED_REVOKE)
            existing = self._revoke_receipts.get(grant_id)
            if existing is not None:
                return existing
            # Revocation is effective before it is acknowledged. If the
            # store or receipt write fails the revocation stands locally,
            # admissions latch closed, and the error propagates.
            self._locally_revoked.add(grant_id)
            try:
                self._revocations.revoke(grant_id)
            except Exception as exc:
                self._latch_closed(AuthzReason.REVOCATION_UNAVAILABLE)
                raise AuthzDenied(AuthzReason.REVOCATION_UNAVAILABLE) from exc
            try:
                receipt = self.receipts.append(
                    "GRANT_REVOKED", {"grant_id": grant_id, "actor": caller, "reason": reason}
                )
            except AuditWriteError:
                self._latch_closed(AuthzReason.AUDIT_UNAVAILABLE)
                raise
            self._revoke_receipts[grant_id] = receipt
            return receipt

    # -- checks used by SafeAgent --

    def operation(self, name: str) -> Optional[Operation]:
        return self._operations.get(name)

    def _precheck(self, credential: Optional[Credential], grant_id: Optional[str]) -> AuthzResult:
        """Authenticate caller and grant chain before the proposer runs."""
        with self._lock:
            if self._closed or self.receipts.closed:
                closed_reason = self._closed_reason if self._closed else AuthzReason.AUDIT_UNAVAILABLE
                return AuthzResult(False, closed_reason, None, ())
            try:
                caller = self._authenticate(credential)
            except AuthzDenied as denied:
                return AuthzResult(False, denied.reason, None, ())
            grant = self._grants.get(grant_id) if grant_id else None
            if grant is None:
                return AuthzResult(False, AuthzReason.UNKNOWN_GRANT, caller, ())
            if grant.subject != caller:
                return AuthzResult(False, AuthzReason.WRONG_IDENTITY, caller, self._chain_ids(grant))
            reason = self._chain_reason(grant)
            if reason is not None:
                return AuthzResult(False, reason, caller, self._chain_ids(grant))
            return AuthzResult(True, None, caller, self._chain_ids(grant))

    def _check_action(
        self, grant_id: str, operation_name: str, params: Mapping[str, Any]
    ) -> Optional[AuthzReason]:
        """Validate operation, param schema, and per-call limits. None = ok."""
        with self._lock:
            grant = self._grants.get(grant_id)
            if grant is None:
                return AuthzReason.UNKNOWN_GRANT
            reason = self._chain_reason(grant)
            if reason is not None:
                return reason
            operation = self._operations.get(operation_name)
            if operation is None:
                return AuthzReason.UNKNOWN_OPERATION
            if operation_name not in grant.operations:
                return AuthzReason.OPERATION_NOT_GRANTED
            return _params_reason(operation, params, grant.limits)

    def _record_decision(
        self,
        *,
        allowed: bool,
        reason: Optional[str],
        caller: Optional[str],
        grant_chain: Tuple[str, ...],
        operation_name: Optional[str],
        params: Optional[Mapping[str, Any]],
        permit_id: Optional[str],
    ) -> Receipt:
        safe_params: Optional[Dict[str, Any]] = None
        if params is not None:
            try:
                canonical_bytes(dict(params))
                safe_params = dict(params)
            except (TypeError, ValueError):
                # Hostile proposal data (floats, exotic types) must not break
                # the denial record; store field names and types only.
                safe_params = {"_invalid_param_types": {str(k): type(v).__name__ for k, v in params.items()}}
        payload: Dict[str, Any] = {
            "allowed": allowed,
            "reason": reason,
            "caller": caller,
            "grant_chain": list(grant_chain),
            "operation": operation_name,
            "params": safe_params,
            "permit_id": permit_id,
        }
        try:
            return self.receipts.append("DECISION", payload)
        except AuditWriteError:
            with self._lock:
                self._latch_closed(AuthzReason.AUDIT_UNAVAILABLE)
            raise

    def _new_permit_id(self) -> str:
        return secrets.token_hex(16)

    def _issue_permit(
        self,
        *,
        permit_id: str,
        principal_id: str,
        grant_id: str,
        operation_name: str,
        params: Mapping[str, Any],
        decision_seq: int,
    ) -> str:
        with self._lock:
            grant = self._grants[grant_id]
            now = int(self._clock())
            # Sweep every expired permit, consumed or not, so unused
            # expired permits do not pile up over time. A swept permit
            # later presented to execute() reports permit_not_found.
            expired = [pid for pid, item in self._permits.items() if now >= item.expires_at]
            for pid in expired:
                del self._permits[pid]
            if permit_id in self._permits:
                raise ValueError("duplicate permit_id")
            action = {"operation": operation_name, "params": dict(params)}
            self._permits[permit_id] = _Permit(
                permit_id=permit_id,
                principal_id=principal_id,
                grant_id=grant_id,
                operation=operation_name,
                params=dict(params),
                action_digest=digest_of(action),
                decision_seq=decision_seq,
                expires_at=min(grant.expires_at, int(self._clock()) + 30),
            )
            return permit_id

    def execute_permit(self, permit_id: str, credential: Optional[Credential]) -> ExecutionResult:
        with self._lock:
            denial = self._admission_denial(permit_id, credential)
            if denial is not None:
                if denial is AuthzReason.PERMIT_EXPIRED:
                    self._permits.pop(permit_id, None)
                self._record_dispatch_denied(permit_id, denial)
                return ExecutionResult("denied", permit_id, denial.value)
            permit = self._permits[permit_id]
            permit.consumed = True
            try:
                self.receipts.append(
                    "EXECUTION_INTENT",
                    {
                        "permit_id": permit_id,
                        "decision_seq": permit.decision_seq,
                        "principal": permit.principal_id,
                        "grant_id": permit.grant_id,
                        "operation": permit.operation,
                        "action_digest": permit.action_digest,
                    },
                )
            except AuditWriteError:
                self._latch_closed(AuthzReason.AUDIT_UNAVAILABLE)
                raise
            operation = self._operations[permit.operation]
            params = dict(permit.params)
        # Lock released before the handler runs: revocation can proceed
        # during execution but does not cancel a running handler.
        try:
            value = operation.handler(params)
        except Exception as exc:
            receipt = self._record_outcome(permit_id, "raised", type(exc).__name__)
            return ExecutionResult("raised", permit_id, type(exc).__name__, None, receipt)
        receipt = self._record_outcome(permit_id, "returned", None)
        return ExecutionResult("returned", permit_id, None, value, receipt)

    # -- internals --

    def _record_dispatch_denied(self, permit_id: str, reason: AuthzReason) -> None:
        if self.receipts.closed:
            return  # receipt storage itself failed; no record can be written
        try:
            self.receipts.append("DISPATCH_DENIED", {"permit_id": permit_id, "reason": reason.value})
        except AuditWriteError:
            self._latch_closed(AuthzReason.AUDIT_UNAVAILABLE)
            raise

    def _record_outcome(self, permit_id: str, outcome: str, error_type: Optional[str]) -> Receipt:
        try:
            return self.receipts.append(
                "EXECUTION_OUTCOME",
                {"permit_id": permit_id, "outcome": outcome, "error_type": error_type},
            )
        except AuditWriteError as exc:
            with self._lock:
                self._latch_closed(AuthzReason.AUDIT_UNAVAILABLE)
            raise AuditWriteError(
                "outcome receipt could not be recorded; execution may already have occurred",
                execution_may_have_occurred=True,
                permit_id=permit_id,
            ) from exc

    def _admission_denial(self, permit_id: str, credential: Optional[Credential]) -> Optional[AuthzReason]:
        if self._closed or self.receipts.closed:
            return self._closed_reason if self._closed else AuthzReason.AUDIT_UNAVAILABLE
        try:
            caller = self._authenticate(credential)
        except AuthzDenied as denied:
            return denied.reason
        permit = self._permits.get(permit_id)
        if permit is None:
            return AuthzReason.PERMIT_NOT_FOUND
        if caller != permit.principal_id:
            return AuthzReason.WRONG_IDENTITY
        if permit.consumed:
            return AuthzReason.PERMIT_USED
        if int(self._clock()) >= permit.expires_at:
            return AuthzReason.PERMIT_EXPIRED
        grant = self._grants.get(permit.grant_id)
        if grant is None:  # pragma: no cover - permits reference registered grants
            return AuthzReason.UNKNOWN_GRANT
        if permit.principal_id != grant.subject:
            return AuthzReason.WRONG_IDENTITY
        reason = self._chain_reason(grant)
        if reason is not None:
            return reason
        return self._check_action(permit.grant_id, permit.operation, permit.params)

    def _latch_closed(self, reason: AuthzReason) -> None:
        if not self._closed:
            self._closed_reason = reason
        self._closed = True

    def _require_open(self) -> None:
        if self._closed or self.receipts.closed:
            raise AuthzDenied(self._closed_reason if self._closed else AuthzReason.AUDIT_UNAVAILABLE)

    def _validate_spec(self, spec: GrantSpec) -> None:
        for name in spec.operations:
            if name not in self._operations:
                raise ValueError(f"unregistered operation in grant: {name}")
        for limit_name in spec.limits:
            if not any(
                dict(self._operations[op].param_types).get(limit_name) is int
                for op in spec.operations
            ):
                raise ValueError(
                    f"limit {limit_name} does not name an int parameter of any granted operation"
                )

    def close_on_audit_failure(self) -> None:
        with self._lock:
            self._latch_closed(AuthzReason.AUDIT_UNAVAILABLE)

    def _attenuation_reason(self, parent: Grant, spec: GrantSpec, now: int) -> Optional[AuthzReason]:
        if parent.depth + 1 > MAX_DEPTH:
            return AuthzReason.DELEGATION_TOO_DEEP
        if not spec.operations <= parent.operations:
            return AuthzReason.SCOPE_ESCALATION_OPERATIONS
        for name, parent_limit in parent.limits.items():
            # A limit only has to be retained when a delegated operation
            # actually declares that integer parameter. Delegating a
            # lookup-only subset must not require carrying a refund limit.
            applies = any(
                dict(self._operations[op].param_types).get(name) is int
                for op in spec.operations
            )
            if not applies:
                continue
            child_limit = spec.limits.get(name)
            if child_limit is None or child_limit > parent_limit:
                return AuthzReason.SCOPE_ESCALATION_LIMITS
        if spec.expires_at <= now or spec.expires_at > parent.expires_at:
            return AuthzReason.SCOPE_ESCALATION_EXPIRY
        return None

    def _require_subject(self, subject: str) -> None:
        if subject not in self._principals:
            raise AuthzDenied(AuthzReason.UNKNOWN_PRINCIPAL)

    def _new_grant(self, *, issuer: str, spec: GrantSpec, parent: Optional[Grant], now: int) -> Grant:
        return Grant(
            grant_id="g_" + secrets.token_hex(12),
            issuer=issuer,
            subject=spec.subject,
            operations=spec.operations,
            limits=spec.limits,
            issued_at=now,
            expires_at=spec.expires_at,
            parent_id=parent.grant_id if parent else None,
            depth=(parent.depth + 1) if parent else 0,
        )

    def _credential_mac(self, credential: Credential) -> str:
        body = {
            "authority_id": credential.authority_id,
            "credential_id": credential.credential_id,
            "principal_id": credential.principal_id,
            "issued_at": credential.issued_at,
            "expires_at": credential.expires_at,
        }
        return hmac.new(
            self._keys.credential_key, _CREDENTIAL_PREFIX + canonical_bytes(body), hashlib.sha256
        ).hexdigest()

    def _authenticate(self, credential: Optional[Credential]) -> str:
        if credential is None:
            raise AuthzDenied(AuthzReason.MISSING_CREDENTIAL)
        if (
            not isinstance(credential.authority_id, str)
            or not isinstance(credential.credential_id, str)
            or not isinstance(credential.principal_id, str)
            or type(credential.issued_at) is not int
            or type(credential.expires_at) is not int
            or not isinstance(credential.mac, str)
            or not credential.mac.isascii()
        ):
            raise AuthzDenied(AuthzReason.INVALID_CREDENTIAL)
        if credential.authority_id != self.authority_id:
            raise AuthzDenied(AuthzReason.INVALID_CREDENTIAL)
        if not hmac.compare_digest(self._credential_mac(credential), credential.mac):
            raise AuthzDenied(AuthzReason.INVALID_CREDENTIAL)
        if credential.principal_id not in self._principals:
            raise AuthzDenied(AuthzReason.UNKNOWN_PRINCIPAL)
        now = int(self._clock())
        if now < credential.issued_at or now >= credential.expires_at:
            raise AuthzDenied(AuthzReason.EXPIRED_CREDENTIAL)
        return credential.principal_id

    def _chain(self, grant: Grant) -> List[Grant]:
        chain = [grant]
        seen = {grant.grant_id}
        current = grant
        while current.parent_id is not None:
            parent = self._grants.get(current.parent_id)
            if parent is None or parent.grant_id in seen:  # pragma: no cover - internal state only
                break
            chain.append(parent)
            seen.add(parent.grant_id)
            current = parent
        chain.reverse()
        return chain

    def _chain_ids(self, grant: Grant) -> Tuple[str, ...]:
        return tuple(item.grant_id for item in self._chain(grant))

    def _chain_reason(self, grant: Grant) -> Optional[AuthzReason]:
        now = int(self._clock())
        for item in self._chain(grant):
            if now < item.issued_at or now >= item.expires_at:
                return AuthzReason.EXPIRED_GRANT
            if item.grant_id in self._locally_revoked:
                return AuthzReason.REVOKED if item.grant_id == grant.grant_id else AuthzReason.ANCESTOR_REVOKED
            try:
                revoked = self._revocations.is_revoked(item.grant_id)
            except Exception:
                # A revocation store that cannot be read means revocation
                # state is unknown. Latch admissions closed permanently:
                # recovering silently would admit actions whose revocation
                # status was never verified.
                self._latch_closed(AuthzReason.REVOCATION_UNAVAILABLE)
                return AuthzReason.REVOCATION_UNAVAILABLE
            if revoked:
                return AuthzReason.REVOKED if item.grant_id == grant.grant_id else AuthzReason.ANCESTOR_REVOKED
        return None


def _params_reason(
    operation: Operation, params: Mapping[str, Any], limits: Mapping[str, int]
) -> Optional[AuthzReason]:
    declared = dict(operation.param_types)
    if set(params.keys()) != set(declared.keys()):
        return AuthzReason.INVALID_PARAMS
    for name, param_type in declared.items():
        if type(params[name]) is not param_type:
            return AuthzReason.INVALID_PARAMS
    for name, limit in limits.items():
        if declared.get(name) is not int:
            # Limits are integer ceilings; they apply only where the
            # operation declares that parameter as int. This must match
            # delegation attenuation exactly, or a child could perform an
            # action its parent cannot (mixed-type parameter names).
            continue
        if name not in params:
            return AuthzReason.INVALID_PARAMS
        value = params[name]
        if type(value) is not int or value < 0:
            return AuthzReason.INVALID_PARAMS
        if value > limit:
            return AuthzReason.LIMIT_EXCEEDED
    return None
