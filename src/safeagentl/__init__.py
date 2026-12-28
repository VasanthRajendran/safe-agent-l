"""safe-agent-l: runtime enforcement between an agent's decision and action.

Modules:

* :mod:`safeagentl.constraints`     — constraint enforcement at the governed boundary
* :mod:`safeagentl.policy`          — validated, immutable policy documents,
  strict JSON loading, optional strict YAML loading,
  refreshable policy snapshots
* :mod:`safeagentl.explainability`  — unsigned decision traces
* :mod:`safeagentl.safety`          — independent safety layers and circuit breaker
* :mod:`safeagentl.network`         — timeout-to-deny and last-known-good policy
* :mod:`safeagentl.authorization`   — optional credentials, bounded delegation,
  revocation, and one-use execution permits (one trusted process)
* :mod:`safeagentl.receipts`        — hash-chained, HMAC-authenticated receipts

:class:`safeagentl.agent.SafeAgent` composes these into a decision pipeline.
Authorization is opt-in and enforced only on the ``execute()`` path.
"""

from .agent import ConformanceLevel, Decision, SafeAgent
from .authorization import (
    Authority,
    AuthorizationConfigurationError,
    AuthorizationError,
    AuthzDenied,
    AuthzReason,
    AuthzResult,
    Credential,
    ExecutionResult,
    Grant,
    GrantSpec,
    MemoryRevocationStore,
    Operation,
    Principal,
    SigningKeys,
)
from .constraints import (
    Constraint,
    ConstraintEngine,
    EnforcementMode,
    EnforcementResult,
    InvalidConstraintError,
)
from .explainability import DecisionLogger, DecisionTrace, TraceIncompleteError, TraceWriteError
from .network import PartitionTolerantCache, Priority, PriorityRouter, TimeoutToSafeDefault
from .policy import (
    DEFAULT_POLICY_JSON_MAX_BYTES,
    DEFAULT_POLICY_YAML_MAX_BYTES,
    POLICY_SCHEMA_VERSION,
    PolicyDocument,
    PolicyLoadError,
    PolicyRefreshResult,
    PolicyRule,
    PolicySnapshot,
    PolicyStore,
    PolicyValidationError,
)
from .receipts import (
    AuditWriteError,
    InMemoryReceiptSink,
    JsonlReceiptSink,
    Receipt,
    VerificationResult,
    read_receipts,
    verify_receipts,
)
from .safety import AnomalyDetector, CircuitBreaker, CircuitState, SafetyCheckResult, SafetyStack

__version__ = "0.3.0"

__all__ = [
    "SafeAgent",
    "Decision",
    "ConformanceLevel",
    "Constraint",
    "ConstraintEngine",
    "EnforcementMode",
    "EnforcementResult",
    "InvalidConstraintError",
    "POLICY_SCHEMA_VERSION",
    "DEFAULT_POLICY_JSON_MAX_BYTES",
    "DEFAULT_POLICY_YAML_MAX_BYTES",
    "PolicyDocument",
    "PolicyRule",
    "PolicyValidationError",
    "PolicyLoadError",
    "PolicyStore",
    "PolicySnapshot",
    "PolicyRefreshResult",
    "DecisionLogger",
    "DecisionTrace",
    "TraceIncompleteError",
    "TraceWriteError",
    "AnomalyDetector",
    "CircuitBreaker",
    "CircuitState",
    "SafetyStack",
    "SafetyCheckResult",
    "PriorityRouter",
    "Priority",
    "TimeoutToSafeDefault",
    "PartitionTolerantCache",
    "Authority",
    "AuthorizationConfigurationError",
    "AuthorizationError",
    "AuthzDenied",
    "AuthzReason",
    "AuthzResult",
    "Credential",
    "ExecutionResult",
    "Grant",
    "GrantSpec",
    "MemoryRevocationStore",
    "Operation",
    "Principal",
    "SigningKeys",
    "AuditWriteError",
    "InMemoryReceiptSink",
    "JsonlReceiptSink",
    "Receipt",
    "VerificationResult",
    "read_receipts",
    "verify_receipts",
    "__version__",
]
