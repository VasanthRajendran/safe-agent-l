# API reference

The core public API is the set of names exported from the top-level
`safeagentl` package. Optional framework adapters have their own documented
module imports. Docstrings in the source are the authoritative reference;
this page is the map.

## `safeagentl.agent`

### `SafeAgent(agent_id, constraint_engine=None, logger=None, safety_stack=None, policy_cache=None, timeout_guard=None, authorization=None, policy_store=None)`

Composes the four controls around one decision. Passing an
`authorization.Authority` enables the optional delegation/authorization
layer (see [authorization.md](authorization.md)).

- `decide(input_state: dict, propose_fn: Callable[[dict], dict], *, credential=None, grant_id=None) -> Decision`
  — run the full pipeline for one action. `propose_fn` is your agent.
  With authorization configured, the credential and grant chain are
  checked before `propose_fn` runs, the grant is checked again before
  constraint clipping, and an allowed decision carries a one-use
  `permit_id`. Without authorization, `credential`/`grant_id` must not
  be passed.
- `execute(permit_id: str, *, credential=None) -> ExecutionResult` —
  admit and run a previously permitted action through its registered
  handler. Revocation and grant limits are rechecked at admission;
  the permit is consumed once. Returns `status` (`returned` / `raised`
  / `denied`), `reason` on denial, the handler `value`, and the outcome
  `receipt`. Only available when authorization is configured. This is
  the only path the authorization layer enforces; calling a handler
  directly bypasses it.
- With `policy_store` (a `PolicyStore`, below), each `decide()` captures
  exactly one policy snapshot at its start and enforces it for the whole
  decision; a snapshot past the store's stale limit denies with reason
  `"policy_stale"` without calling `propose_fn` (authorized path
  included, with a `policy_stale` receipt and no permit). Combining
  `policy_store` with `constraint_engine` or `policy_cache` raises
  `ValueError`. The `constraint_engine` property then reports the active
  snapshot's engine and cannot be assigned.
- `assess_conformance() -> ConformanceLevel` — legacy development-time
  heuristic over which controls are configured (`none` / `minimum` /
  `recommended` / `exemplary`). It is not a conformance assessment
  against any standard.

### `Decision`

| Field | Type | Meaning |
|---|---|---|
| `allowed` | `bool` | whether the governed action may execute |
| `action` | `dict` | the governed action (post-clipping); execute this, never the raw proposal |
| `trace` | `DecisionTrace \| None` | the audit record for this decision |
| `reason` | `str` | `""` when allowed; otherwise a denial code such as `"constraint_violation"`, `"safety_control_triggered"`, `"timeout_to_safe_default"`, `"policy_stale"`, `"proposal_failed:<type>"`, or an `AuthzReason` value on the authorization path |
| `permit_id` | `str \| None` | authorization path only: one-use handle for `execute()` |
| `authorization_receipt` | `Receipt \| None` | authorization path only: the decision receipt |

## `safeagentl.constraints`

### `Constraint(field, op, bound, mode=EnforcementMode.REJECT, reason="", required=False, path=())`

One machine-readable rule on one action field. Operators: `gte`, `lte`,
`gt`, `lt`, `eq`, `in`, `not_in`, `len_gte`, `len_lte` (length of a
str/bytes/list/tuple value; bound is a non-negative int).
`EnforcementMode.CLIP` is only valid for `gte`, `lte`, and `len_lte`
(truncation); anything else raises `InvalidConstraintError` at
construction. `path` names explicit mapping keys below `field` for
nested actions (literal keys, no indices or wildcards; a non-mapping
where the path expects a mapping always rejects). When `required=True`,
the constraint rejects the action if the field (or a key along `path`) is
absent entirely; otherwise, missing fields are ignored for backward
compatibility.

### `ConstraintEngine(constraints=None)`

- `add_constraint(constraint)` — register another rule.
- `enforce(action: dict) -> EnforcementResult` — apply every registered
  rule; unregistered fields pass through untouched.
- `verify_configuration() -> list[str]` — pre-deployment check for
  contradictory bounds; empty list means no problems found.
- `history: list[EnforcementResult]` — every enforcement call, for audit.

### `EnforcementResult`

`action` (post-enforcement), `original_action`, `applied_constraints`,
`violations`, `allowed`.

`ConstraintEngine(constraints=None, policy_document=None)` — pass a
`PolicyDocument` instead of constraints to bind the engine to it: the
engine's `policy_identity` is then the document identity and
`add_constraint` refuses to drift it from the document. Passing both
raises `ValueError`. `policy_document` and `constraints` properties expose
the binding and a snapshot of the registered rules.

## `safeagentl.policy`

Validated, immutable policy documents; full guide in
[policy-documents.md](policy-documents.md).

### `PolicyDocument(policy_id, version, rules, schema_version=1, description="")`

A named, versioned rule set. `rules` is a non-empty sequence of
`PolicyRule` objects or rule mappings; rule IDs must be unique, and
provably contradictory rules are rejected at construction.

- `PolicyDocument.from_dict(data)` — build from a parsed mapping, rejecting
  unknown/missing keys; `schema_version` must be explicit.
- `PolicyDocument.from_json(data, max_bytes=DEFAULT_POLICY_JSON_MAX_BYTES)`
  / `PolicyDocument.from_json_file(path, max_bytes=...)` — strict JSON
  loading from text/UTF-8 bytes or a file: size limit (1 MiB default),
  duplicate-key, non-finite-number, unpaired-surrogate, and non-UTF-8
  rejection, raising `PolicyLoadError` for load failures and
  `PolicyValidationError` for schema violations.
- `PolicyDocument.from_yaml(data, max_bytes=DEFAULT_POLICY_YAML_MAX_BYTES)`
  / `PolicyDocument.from_yaml_file(path, max_bytes=...)` — strict YAML
  loading (optional `[yaml]` extra; `ImportError` naming the extra
  without PyYAML): safe-loader only, YAML 1.2 core scalar resolution,
  anchors/aliases/merge keys, custom and non-JSON tags, duplicate and
  non-string keys, and non-finite numbers rejected with
  `PolicyLoadError`. Same document, canonical JSON, and digest as the
  equivalent JSON.
- `PolicyDocument.from_constraints(policy_id, version, constraints, rule_ids)`
  — convert in-code constraints; rule IDs are required, never generated.
- `to_dict()` / `canonical_json()` — JSON-compatible dict (deep copy) and
  the canonical rendering (sorted keys, rule order preserved).
- `digest` (`sha256:<hex>`) and `identity`
  (`<policy_id>@<version>#sha256:<hex>`); the digest is an identity, not a
  signature.
- `rule_ids`, `get_rule(rule_id)`, `constraints()`,
  `to_constraint_engine()` — an engine bound to this document.

### `PolicyStore(initial, max_stale_seconds=None, monotonic_clock=time.monotonic, wall_clock=time.time)`

Holds the active policy document and refreshes it fail-closed; full
guide in [policy-documents.md](policy-documents.md). Starts from an
already-validated document (no empty allow-all state), spawns no
thread, and fetches nothing.

- `snapshot() -> PolicySnapshot` — capture the active document and its
  freshness atomically: `document`, `engine`, `generation`,
  `loaded_at`, `age_seconds` (monotonic, at capture), `stale` (only
  with `max_stale_seconds` set and age past it), `identity`.
- `refresh(loader, allow_rollback=False) -> PolicyRefreshResult` — run
  `loader()` and apply its document. Loader exceptions, a wrong
  `policy_id`, a version rollback, or a same-version document with
  different content preserve the last-known-good document and return
  `success=False` with `error` set, instead of raising. The identical
  document re-confirms freshness without a swap. A newer version swaps
  atomically (`changed=True`, generation increments).
- `update(document, allow_rollback=False)`,
  `refresh_json(data, max_bytes=...)`,
  `refresh_json_file(path, max_bytes=...)`,
  `refresh_yaml(data, max_bytes=...)`,
  `refresh_yaml_file(path, max_bytes=...)` — the same refresh rules for
  a document built elsewhere or strict JSON/YAML sources; file/parse/
  schema failures (and a missing `[yaml]` extra) are failed refreshes,
  not exceptions.
- `current_document`, `policy_id`, `generation`,
  `consecutive_refresh_failures`, `last_refresh_error`,
  `last_refresh_attempt_at`, `last_successful_refresh_at`,
  `max_stale_seconds` — operator-facing state.

`PolicyRefreshResult` fields: `success`, `changed`, `snapshot` (the
active policy after the attempt), `error`.

### `PolicyRule(rule_id, field, op, bound, mode=EnforcementMode.REJECT, reason="", required=False)`

One immutable rule with a stable `rule_id`. `bound` must be a JSON value
with the shape its operator requires and is deep-frozen at construction.
`from_dict(data)`, `to_dict()`, `to_constraint()`, and `canonical_json()`
mirror the document methods.

## `safeagentl.explainability`

### `DecisionTrace(agent_id, input_state, applied_constraints, output, reasoning=[], …)`

One reconstructable decision record. `decision_id` and `timestamp` are
auto-generated. `completeness_score() -> float` reports the fraction of
required fields present; `to_dict()` serializes for export. Decisions
governed by a `PolicyStore` snapshot also carry `policy_identity`,
`policy_generation`, `policy_age_seconds`, `policy_stale`, and
`policy_loaded_at`; with a fixed constraint engine the freshness fields
are `None`.

### `DecisionLogger(retention_seconds=None, min_completeness=1.0, sink_path=None)`

- `log(trace) -> DecisionTrace` — raises `TraceIncompleteError` if the
  trace is below the completeness bar; otherwise stores it, appends to the
  JSONL sink if configured, and evicts expired traces.
- `reconstruct(decision_id) -> DecisionTrace` — retrieve one trace;
  `KeyError` if unknown.
- `all_traces() -> list[DecisionTrace]`, `len(logger)`.

The `sink_path` file is append-only and never truncated by retention
eviction (eviction only affects the in-memory index).

## `safeagentl.safety`

### `SafetyStack(layers=None, breaker=None)`

- A layer is any `Callable[[dict], bool]`; `True` means safe.
- `check(action) -> SafetyCheckResult` — evaluates every layer; any
  `False` or raised exception is a failure (fail-closed). Failures feed the
  breaker; an open breaker denies everything with
  `failed_layers=["circuit_breaker_open"]`.
- `add_layer(layer)`.

### `CircuitBreaker(failure_threshold=3, reset_timeout=30.0)`

`record_failure()` / `record_success()` / `allow()`; `state` is
`CLOSED`, `OPEN`, or `HALF_OPEN` (reset window elapsed, next success
re-closes).

### `AnomalyDetector(window_size=20, z_threshold=3.0, min_samples=5)`

Rolling z-score baseline. `is_anomalous(value) -> bool`;
`as_layer(field_name)` adapts it into a safety layer that ignores actions
without that field.

## `safeagentl.network`

### `TimeoutToSafeDefault(timeout, safe_default=False, max_workers=4)`

`run(fn, *args, **kwargs) -> (result, timed_out)` — executes `fn` in a
worker thread; on timeout returns `safe_default` with `timed_out=True`.
Usable as a context manager; call `shutdown()` when done.

Note: the timed-out callable is not forcibly killed (Python threads cannot
be); the *decision* fails closed while the orphaned call finishes in the
background. Don't give `propose_fn` irreversible side effects.

### `PartitionTolerantCache(ttl_seconds=300.0)`

`sync(fetch_fn) -> bool` refreshes from the source of truth; on exception
returns `False` and leaves the cached value untouched. `get() -> (value,
is_stale)` always answers, even mid-partition. `is_stale` property.

### `PriorityRouter` / `Priority`

`submit(message, priority)` and `dispatch_next()` / `drain()`. Priorities:
`CRITICAL` > `HIGH` > `ROUTINE`; FIFO within a level.

## `safeagentl.authorization` and `safeagentl.receipts`

Optional delegation/authorization layer, included in 0.3.0. Full threat model and limits in
[authorization.md](authorization.md).

- `Authority(keys, root_issuers, operations, receipt_sink, revocations=None, clock=None)`
  — issues credentials and grants, checks them, admits executions.
  Trusted host code only; never expose its admin methods as agent tools.
- `register_principal(Principal(id, kind))`, `issue_credential(principal_id, ttl_seconds=300)`
  — bearer credentials; a stolen credential impersonates until expiry.
- `issue_root(credential, GrantSpec(subject, operations, limits, expires_at))`
  and `delegate(credential, parent_id, spec)` — delegation is
  narrower-only (operations subset, limits and expiry never widen), at
  most two edges. Limits are per call, not cumulative.
- `revoke(credential, grant_id, reason="")` — effective immediately,
  cascades to descendants, rechecked at execution admission. A
  revocation-store or receipt failure latches admissions closed.
- `Operation(name, param_types, handler)` — exact parameter schema and
  the registered handler a permit may invoke.
- `SigningKeys.generate()` — separate credential and receipt keys;
  identical keys are rejected.
- `JsonlReceiptSink(path)` / `InMemoryReceiptSink()` — receipt storage;
  the JSONL sink fsyncs each append.
- `read_receipts(path)`, `verify_receipts(records, receipt_key, expected_head=None)`
  — verify the hash chain and HMACs; tail truncation is only detected
  against an independently retained `expected_head`, and a receipt-key
  holder can rewrite the chain.
- `ExecutionResult` — `status`, `permit_id`, `reason`, `value`, `receipt`.
- `AuthzDenied` carries an `AuthzReason` code; `AuditWriteError` signals
  a receipt could not be recorded (execution may already have occurred
  for outcome receipts).

## `safeagentl.integrations.langchain`

Install with `pip install "safe-agent-l[langchain]"` on Python 3.10 or later,
then import `SafeAgentMiddleware` from this module.

### `SafeAgentMiddleware(gate, state_mapper=None, denial_formatter=None, tool_name_field="tool")`

LangChain agent middleware that governs each client-side tool call immediately
before execution. It maps the call to `{"tool": tool_name, **arguments}`, runs
the configured `SafeAgent`, forwards post-enforcement arguments to approved
tools, and returns an error `ToolMessage` without invoking denied tools. Both
`wrap_tool_call` and `awrap_tool_call` are implemented.

`state_mapper` controls which LangChain state is recorded in the decision
trace. `denial_formatter` controls the model-visible denial text. The default
`tool` field is reserved; choose a different `tool_name_field` if a tool already
has an argument with that name.

## Exceptions

| Exception | Raised by | When |
|---|---|---|
| `InvalidConstraintError` | `Constraint` | malformed rule at construction |
| `PolicyValidationError` | `PolicyDocument`, `PolicyRule` | malformed or contradictory policy document; `path` locates the value |
| `PolicyLoadError` | `PolicyDocument.from_json`, `from_json_file`, `from_yaml`, `from_yaml_file` | strict JSON/YAML load failure: oversized, non-UTF-8, duplicate keys, non-finite numbers, syntax errors; YAML anchors/aliases/merge keys and non-JSON tags |
| `TraceIncompleteError` | `DecisionLogger.log` | trace below the completeness bar |
| `ValueError` | `CircuitBreaker`, `AnomalyDetector`, `TimeoutToSafeDefault` | invalid configuration parameters |
