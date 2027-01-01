# Failure handling: what fails closed, and how

safe-agent-l is a scoped, in-process enforcement prototype, not a
production governance platform. Within that scope its rule is simple:
**a failure never produces an allowed action.** This page is the map of
every failure path, what the caller observes, and what is recorded.
The runnable version is
[`examples/policy_file_agent.py`](../examples/policy_file_agent.py);
the semantics below are pinned by the test suite.

## Decision failures (`SafeAgent.decide`)

Every outcome below returns a `Decision` with `allowed=False` and a
complete trace, except the audit-write failure, which raises instead
(see below). Execute only `decision.action` when `decision.allowed`.

| Failure | `decision.reason` | Proposal called? | Notes |
|---|---|---|---|
| Policy snapshot past `max_stale_seconds` | `policy_stale` | No | Last-known-good governs only inside the stale limit. On the authorized path this also writes a `policy_stale` receipt and issues no permit. |
| Proposal exceeds the timeout budget | `timeout_to_safe_default` | Started, abandoned | The timeout guards the wait, not the work: a timed-out proposal may still be running in its thread. Its result is discarded. |
| Proposal raises | `proposal_failed` | Yes | The exception type and message are recorded in the trace reasoning; the exception does not propagate. On the authorized path the reason is `proposal_failed:<type>`. |
| Proposal returns a non-mapping | `invalid_proposal` | Yes | Actions must be dictionaries. |
| Constraint violation (incl. missing `required` field, blocked nested path, unmeasurable length) | `constraint_violation` | Yes | `decision.action` is the enforcement result, never an executable action when denied. Clipping only ever moves a value toward the bound; the final candidate is revalidated against every rule. |
| Safety layer returns false or raises | `safety_control_triggered` | Yes | Layer exceptions count as failures. Repeated failures trip the circuit breaker, which then denies until its reset timeout. |

## Audit failures

- **Decision traces:** if the configured audit sink cannot be written,
  `TraceWriteError` propagates out of `decide()` instead of returning
  a decision. An allowed decision is never returned without its audit
  record. Treat this as "stop and fix the sink", not as a denial to
  retry blindly: the proposal already ran, but no action was released.
- **Authorization receipts:** a receipt-sink failure raises
  `AuditWriteError` and latches admissions closed. A revocation-store
  read failure likewise latches closed permanently rather than
  recovering silently. Restarting the process is the recovery path;
  restart also invalidates outstanding authority (credentials, grants,
  and permits are in-process state).
- Legacy decision traces are unsigned. Receipts are hash-chained and
  HMAC-authenticated, but a holder of the receipt key can rewrite the
  chain, and tail truncation is detectable only against an
  independently retained head.

## Policy loading and refresh failures

- **First load:** `PolicyDocument.from_json_file` / `from_yaml_file`
  raise `PolicyLoadError` for strict-load failures (duplicate keys,
  non-finite numbers, oversized or non-UTF-8 input, YAML
  anchors/aliases/tags), `PolicyValidationError` for schema violations
  and contradictory rules, `OSError` for a missing/unreadable file, and
  `ImportError` naming the `[yaml]` extra when PyYAML is absent. There
  is no empty or allow-all fallback policy: if the first load fails,
  you have no store and must not start the agent.
- **Refresh:** `PolicyStore.refresh*` / `update` never raise for a
  loader, file, schema, wrong-`policy_id`, rollback, or same-version
  failure. They return `PolicyRefreshResult(success=False, ...)` with
  the error, preserve the last-known-good document, and increment
  `consecutive_refresh_failures` / set `last_refresh_error`. Alert on
  those counters; a refresh loop that ignores them is enforcing
  ageing policy silently until the stale limit (if set) starts
  denying. Refreshing with the identical document re-confirms
  freshness and resets the age clock.
- **Staleness is evaluated at snapshot capture.** A proposal that runs
  past the stale limit does not retroactively stale its decision, and
  a permit issued under a fresh snapshot is not rechecked for policy
  freshness at `execute()` time (revocation and grant limits are).
  Keep permit lifetimes and the stale limit consistent with that.

## Authorization failures

Denials on the authorized path carry an `AuthzReason` and write a
decision receipt; no permit is issued, and denied operations never
reach their handler. Honest limits, stated plainly:

- Enforcement is **in-process** on `execute()` only. Code that calls
  tools directly bypasses it; place enforcement at a boundary the
  agent cannot route around.
- Grant limits are **per call**, not cumulative budgets. Repeated
  under-limit calls accumulate; cumulative caps are application policy
  (see `examples/refund_supervisor.py`).
- Credentials are **bearer** credentials: a stolen credential
  impersonates until it expires. Keep lifetimes short.
- **Restart invalidates authority.** Nothing persists; a restarted
  process starts with no grants, permits, or revocation state.
- The attack corpus in `tests/test_attacks.py` is **self-authored**:
  it proves consistency with the stated threat model, not security
  against an independent adversary.

## Operator checklist

1. Set `max_stale_seconds` and alert on `consecutive_refresh_failures`
   before the stale limit starts denying traffic.
2. Treat `TraceWriteError` / `AuditWriteError` as page-worthy: the
   agent is correctly refusing to act unaudited.
3. Log `decision.reason` and `decision.trace.policy_identity` on every
   denial; together they say which rule set denied and why.
4. Never execute a raw proposal, a denied `decision.action`, or an
   action from a decision whose audit write failed.
