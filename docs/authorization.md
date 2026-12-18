# Delegation and authorization (optional)

The authorization layer answers three questions the constraint pipeline
cannot: *who* is asking, *what were they granted*, and *is that grant still
valid at the moment of execution*. It is opt-in. Without an `Authority`
configured, `SafeAgent` behaves exactly as before, and passing
`credential=`/`grant_id=` raises instead of silently falling back.

Runnable end-to-end example: [`examples/refund_supervisor.py`](../examples/refund_supervisor.py).

## Threat model

One trusted host process. The authority holds the signing keys, grant
state, registered handlers, and receipt storage. The adversary controls
proposals and tool-call data, for example through prompt injection.
Arbitrary Python execution inside the host can bypass this library
entirely. Enforcement applies only to execution through
`SafeAgent.execute()` with a registered handler.

## What ships

- **Credentials.** Authority-issued bearer credentials, HMAC-authenticated,
  five minutes by default (maximum one hour). Identity comes only from a
  verified credential, never from `agent_id`, input state, or action
  fields. A stolen credential impersonates its principal until expiry.
  Credentials give no request freshness, device binding, or
  non-repudiation. Keep them outside model context and tool arguments.
- **Grants.** Exact operation names (no wildcards) and per-call integer
  limits (integer minor units; floats are rejected). Root grants are
  issued only by configured root issuers. Delegation requires the parent
  subject's credential, at most two edges, and can never widen operations,
  raise or drop a limit, or extend expiry.
- **Revocation.** By the grant's issuer, its subject, or any configured
  root issuer (for any grant). Permanent, checked against every ancestor at decision
  time and again at execution admission. Store errors deny. Revocation
  committed before admission blocks execution; a handler already admitted
  is not cancelled.
- **Permits.** An allowed decision carries a one-use permit bound to the
  approved action snapshot, the principal, and a handler registered at
  configuration time. Editing the returned `Decision` cannot change what
  executes. Permits expire within 30 seconds.
- **Receipts.** Grant issuance/delegation/revocation, decisions, execution
  intent, dispatch denials, and outcomes are recorded in a hash-chained,
  HMAC-authenticated receipt log. The JSONL sink fsyncs before
  acknowledging an append. `verify_receipts` checks hashes, MACs,
  sequence, and decision → intent → outcome links, and reports intents
  without outcomes as incomplete rather than inventing a result.

Receipt claim, exactly: modification, reordering, insertion, and
mid-chain deletion are detected by anyone who does not hold the receipt
key. Tail truncation is detected only against an independently retained
expected head (`authority.receipts.head`). Anyone holding the receipt key
can rewrite the chain. Legacy `DecisionLogger` traces are unsigned and are
not tamper-evident.

Audit and store failure behavior: if the trace, decision receipt, or
intent receipt cannot be written, the handler is never invoked and
authorization latches closed. A revocation-store read or write failure
also latches admissions closed permanently, until a new `Authority` is
constructed; one brief store outage therefore takes the gate down until
restart, by design, because revocation state was unverifiable. Denials
are still recorded as receipts while receipt storage itself is healthy,
with reason `revocation_unavailable`. If the outcome receipt fails after the handler ran,
`AuditWriteError` is raised with `execution_may_have_occurred=True`, the
permit stays consumed, and there is no automatic retry. Exactly-once
external side effects are not claimed.

## What does not ship

- Cumulative budgets or call caps. Limits are per call only, so repeated
  authorized calls can accumulate unlimited total cost. Do not describe
  per-call limits as a spending budget.
- Persistent state or recovery. A fresh authority invalidates all prior
  credentials, grants, and permits; restart is fail-closed by design.
- Distributed or cross-process authorization, OAuth/OIDC, public-key
  signatures, non-repudiation, key rotation.
- Wildcard scopes, policy languages, currency conversion.
- Prompt-injection detection. Scope limits the blast radius of an injected
  call carrying a valid credential; nothing here detects injection.
- Authorization through the LangChain middleware, which refuses an
  authorization-enabled gate. Use `decide()`/`execute()` directly.
- Cancellation of a running handler, asynchronous execution.

## Attack corpus

`tests/test_attacks.py` contains self-authored adversarial cases across
scope escalation, expiry, revocation, wrong identity, injected tool calls,
and pre-dispatch audit failure. Each case asserts the denial reason code
and zero handler invocations; valid controls must execute exactly once.
This is regression coverage of the threat model above, not an independent
security evaluation.
