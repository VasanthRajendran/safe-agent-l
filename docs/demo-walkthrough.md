# Demo walkthrough: one denial, one receipt check

A plain-language script for explaining this library live, in about five
minutes, using `examples/refund_supervisor.py`. Run it first:

```bash
git clone https://github.com/VasanthRajendran/safe-agent-l.git
cd safe-agent-l
pip install .
python examples/refund_supervisor.py
```

Use a checkout: installing from a URL does not ship `examples/`.

## The one-sentence version

"It is a small in-process gate: before an agent's action runs, it checks
who authorized it and whether that authority is still valid, and it
writes a signed receipt of what was decided and what executed."

## Setup in the example

Three principals: `ops-lead` (human), `supervisor-agent`, and
`refund-worker`. Ops-lead issues a root grant: supervisor may issue
refunds up to 50,000 cents per call for one hour. Supervisor delegates
narrower to the worker: 10,000 cents per call, 15 minutes. Delegation
can only narrow, never widen, at most two edges.

## Walk one denial (revocation at execution)

1. The worker proposes a 5,000-cent refund. `decide()` checks the
   credential, the grant chain, and the per-call limit, and returns an
   allowed decision with a one-use permit. Nothing has executed yet.
2. `execute(permit_id)` rechecks everything at admission, consumes the
   permit, writes an execution-intent receipt, runs the registered
   handler, and writes an outcome receipt.
3. A second decision is approved and a permit issued. Then ops-lead
   revokes the root grant. When the worker tries to execute that
   already-issued permit, admission rechecks the ancestor chain, finds
   the root revoked, and denies with `ancestor_revoked`. The handler
   never runs. That is the point: approval at decision time is not
   enough; authority must still be valid at execution time.

Other denials in the same run: a 90,000-cent proposal is denied
`limit_exceeded` before any permit exists; the worker trying to
delegate a 99,000-cent grant is denied `scope_escalation_limits`; a
repeat refund and an unapproved order pass the grant's per-call limit
and are stopped by application policy in the handler (approved-order
table plus cumulative cap), which the library deliberately does not
provide.

## Walk one receipt check

Every issued grant, successful delegation, decision, execution intent,
outcome, dispatch denial, and revocation appends a receipt. Rejected
delegation attempts raise to the caller and are not receipted: sequence number, previous receipt's
hash, payload, and an HMAC with the receipt key. `verify_receipts()`
recomputes the chain and the HMACs and reports how many records
checked and whether the chain is valid. If someone edits a record
without the key, verification fails. Honest limits: whoever holds the
receipt key can rewrite the chain, and cutting off the tail is only
detected against an independently retained head, which is why the
example passes `expected_head`.

## Limits to say out loud before anyone asks

Per-call limits only, so repeated calls accumulate unless the
application keeps a cumulative ledger, as the example shows. Bearer
credentials: stolen means impersonation until expiry. In-process only:
code that calls the handler directly bypasses everything. Restart
invalidates all authority. No production adopter yet; the attack
corpus is self-authored. This is a scoped prototype, not a governance
platform and not legal compliance.
