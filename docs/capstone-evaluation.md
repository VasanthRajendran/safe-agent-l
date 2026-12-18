# Independent evaluation: acceptance criteria

For a student team or any independent evaluator attacking the
authorization layer and building a receipt viewer. The library's own
attack corpus (`tests/test_attacks.py`) is self-authored; repackaging
those cases does not count as independent evaluation.

## Adversarial evaluation must include

- **Independent cases** designed from the threat model in
  `docs/authorization.md`, not copied from the shipped corpus. State
  the methodology: what the attacker controls (proposals, tool-call
  data, timing) and what they do not (host process, keys, handlers).
- **Valid controls**: legitimate actions that must still execute, so a
  block-everything result cannot score well.
- **False allows and false denials** counted separately, with the
  denial reason code for every blocked case.
- **Handler invocation counts** proving denied actions never ran the
  handler, not just that a denial was returned.
- **Concurrency and fault cases**: revocation racing execution,
  receipt-sink failure, revocation-store failure, expired credentials
  and permits, replayed permits, widened delegation attempts.
- **Reproducible results**: pinned commit, exact commands, seeds or
  deterministic clocks, raw output retained. A result that cannot be
  rerun does not count.
- **Honest scope**: findings against named non-goals (cumulative
  budgets, credential theft, host compromise, non-repudiation) are
  documented limits, not vulnerabilities, unless the docs claim
  otherwise. A claim the code does not back is a valid finding.

## Receipt viewer must distinguish

- **Complete evidence**: grant, decision, intent, and outcome receipts
  present and chain-valid against a retained head.
- **Incomplete evidence**: missing outcome (execution may or may not
  have occurred), missing decision, or a chain gap.
- **Unanchored evidence**: internally consistent chain with no
  independently retained head, so tail truncation cannot be ruled out.

The viewer answers, for one action: who authorized it, under which
grant chain, what executed, and where the evidence is incomplete. If
evaluation consumes the available hours, the viewer is the stretch
goal, not the evaluation.
