# Migrating from 0.3 to 0.4

0.4.0 is additive: no public API was removed or renamed, the core is
still zero-dependency on Python 3.9+, and existing 0.3 code —
in-code `Constraint` lists, `SafeAgent.decide`, the optional
authorization layer, the LangChain adapter — runs unchanged. What is
new is a declarative policy layer, and adopting it is opt-in, one
agent at a time.

## What you can adopt, in order of effort

1. **Nothing.** Upgrade and keep enforcing in-code constraints. The
   only visible change is the pricing example's determinism fix.
2. **Name your existing constraints.** Convert them once with
   `PolicyDocument.from_constraints(policy_id, version, constraints,
   rule_ids)` — rule IDs are explicit, never auto-generated — and
   build the engine from the document. Every trace then records the
   policy identity (`pricing@1#sha256:<digest>`), and the engine
   refuses `add_constraint` so it cannot drift from the document.
3. **Move policy to a reviewed file.** Write the document as JSON
   (canonical) or YAML (`pip install "safe-agent-l[yaml]"`; same
   document, same digest) and load it with
   `PolicyDocument.from_json_file(...)`. Loading is strict:
   duplicate keys, non-finite numbers, oversized/non-UTF-8 input, and
   YAML anchors/aliases/tags are errors, not reinterpretations. See
   [policy-documents.md](policy-documents.md) and the runnable
   [`examples/policy_file_agent.py`](../examples/policy_file_agent.py).
4. **Refresh without restarting.** Hold the document in a
   `PolicyStore`, pass `policy_store=` to `SafeAgent` (instead of
   `constraint_engine=` / `policy_cache=`; exactly one source governs
   a decision), and refresh caller-driven via `refresh_json_file` or
   your own loader. Failed refreshes preserve last-known-good and are
   reported, not raised; set `max_stale_seconds` so a silent source
   eventually denies with `policy_stale` instead of enforcing ageing
   rules forever. See [failure-handling.md](failure-handling.md).

## New constraint surface

- Nested actions: `Constraint(..., path=("address", "city"))` and the
  optional rule `path` list restrict explicit mapping keys below
  `field`. No dot-parsing, list indices, or wildcards; a non-mapping
  value where the path expects a mapping always rejects.
- Length bounds: `len_gte` / `len_lte` over str/bytes/list/tuple
  values; anything else (including a mapping) is unmeasurable and
  rejects. `len_lte` may clip by truncation; `len_gte` never clips.
  There is no regex operator.
- Documents written before nested paths keep their exact digest:
  `path` is omitted from the canonical form when empty.

## Behavior notes worth knowing

- A document-bound engine is immutable by design. To change policy,
  publish a new document version; `PolicyStore` rejects rollbacks and
  same-version replacements unless you pass `allow_rollback=True`,
  and rejects a different `policy_id` even then.
- The policy digest is an identity, not a signature. It names exactly
  which rules governed a decision; it does not prove authorship.
  Refresh-source authenticity remains yours.
- Traces from a `PolicyStore` agent additionally record
  `policy_generation`, `policy_age_seconds`, `policy_stale`, and
  `policy_loaded_at`. Consumers parsing trace JSON should tolerate
  the new fields (they are `null` for fixed-engine decisions).
