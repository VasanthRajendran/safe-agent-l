# Policy documents

A `PolicyDocument` is the declarative form of a `ConstraintEngine`
configuration: a named, versioned set of rules with stable rule IDs that can
be reviewed, diffed, and identified outside code. An engine built from a
document records the document's identity in every decision trace, so an
auditor can tell exactly which policy governed a decision.

```python
from safeagentl import PolicyDocument, SafeAgent

policy = PolicyDocument.from_dict({
    "policy_id": "pricing",
    "version": 3,
    "schema_version": 1,
    "description": "minimum advertised price",
    "rules": [
        {"rule_id": "price-floor", "field": "price", "op": "gte",
         "bound": 19.99, "reason": "MAP agreement", "required": True},
        {"rule_id": "tool-allowlist", "field": "tool", "op": "in",
         "bound": ["search", "quote"]},
    ],
})

agent = SafeAgent(agent_id="pricing-agent",
                  constraint_engine=policy.to_constraint_engine())
decision = agent.decide(state, propose_fn=my_agent_policy)
decision.trace.policy_identity
# "pricing@3#sha256:<digest of the canonical document>"
```

## Schema 1

| Key | Type | Meaning |
|---|---|---|
| `policy_id` | string | Policy name: letters, digits, `.`, `_`, `-`, max 128 chars |
| `version` | positive int | Author-incremented on every change |
| `schema_version` | int | Document format version; currently `1`, must be explicit in serialized form |
| `description` | string, optional | Human-readable purpose |
| `rules` | non-empty list | The rules, in enforcement order |

Each rule:

| Key | Type | Meaning |
|---|---|---|
| `rule_id` | string | Stable handle for the rule, unique within the document |
| `field` | string | Literal top-level action key the rule restricts |
| `path` | list of strings, optional | Explicit mapping keys below `field` for nested actions (below) |
| `op` | string | `gte`, `lte`, `gt`, `lt`, `eq`, `in`, `not_in`, `len_gte`, or `len_lte` |
| `bound` | JSON value | The bound; shape depends on `op` (below) |
| `mode` | `"reject"` (default) or `"clip"` | How a violation is handled; `clip` only for `gte`/`lte`/`len_lte` |
| `reason` | string, optional | Why the rule exists; carried into violation messages |
| `required` | bool, optional | Reject actions missing the field entirely |

Nested paths: `"field": "customer", "path": ["address", "city"]` restricts
`action["customer"]["address"]["city"]`. Segments are explicit, literal
mapping keys — a segment containing a dot is one key, not two — and there
is no list-index, wildcard, or expression syntax. Resolution fails
closed: a missing key along the path follows `required`, but a
non-mapping value where the path expects a mapping always rejects,
required or not, because compliance cannot be established through it.
`path` is omitted from the canonical form when empty, so documents
written before nested paths existed keep their exact digest.

Length operators: `len_gte` / `len_lte` bound the length of a string or
list value (in code, also `bytes`/`tuple`). Any other value type —
including a mapping, whose key count is not a length this library will
vouch for — is unmeasurable and rejects. `len_lte` may `clip` by
truncation; `len_gte` never clips, because padding a value up to a
minimum length would invent content the agent never proposed. There is
no regex operator.

Bound shapes: ordering operators (`gte`/`lte`/`gt`/`lt`) take a finite
number or a non-empty string; membership operators (`in`/`not_in`) take a
non-empty list without duplicates (a string bound is rejected, because it
would silently become a substring check); length operators
(`len_gte`/`len_lte`) take a non-negative integer; `eq` takes any JSON
value, including `null`. Bounds must be JSON values — no sets, custom objects, or
NaN/Infinity — because a document must render canonically byte-for-byte.

## Validation

`PolicyDocument.from_dict(...)` (and the constructor) reject, with a
`PolicyValidationError` naming the offending path (for example
`rules[2].bound`):

- unknown or missing keys, at document and rule level;
- malformed `policy_id`/`rule_id`, non-positive or non-integer `version`,
  unsupported `schema_version`;
- an empty rule list — an empty document would silently allow every
  action, so it is an error, not an allow-all policy;
- duplicate rule IDs;
- invalid operator/mode combinations, including strict operators with
  `clip`;
- provably contradictory rules on a field (rules are grouped by `field`
  plus `path`): inverted or strict-touching ordering bounds, mixed
  numeric/string ordering bounds, conflicting `eq` values,
  `eq`/`in`/`not_in` combinations no value can satisfy, inverted length
  bounds, and `eq`/`in` values no length rule on the same field accepts.

Validation is a configuration check, not a satisfiability solver; anything
it cannot prove empty is left to enforcement, which fails closed per
decision.

## Loading from JSON (strict)

JSON is the canonical serialized form. `PolicyDocument.from_json(text_or_bytes)`
and `PolicyDocument.from_json_file(path)` load it strictly — stricter than
Python's default `json.loads`, because a policy file is a reviewed artifact
and anything ambiguous in it should fail loudly instead of being
reinterpreted:

```python
policy = PolicyDocument.from_json_file("pricing.policy.json")
# or: PolicyDocument.from_json(Path("pricing.policy.json").read_bytes())
```

Rejected with `PolicyLoadError` (before schema validation, which still
raises `PolicyValidationError` exactly as `from_dict` does):

- input over the size limit — 1 MiB by default
  (`DEFAULT_POLICY_JSON_MAX_BYTES`); pass `max_bytes=` explicitly for a
  larger document. `from_json_file` reads at most `max_bytes + 1` bytes,
  so an oversized file is rejected without being loaded whole. For `str`
  input the limit applies to the UTF-8 encoding.
- non-UTF-8 bytes, including UTF-16/UTF-32 (which `json.loads` would
  silently auto-detect) and a UTF-8 byte-order mark;
- duplicate object keys at any nesting level, instead of silently keeping
  the last value (`{"version": 1, "version": 2}` is an error, not
  version 2);
- `NaN` / `Infinity` / `-Infinity` and numeric literals that overflow to
  infinity (`1e999`) — not JSON, and not renderable in canonical form;
- unpaired surrogates (`"\ud800"`), integer literals over 4300 digits, and
  nesting over 200 levels;
- ordinary JSON syntax errors, reported with line and column.

A missing or unreadable file raises the usual `OSError`. Loading never
fetches anything: no URLs, no includes, no environment substitution — the
bytes you hand it are the whole policy.

## Loading from YAML (optional, strict)

YAML is an alternate syntax for the same document, never a second
semantics: a YAML-loaded document validates, canonicalizes, and digests
exactly as the equivalent JSON document. It needs the optional extra
(the core stays zero-dependency):

```bash
pip install "safe-agent-l[yaml]"
```

```python
policy = PolicyDocument.from_yaml_file("pricing.policy.yaml")
# or: PolicyDocument.from_yaml(text_or_bytes)
```

```yaml
policy_id: pricing
version: 3
schema_version: 1
rules:
  - rule_id: price-floor
    field: price
    op: gte
    bound: 19.99
    required: true
```

Without PyYAML installed, `from_yaml` raises `ImportError` naming the
extra. With it, loading is stricter than `yaml.safe_load`, for the same
reason JSON loading is stricter than `json.loads`. Rejected with
`PolicyLoadError`:

- the same envelope as JSON: 1 MiB default size limit
  (`DEFAULT_POLICY_YAML_MAX_BYTES`, overridable via `max_bytes=`; files
  read with a hard bound), UTF-8 only, byte-order mark rejected;
- anything but plain scalars, sequences, and mappings: Python-object
  and custom tags never construct anything, and `!!set`, `!!binary`,
  `!!timestamp`, and every other tag are rejected (safe-loader only);
- anchors, aliases, and merge keys (`<<`): write each value out in
  full, so the reviewed text is the loaded document and alias
  expansion cannot inflate it;
- duplicate mapping keys at any depth and non-string mapping keys,
  instead of silently keeping the last value or producing a document
  JSON cannot render;
- non-finite numbers (`.inf`, `.nan`, float-overflow literals),
  unpaired surrogates, integer literals over 4300 digits, nesting over
  200 levels, and more than one document in a stream.

Scalar resolution follows the YAML 1.2 core schema, not PyYAML's YAML
1.1 defaults: `yes`/`on`/`off` are strings, only `true`/`false` are
booleans, `0123` is decimal 123 (not octal 83), and `1:30`, `1_000`,
and bare dates are strings. Explicit tags get the same grammar, so
`!!bool yes` is an error, not `True`. Schema violations still raise
`PolicyValidationError` exactly as `from_dict` does — for example
`version: yes` is the string `"yes"` and fails as a non-integer
version, loudly, instead of becoming a boolean.

## Canonical JSON and digest

`policy.canonical_json()` renders the document with sorted object keys and
no insignificant whitespace; rule order is preserved because clipping
applies in order, so reordering rules is a policy change.
`policy.digest` is `sha256:<hex>` over the UTF-8 encoding of that string,
and `policy.identity` is `<policy_id>@<version>#<digest>`. Two documents
are the same policy if and only if their digests match, and
`PolicyDocument.from_json(policy.canonical_json())` reproduces the
document exactly.

The digest is an identity, not a signature: anyone can recompute it, so it
detects accidental drift and names a policy exactly, but it does not prove
who authored the document. Authenticity needs signing or anchoring the
digest somewhere trusted, outside this library.

## Immutability and engine binding

Documents and rules are deeply immutable (bounds are deep-frozen; mutating
the mapping you built a document from cannot change it) and hashable.
`policy.to_constraint_engine()` returns an engine bound to the document:
its `policy_identity` is the document identity, and `add_constraint`
refuses to drift it away from the document. To change policy, build a new
document with a new version and a new engine.

`PolicyDocument.from_constraints(policy_id, version, constraints, rule_ids)`
converts in-code constraints; rule IDs are required explicitly, never
auto-generated, because an ID invented from position or content would
silently change meaning when rules are inserted or edited.

## Refreshable snapshots (`PolicyStore`)

`PolicyStore` holds one validated document and swaps it atomically when
a refresh succeeds, so a long-running agent can pick up new policy
without restarting — and keep enforcing the last-known-good policy when
refresh fails:

```python
from safeagentl import PolicyDocument, PolicyStore, SafeAgent

store = PolicyStore(
    PolicyDocument.from_json_file("pricing.policy.json"),
    max_stale_seconds=900,          # deny once policy is 15 min unconfirmed
)
agent = SafeAgent(agent_id="pricing-agent", policy_store=store)

# Caller-driven refresh, on whatever cadence/transport you already have:
result = store.refresh_json_file("pricing.policy.json")
if not result.success:
    log.warning("policy refresh failed, last-known-good active: %s", result.error)
# or: store.refresh(lambda: PolicyDocument.from_json(fetch_bytes()))
# or: store.refresh_yaml_file("pricing.policy.yaml")  # [yaml] extra
# or: store.update(document_built_elsewhere)
```

Semantics:

- **One snapshot per decision.** `decide()` captures exactly one
  snapshot at its start and enforces it for the whole decision. A
  refresh landing while the proposal function runs does not change the
  rules mid-decision; the next decision sees the new document. Traces
  record `policy_identity`, `policy_generation`, `policy_age_seconds`,
  `policy_stale`, and `policy_loaded_at` for the captured snapshot.
- **Last-known-good through failures.** A loader exception, a missing
  or malformed file, a schema-invalid document, a document for a
  different `policy_id`, a version rollback, or a same-version document
  with different content is a failed refresh: the active document is
  untouched, `consecutive_refresh_failures` / `last_refresh_error`
  record what happened, and the returned `PolicyRefreshResult` reports
  `success=False` instead of raising into your refresh loop. A
  deliberate rollback or same-version replacement needs
  `allow_rollback=True`; a different `policy_id` is rejected even then
  (that is a different policy, not a new version — build a new store).
- **Re-confirmation resets freshness.** Refreshing with the identical
  document succeeds without a swap and resets the age clock: the
  source has just confirmed this exact policy is current.
- **Stale limit.** With `max_stale_seconds` set, a snapshot captured
  past the limit (age measured on a monotonic clock; age exactly equal
  to the limit is not stale) makes `decide()` deny with reason
  `"policy_stale"` without calling the proposal function — on the
  authorized path too, with a `policy_stale` decision receipt and no
  permit. Without a limit, snapshots are never stale and freshness is
  recorded only. The limit is a deployment trade-off: too short denies
  during brief outages, too long enforces superseded rules during a
  partition.
- The store starts from an already-validated document; there is no
  empty state that would silently allow everything. It spawns no
  thread and fetches nothing — refresh timing and transport are the
  caller's. Concurrent refreshes are serialized and snapshot capture
  never waits on a slow loader. `SafeAgent` rejects combining
  `policy_store` with `constraint_engine` or the older caller-managed
  `policy_cache`: exactly one source governs a decision.

## Limits

- JSON is the canonical serialized form; YAML (optional `[yaml]` extra)
  is an alternate syntax for the same document with the same digest.
  There is no YAML *writing*: canonical JSON is what gets digested,
  diffed, and recorded in traces. YAML anchors, aliases, and merge
  keys are rejected rather than expanded, so a policy that needs a
  repeated value spells it out each time.
- Nested paths traverse mappings only: no list indices, wildcards, or
  expressions, and a path is at most 16 segments below `field`. Rules on
  different paths are enforced as separate groups in registration order;
  there are no cross-field rules.
- `version` ordering is the author's convention. `PolicyStore` compares
  versions only to reject rollbacks and same-version replacements; it
  cannot tell whether a newer version is *correct*, and the digest is
  an identity, not a signature, so refresh-source authenticity is the
  caller's responsibility.
- Staleness is evaluated when the decision captures its snapshot. A
  proposal step that runs past the stale limit does not retroactively
  stale the decision, and on the authorized path a permit issued under
  a fresh snapshot is not rechecked against policy freshness at
  `execute()` time (revocation and grant limits are). Keep permit
  lifetimes and the stale limit consistent with that.
- The store is in-process state. A restart starts from whatever initial
  document the caller loads; nothing here persists or distributes
  policy.
