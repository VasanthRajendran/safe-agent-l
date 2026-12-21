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
| `op` | string | `gte`, `lte`, `gt`, `lt`, `eq`, `in`, or `not_in` |
| `bound` | JSON value | The bound; shape depends on `op` (below) |
| `mode` | `"reject"` (default) or `"clip"` | How a violation is handled; `clip` only for `gte`/`lte` |
| `reason` | string, optional | Why the rule exists; carried into violation messages |
| `required` | bool, optional | Reject actions missing the field entirely |

Bound shapes: ordering operators (`gte`/`lte`/`gt`/`lt`) take a finite
number or a non-empty string; membership operators (`in`/`not_in`) take a
non-empty list without duplicates (a string bound is rejected, because it
would silently become a substring check); `eq` takes any JSON value,
including `null`. Bounds must be JSON values — no sets, custom objects, or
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
- provably contradictory rules on a field: inverted or strict-touching
  ordering bounds, mixed numeric/string ordering bounds, conflicting
  `eq` values, and `eq`/`in`/`not_in` combinations no value can satisfy.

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

## Limits

- JSON is the only serialized form loaded. YAML policy loading is not
  included; convert YAML to JSON with a trusted tool first if needed, and
  review the JSON that actually gets loaded.
- In schema 1, `field` is a literal top-level action key. Nested field
  paths are not interpreted.
- `version` ordering is the author's convention; nothing here fetches,
  refreshes, or compares policy versions at decision time.
