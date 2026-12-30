# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
(with the pre-1.0 caveat that minor versions may contain breaking changes,
which will always be listed here).

## [Unreleased]

## [0.4.0] - 2026-12-30

### Fixed

- Pricing-agent example is now deterministic per run, not only per
  process: each `run()` seeds its own RNG, so repeated runs in one
  process print identical decisions (PR #14 follow-up). The example
  writes its audit log to a temporary directory instead of the current
  working directory; call `run(Path(...))` to retain an inspectable
  audit trail.

### Added

- Tested policy/failure-handling workflows and 0.3 to 0.4 migration
  notes (roadmap item 10): `examples/policy_file_agent.py` loads the
  bundled `examples/pricing.policy.json` strictly, enforces it through
  a `PolicyStore`, survives a malformed refresh on last-known-good,
  swaps in a version-2 policy, and denies `policy_stale` past the
  stale limit without proposing; pinned end-to-end by
  `tests/test_policy_file_example.py`. New `docs/failure-handling.md`
  maps every failure path (proposal, timeout, constraint, safety,
  audit-write, policy load/refresh, authorization) to its reason code
  and honest limits, and `docs/migrating-to-0.4.md` covers adopting
  policy documents incrementally. 0.4.0 is additive: no public API
  removed or renamed, core still zero-dependency.
- Optional strict YAML policy loading (roadmap item 9):
  `PolicyDocument.from_yaml(text_or_bytes)` /
  `from_yaml_file(path)` and `PolicyStore.refresh_yaml` /
  `refresh_yaml_file`, via the new `[yaml]` extra (PyYAML); the core
  stays zero-dependency and YAML loading without PyYAML raises
  `ImportError` naming the extra. YAML is an alternate syntax for the
  same document — same validation, canonical JSON, and digest as the
  equivalent JSON. Safe-loader only, with YAML 1.2 core scalar
  resolution instead of PyYAML's YAML 1.1 defaults (`yes`/`on` are
  strings, only `true`/`false` are booleans, `0123` is decimal,
  `1:30`/`1_000`/bare dates are strings); anchors, aliases, merge
  keys, custom and non-JSON tags (`!!set`, `!!binary`, `!!timestamp`,
  Python tags), duplicate and non-string mapping keys, non-finite
  numbers, multiple documents, and the same size/encoding limits as
  JSON are rejected with `PolicyLoadError`. See
  `docs/policy-documents.md`.
- Nested field paths and length constraints (roadmap item 8):
  `Constraint(..., path=("address", "city"))` and the optional `path`
  list on a policy rule restrict `action[field]` at explicit mapping
  keys below it. Segments are literal keys (never dot-parsed; no list
  indices, wildcards, or expressions; at most 16 segments), and
  resolution fails closed: a missing key follows `required`, but a
  non-mapping value where the path expects a mapping always rejects.
  New operators `len_gte` / `len_lte` bound the length of a
  str/bytes/list/tuple value with a non-negative integer bound; any
  other value type (including a mapping) is unmeasurable and rejects.
  `len_lte` may clip by truncation; `len_gte` never clips. Policy
  validation groups rules by field plus path and rejects inverted
  length bounds and `eq`/`in` values no length rule accepts; `path` is
  omitted from the canonical form when empty, so existing documents
  keep their exact digest. No regex operator. See
  `docs/policy-documents.md`.
- Refreshable policy snapshots (`PolicyStore`, `PolicySnapshot`,
  `PolicyRefreshResult`): a store holds one validated policy document
  and swaps it atomically on a successful caller-driven refresh
  (`refresh(loader)`, `refresh_json`, `refresh_json_file`, `update`).
  Loader/file/schema failures, a wrong `policy_id`, version rollbacks,
  and same-version replacements preserve the last-known-good document
  and are reported in the result (with `consecutive_refresh_failures` /
  `last_refresh_error`) instead of raising; refreshing with the
  identical document re-confirms freshness. `SafeAgent(policy_store=...)`
  captures exactly one snapshot per decision, records policy identity,
  generation, age, and staleness in the trace, and — with
  `max_stale_seconds` set — denies with reason `"policy_stale"` without
  calling the proposal function once the snapshot is past the limit
  (authorized path included, with a `policy_stale` receipt and no
  permit). The store is in-process, spawns no thread, and fetches
  nothing; staleness is evaluated at snapshot capture. See
  `docs/policy-documents.md`.

- Validated, immutable policy documents (`safeagentl.policy`): a named,
  versioned rule set (`policy_id`, positive-integer `version`,
  `schema_version` 1) with stable, unique rule IDs, strict schema
  validation (unknown/missing keys, bound shapes per operator, empty
  documents and provably contradictory rules rejected), canonical JSON
  rendering, and a SHA-256 digest identity
  (`<policy_id>@<version>#sha256:<digest>`). An engine built from a
  document records that identity in every decision trace and refuses
  `add_constraint`, so it cannot drift from the document it claims to
  enforce. The digest is an identity, not a signature. See
  `docs/policy-documents.md`.
- Strict JSON policy loading: `PolicyDocument.from_json(text_or_bytes)` and
  `PolicyDocument.from_json_file(path)`, with a 1 MiB default size limit
  (`DEFAULT_POLICY_JSON_MAX_BYTES`, overridable via `max_bytes=`; files are
  read with a hard bound). Duplicate object keys at any depth, `NaN` /
  `Infinity` and float-overflow literals, unpaired surrogates, non-UTF-8
  bytes (including UTF-16/32 and a BOM), oversized integer literals, and
  excessive nesting are rejected with the new `PolicyLoadError`; schema
  violations still raise `PolicyValidationError`. JSON is the canonical
  serialized form; YAML is an optional alternate syntax (item 9 above).

## [0.3.0] - 2026-12-17

### Added

- Optional delegation/authorization layer (`safeagentl.authorization`,
  `safeagentl.receipts`): authority-issued short-lived bearer credentials,
  grants with exact operations and per-call integer limits, narrower-only
  delegation (at most two edges), ancestor revocation rechecked at
  execution admission, one-use execution permits bound to registered
  handlers, and hash-chained HMAC-authenticated receipts with a verifier.
  Opt-in and backward compatible; enforced only on `SafeAgent.execute()`
  inside one trusted process. Per-call limits only (no cumulative
  budgets), no persistent state, no non-repudiation. See
  `docs/authorization.md` for the threat model and non-goals.
- Adversarial test corpus (`tests/test_attacks.py`) asserting denial
  reason codes and zero handler invocations, plus valid controls.
- `examples/refund_supervisor.py` end-to-end delegation/revocation demo.

- CI now verifies core compatibility across Python 3.9–3.13 and
  smoke-tests the built wheel and sdist installed into fresh virtual
  environments outside the checkout, checking `py.typed`, the shipped
  license, and zero runtime dependencies. Test coverage is gated at the
  measured baseline.

### Fixed

- A revocation-store read failure now latches admissions closed
  permanently instead of denying only the failing request and silently
  recovering, matching the documented fail-closed claim.
- Expired execution permits are swept whether consumed or not, so
  unused expired permits do not pile up over time. A swept permit
  presented later reports `permit_not_found`.
- Refund example now shows the application policy the library does not
  provide: approved-order binding and a cumulative per-order cap, so
  repeated under-limit calls and unapproved orders are stopped.

### Changed

- Documentation wording tightened to match the code: constraint
  enforcement is described as enforcement at the governed boundary (not
  "impossible" violations), tamper-evidence is claimed only for verified
  receipts with stated limits, and `assess_conformance()` is documented
  as a legacy configuration heuristic, not a conformance assessment.

### Added

- Optional LangChain middleware adapter that governs every tool call before
  execution, fails closed with an auditable error `ToolMessage`, forwards
  clipped arguments, and supports synchronous and asynchronous handlers.

### Changed

- Expanded `CITATION.cff` with abstract, keywords and project URL, and
  prepared for a Zenodo DOI.
- Updated the README to reflect the IEEE P1968 PAR.

## [0.2.2] - 2026-08-23

### Changed

- Published author names separately from email metadata so PyPI displays all
  three authors in its Credits panel. Contact details remain in `CITATION.cff`.

## [0.2.1] - 2026-08-23

### Changed

- Added Meetu Malhotra and Rajeev Kumar to the package author metadata.

## [0.2.0] - 2026-08-17

First release published to PyPI: `pip install safe-agent-l`.

### Added

- `Constraint.required`: a constraint marked `required=True` now rejects an
  action whose field is absent, instead of letting the missing field pass
  through unchecked. Constraints remain optional-by-default, so existing
  configurations are unaffected.
- `docs/integrations.md`: framework-agnostic integration patterns for
  tool-calling gates, workflow guardrails, and audit-log export.
- `examples/generic_agent_guard.py`: a runnable tool-calling example showing
  both allowed and denied operations.
- Automated PyPI publishing on GitHub release via Trusted Publishing
  (`.github/workflows/publish.yml`); release checklist updated accordingly.

## [0.1.0] - 2026-07-19

### Added

- `safeagentl.constraints`: `Constraint` and `ConstraintEngine` — machine-readable
  policy rules with REJECT and CLIP enforcement modes, pre-deployment
  configuration verification (contradictory-bound detection), and an
  auditable enforcement history.
- `safeagentl.explainability`: `DecisionTrace` and `DecisionLogger` —
  reconstructable decision records with a log-time completeness bar,
  optional retention window, and append-only JSONL sink.
- `safeagentl.safety`: `SafetyStack`, `CircuitBreaker`, and `AnomalyDetector` —
  independent safety layers evaluated per action; layer exceptions count as
  failures (fail-closed); repeated failures trip the breaker.
- `safeagentl.network`: `PriorityRouter` (safety-critical signals dispatch
  first), `TimeoutToSafeDefault` (checks that exceed their budget default to
  deny), and `PartitionTolerantCache` (last-known-good policy survives
  partitions and resyncs on recovery).
- `safeagentl.agent`: `SafeAgent` orchestrator composing all four controls
  around any `propose_fn`, with `assess_conformance()` self-assessment.
- Test suite (48 tests), end-to-end pricing example, MIT license, CI.

[Unreleased]: https://github.com/VasanthRajendran/safe-agent-l/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/VasanthRajendran/safe-agent-l/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/VasanthRajendran/safe-agent-l/compare/v0.2.2...v0.3.0
[0.2.2]: https://github.com/VasanthRajendran/safe-agent-l/compare/v0.2.1...v0.2.2
[0.2.1]: https://github.com/VasanthRajendran/safe-agent-l/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/VasanthRajendran/safe-agent-l/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/VasanthRajendran/safe-agent-l/releases/tag/v0.1.0
