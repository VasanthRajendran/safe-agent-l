"""Smoke-test an *installed* safe-agent-l distribution, outside the checkout.

CI installs the built wheel (and separately the sdist) into a fresh virtual
environment, then runs this script from a directory outside the repository
checkout. It verifies that what users actually install works, rather than
what happens to be importable from the source tree:

* the imported package does not come from the checkout,
* ``py.typed`` shipped inside the installed package,
* the distribution metadata declares zero unconditional runtime dependencies
  (every ``Requires-Dist`` entry, if any, is gated behind an extra),
* the installed version matches ``safeagentl.__version__``,
* a governed decision can be allowed and denied end to end, with an audit
  trace recorded for each outcome.

Usage:
    python scripts/smoke_installed_distribution.py --checkout /path/to/repo
"""

from __future__ import annotations

import argparse
import sys
from importlib import metadata
from pathlib import Path


def fail(message: str) -> "SystemExit":
    return SystemExit(f"installed-distribution smoke test FAILED: {message}")


def check_zero_runtime_dependencies(dist: metadata.Distribution) -> None:
    for requirement in dist.requires or []:
        # Optional extras appear as e.g. "langchain>=1.0,<2; extra == 'langchain'".
        # Anything without an extra marker would be a runtime dependency,
        # which the core package promises never to have.
        if "extra ==" not in requirement:
            raise fail(f"unconditional runtime dependency declared: {requirement!r}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--checkout",
        required=True,
        help="Path to the repository checkout the package must NOT be imported from.",
    )
    args = parser.parse_args()
    checkout = Path(args.checkout).resolve()

    cwd = Path.cwd().resolve()
    if cwd == checkout or checkout in cwd.parents:
        raise fail(f"must run outside the checkout, but cwd is {cwd}")

    import safeagentl
    from safeagentl import Constraint, ConstraintEngine, DecisionLogger, SafeAgent

    package_file = Path(safeagentl.__file__).resolve()
    if package_file == checkout or checkout in package_file.parents:
        raise fail(f"safeagentl was imported from the checkout: {package_file}")

    py_typed = package_file.parent / "py.typed"
    if not py_typed.is_file():
        raise fail(f"py.typed missing from installed package: {py_typed}")

    dist = metadata.distribution("safe-agent-l")
    if dist.version != safeagentl.__version__:
        raise fail(
            f"metadata version {dist.version!r} != safeagentl.__version__ {safeagentl.__version__!r}"
        )
    check_zero_runtime_dependencies(dist)

    # Functional smoke: constraint enforcement plus audit traces, the core
    # promise of the installed package. (Delegation receipts are not a
    # feature of this library and are not exercised here.)
    logger = DecisionLogger()
    agent = SafeAgent(
        agent_id="installed-smoke",
        constraint_engine=ConstraintEngine(
            [Constraint(field="amount", op="lte", bound=100.0, reason="autonomous cap")]
        ),
        logger=logger,
    )

    allowed = agent.decide({"request": 1}, propose_fn=lambda state: {"amount": 50.0})
    if not allowed.allowed:
        raise fail(f"in-policy action was denied: {allowed.reason}")

    denied = agent.decide({"request": 2}, propose_fn=lambda state: {"amount": 150.0})
    if denied.allowed:
        raise fail("out-of-policy action was allowed by the installed package")

    traces = logger.all_traces()
    if len(traces) != 2:
        raise fail(f"expected 2 audit traces, found {len(traces)}")
    if [trace.allowed for trace in traces] != [True, False]:
        raise fail(f"audit traces do not record both outcomes: {[t.allowed for t in traces]}")

    print(
        f"installed-distribution smoke test passed: safe-agent-l {dist.version} "
        f"on Python {sys.version.split()[0]}, imported from {package_file.parent}, "
        "py.typed present, zero runtime dependencies, allow/deny + audit traces OK"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
