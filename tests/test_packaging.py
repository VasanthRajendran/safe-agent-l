"""Packaging promises that CI verifies against the built distributions.

These tests pin the declarations the distribution jobs rely on, so the
metadata, the CI matrix, and the coverage gate cannot silently drift apart:
zero runtime dependencies, ``py.typed`` shipped as package data, classifiers
covering every Python version in the CI matrix, and a coverage floor at the
measured baseline.
"""

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PYPROJECT = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
WORKFLOW = (REPO_ROOT / ".github" / "workflows" / "tests.yml").read_text(encoding="utf-8")

SUPPORTED_PYTHONS = ["3.9", "3.10", "3.11", "3.12", "3.13"]


def test_core_declares_zero_runtime_dependencies():
    assert re.search(r"^dependencies = \[\]$", PYPROJECT, re.MULTILINE), (
        "core package must keep dependencies = []; third-party needs belong in an extra"
    )


def test_requires_python_floor_is_39():
    assert 'requires-python = ">=3.9"' in PYPROJECT


def test_classifiers_cover_every_supported_python():
    for version in SUPPORTED_PYTHONS:
        assert f'"Programming Language :: Python :: {version}"' in PYPROJECT, (
            f"missing Python {version} classifier"
        )


def test_ci_matrix_covers_every_supported_python():
    for version in SUPPORTED_PYTHONS:
        assert f'"{version}"' in WORKFLOW, f"Python {version} missing from the CI matrix"


def test_py_typed_is_shipped_as_package_data():
    assert (REPO_ROOT / "src" / "safeagentl" / "py.typed").is_file()
    assert 'safeagentl = ["py.typed"]' in PYPROJECT
    assert '"Typing :: Typed"' in PYPROJECT


def test_coverage_gate_is_set_at_measured_baseline():
    # Measured 2026-12-16 on Python 3.12: 448/540 statements = 82.96%.
    # The floor is the integer below the measurement so the gate passes at
    # the baseline and fails on any real regression below it.
    match = re.search(r"^fail_under = (\d+)$", PYPROJECT, re.MULTILINE)
    assert match, "coverage fail_under gate missing from pyproject.toml"
    assert int(match.group(1)) == 82


def test_yaml_extra_declares_pyyaml_and_ci_runs_it():
    # Roadmap item 9: YAML loading is optional; PyYAML belongs in the
    # [yaml] extra only, and CI must exercise that extra so the YAML
    # tests cannot silently skip everywhere.
    assert re.search(r'^yaml = \[\n    "PyYAML>=6\.0\.2,<7",\n\]$', PYPROJECT, re.MULTILINE), (
        "pyproject must declare the yaml extra with a bounded PyYAML"
    )
    assert 'pip install -e ".[dev,yaml]"' in WORKFLOW
    assert "tests/test_policy_yaml.py" in WORKFLOW
