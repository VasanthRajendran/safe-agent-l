"""Regression tests for the pricing-agent example (PR #14 follow-up)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest


def _load_module():
    spec = importlib.util.spec_from_file_location(
        "pricing_agent", Path(__file__).parent.parent / "examples" / "pricing_agent.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_pricing_example_repeats_in_same_process(tmp_path, capsys):
    module = _load_module()
    outputs = []
    for name in ("first.jsonl", "second.jsonl"):
        audit_path = tmp_path / name
        module.run(audit_path)
        lines = capsys.readouterr().out.splitlines()
        outputs.append([line for line in lines if line.startswith("SKU-")])
        records = [json.loads(line) for line in audit_path.read_text().splitlines()]
        assert len(records) == 5
    assert outputs[0] == outputs[1]
    assert len(outputs[0]) == 5


def test_pricing_example_main_leaves_cwd_audit_untouched(tmp_path, monkeypatch, capsys):
    module = _load_module()
    monkeypatch.chdir(tmp_path)
    module.main()
    out = capsys.readouterr().out
    assert not (tmp_path / "decision_audit.jsonl").exists()
    assert "(temporary audit log removed on exit)" in out


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__]))
