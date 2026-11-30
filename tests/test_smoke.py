"""Milestone 0 smoke tests verifying package bootstrap and architectural boundaries."""

import ast
from pathlib import Path

import agentguard


def test_agentguard_version_is_defined() -> None:
    """Core package imports cleanly and exposes a semantic version string."""
    assert isinstance(agentguard.__version__, str)
    assert agentguard.__version__.count(".") == 2


def test_core_sdk_has_zero_ui_or_api_imports() -> None:
    """Enforce architectural boundary: agentguard/ must never import from api/ or dashboard/."""
    sdk_dir = Path(__file__).resolve().parent.parent / "agentguard"
    forbidden_roots = {"api", "dashboard"}

    for py_file in sdk_dir.rglob("*.py"):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top_level = alias.name.split(".")[0]
                    assert top_level not in forbidden_roots, (
                        f"{py_file.name} illegally imports '{alias.name}'"
                    )
            elif isinstance(node, ast.ImportFrom) and node.module:
                top_level = node.module.split(".")[0]
                assert top_level not in forbidden_roots, (
                    f"{py_file.name} illegally imports from '{node.module}'"
                )
