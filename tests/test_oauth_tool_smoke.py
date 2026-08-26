from pathlib import Path

import pytest

from runner.oauth_tool_smoke import main, validate_candidate_workspaces


def test_validate_candidate_workspaces_accepts_unique_siblings(tmp_path: Path):
    workspaces = [tmp_path / f"candidate-{index}" for index in range(4)]
    for workspace in workspaces:
        workspace.mkdir()

    validate_candidate_workspaces(workspaces, expected=4)


def test_validate_candidate_workspaces_rejects_aliases(tmp_path: Path):
    workspace = tmp_path / "candidate"
    workspace.mkdir()

    with pytest.raises(ValueError, match="unique"):
        validate_candidate_workspaces([workspace, workspace], expected=2)


def test_validate_candidate_workspaces_rejects_nested_paths(tmp_path: Path):
    parent = tmp_path / "candidate"
    child = parent / "nested"
    child.mkdir(parents=True)

    with pytest.raises(ValueError, match="nested"):
        validate_candidate_workspaces([parent, child], expected=2)


def test_legacy_tool_cli_is_retired_before_parsing_flags(capsys):
    assert main(["--codex", "/home/user/.codex/bin/codex", "--json-out", "result.json"]) == 2

    captured = capsys.readouterr()
    assert captured.out == ""
    assert "retired" in captured.err
    assert "runner.v3_pilot" in captured.err
    assert "--oauth-profile" in captured.err
