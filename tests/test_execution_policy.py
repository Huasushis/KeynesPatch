from __future__ import annotations

import json
from pathlib import Path

import pytest

import runner.execution_policy as execution_policy
from runner.execution_policy import (
    EXECUTION_POLICY_SCHEMA_VERSION,
    ExecutionPolicyError,
    build_execution_policy_identity,
    execution_policy_sha256,
    verify_execution_policy_identity,
)

EXPECTED_LABELS = [
    "execution-policy",
    "isolation",
    "preflight",
    "codex-system-skills",
    "number-protocol",
    "protocol-attestation",
    "appserver",
    "trajectory",
    "selectors",
    "worktrees",
    "orchestrator",
    "grader",
    "analysis",
    "pilot",
    "consolidator",
    "oauth-profile",
    "credential-identity",
    "formal-evidence",
    "run-identity",
    "v3-gate",
]


def test_execution_policy_identity_is_stable_and_content_free() -> None:
    first = build_execution_policy_identity()
    second = build_execution_policy_identity()

    assert first == second
    assert first["schema_version"] == EXECUTION_POLICY_SCHEMA_VERSION
    assert first["component_labels"] == EXPECTED_LABELS
    assert len(first["execution_policy_sha256"]) == 64
    assert len(execution_policy_sha256()) == 64
    encoded = json.dumps(first, sort_keys=True)
    assert "/home/" not in encoded
    assert ".py" not in encoded
    assert "source_sha256" not in encoded
    assert "frozen_policies" not in encoded


def test_every_required_execution_surface_is_bound() -> None:
    assert {
        "isolation",
        "preflight",
        "protocol-attestation",
        "trajectory",
        "selectors",
        "worktrees",
        "orchestrator",
        "grader",
        "analysis",
        "pilot",
        "credential-identity",
        "formal-evidence",
        "run-identity",
        "v3-gate",
    }.issubset(build_execution_policy_identity()["component_labels"])


@pytest.mark.parametrize(
    "changed_filename",
    [filename for _label, filename in execution_policy._SOURCE_COMPONENTS],
)
def test_each_source_byte_change_rotates_execution_policy(
    monkeypatch: pytest.MonkeyPatch,
    changed_filename: str,
) -> None:
    baseline = build_execution_policy_identity()
    original = execution_policy._read_source_bytes

    def changed(filename: str) -> bytes:
        content = original(filename)
        return content + b"\n# simulated change" if filename == changed_filename else content

    monkeypatch.setattr(execution_policy, "_read_source_bytes", changed)
    updated = build_execution_policy_identity()

    assert updated["execution_policy_sha256"] != baseline["execution_policy_sha256"]
    assert updated["component_labels"] == baseline["component_labels"]


def test_frozen_policy_change_rotates_execution_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    baseline = build_execution_policy_identity()
    monkeypatch.setattr(execution_policy, "FEATURE_POLICY_SHA256", "0" * 64)
    assert execution_policy_sha256() != baseline["execution_policy_sha256"]


@pytest.mark.parametrize("field", ["schema_version", "execution_policy_sha256", "component_labels"])
def test_verify_rejects_missing_fields(field: str) -> None:
    identity = build_execution_policy_identity()
    identity.pop(field)
    with pytest.raises(ExecutionPolicyError):
        verify_execution_policy_identity(identity)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("schema_version", 2),
        ("execution_policy_sha256", "0" * 64),
        ("execution_policy_sha256", "not-a-digest"),
        ("component_labels", [*EXPECTED_LABELS, "extra"]),
        ("component_labels", "not-a-list"),
    ],
)
def test_verify_rejects_tampering(field: str, value: object) -> None:
    identity = build_execution_policy_identity()
    identity[field] = value
    with pytest.raises(ExecutionPolicyError):
        verify_execution_policy_identity(identity)


def test_verify_can_use_a_frozen_expected_identity(monkeypatch: pytest.MonkeyPatch) -> None:
    frozen = build_execution_policy_identity()
    original = execution_policy._read_source_bytes

    def changed(filename: str) -> bytes:
        content = original(filename)
        return b"changed\n" + content if filename == "v3_pilot.py" else content

    monkeypatch.setattr(execution_policy, "_read_source_bytes", changed)
    with pytest.raises(ExecutionPolicyError):
        verify_execution_policy_identity(frozen)
    with pytest.raises(ExecutionPolicyError):
        verify_execution_policy_identity(frozen, expected=frozen)


def test_source_reader_rejects_path_traversal() -> None:
    with pytest.raises(ExecutionPolicyError):
        execution_policy._read_source_bytes("../README.md")


def test_source_reader_rejects_symlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "target.py"
    target.write_text("pass\n", encoding="utf-8")
    link = tmp_path / "link.py"
    link.symlink_to(target)
    monkeypatch.setattr(execution_policy, "_RUNNER_ROOT", tmp_path)
    with pytest.raises(ExecutionPolicyError):
        execution_policy._read_source_bytes("link.py")
