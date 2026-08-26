from __future__ import annotations

import hashlib
import json
import shutil
from pathlib import Path
from typing import Any

import pytest

import runner.v3_gate as gate
from runner.credential_identity import CREDENTIAL_BINDING_KIND
from runner.execution_policy import build_execution_policy_identity
from runner.protocol_attestation import build_protocol_attestation
from runner.run_identity import build_formal_execution_identity, build_scientific_plan_identity
from runner.selectors import nested_prefix_telemetry
from runner.v3_gate import (
    DESIGN_FILES,
    DESIGN_NAMES,
    PREDECESSOR_ROLES,
    RUN_ROLES,
    PrerequisiteGateError,
    build_gate_policy_identity,
    build_prerequisite_contract,
    build_root_prerequisite_receipt,
    gate_policy_sha256,
    validate_gate_policy_identity,
    validate_prerequisite_receipt,
    verify_and_build_prerequisite_receipt,
)
from runner.v3_orchestrator import derive_trial_identity

CODEX_SHA256 = "c" * 64
CODEX_VERSION = "codex-cli 0.149.0"
PIPELINE_SHA256 = "d" * 64
TASKS_SHA256 = "e" * 64
BASE_COMMIT = "f" * 40
GRADER = {
    "name": "quixbugs_target_pytest",
    "version": 1,
    "protocol_sha256": "7" * 64,
    "python_executable_basename": "python",
    "python_executable_sha256": "8" * 64,
    "python_version": "3.11.0",
    "pytest_version": "8.0.0",
}


def _write_json(path: Path, value: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True), encoding="utf-8")


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _complete_cell(*_args: object, **_kwargs: object) -> dict[str, int]:
    return {
        "candidate_count": 1,
        "resolved_count": 1,
        "distinct_number_count": 1,
        "selector_disagreement_count": 0,
    }


def _grade_fixture(
    *,
    status: str = "pass",
    returncode: int = 0,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    task_prompt = "Fix the frozen GCD task."
    attestation = build_protocol_attestation(
        task=task_prompt,
        protocol="primary",
        maximum=1000,
        candidate_count=1,
    )
    descriptor = {
        "task_id": "GCD",
        "task_prompt_sha256": hashlib.sha256(task_prompt.encode()).hexdigest(),
    }
    counts = {name: 0 for name in ("pass", "fail", "timeout", "infra")}
    counts[status] = 1
    grade = {
        "schema_version": 2,
        "benchmark": "QuixBugs",
        "task_id": "GCD",
        "base_commit": BASE_COMMIT,
        "task_prompt_sha256": descriptor["task_prompt_sha256"],
        "candidate_count": 1,
        "candidate_ids": ["candidate-grade"],
        "all_candidates_graded": True,
        "timeout_seconds": 30.0,
        "grader": dict(GRADER),
        "status_counts": counts,
        "results": [
            {
                "candidate_id": "candidate-grade",
                "task_id": "GCD",
                "status": status,
                "returncode": returncode,
                "duration_seconds": 0.25,
                "timeout": status == "timeout",
                "timeout_seconds": 30.0,
                "grader": dict(GRADER),
            }
        ],
        "protocol_attestation": attestation,
        "scientific_plan_id": "science-" + "1" * 64,
        "formal_execution_run_id": "formal-" + "2" * 64,
        "execution_policy_sha256": "3" * 64,
        "credential_epoch_binding_sha256": "4" * 64,
        "pipeline_identity_sha256": "5" * 64,
    }
    return grade, descriptor, attestation


def _verify_grade_fixture(grade: dict[str, Any], descriptor: dict[str, Any]) -> int:
    attestation = build_protocol_attestation(
        task="Fix the frozen GCD task.",
        protocol="primary",
        maximum=1000,
        candidate_count=1,
    )
    return gate._verify_grade(
        grade,
        candidate_ids=["candidate-grade"],
        descriptor=descriptor,
        base_commit=BASE_COMMIT,
        grader_runtime=GRADER,
        attestation=attestation,
        scientific_plan_id="science-" + "1" * 64,
        formal_execution_run_id="formal-" + "2" * 64,
        execution_policy_sha256="3" * 64,
        credential_epoch_binding_sha256="4" * 64,
        pipeline_identity_sha256="5" * 64,
        expected_timeout_seconds=30.0,
    )


def _credential() -> dict[str, Any]:
    return {
        "schema_version": 1,
        "kind": CREDENTIAL_BINDING_KIND,
        "credential_epoch_binding_sha256": "a" * 64,
        "profile_uuid_recorded": False,
        "credential_epoch_recorded": False,
    }


def _target_design(
    role: str,
    *,
    predecessor_design_sha256: str | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "benchmark": "QuixBugs",
        "design_kind": "screening",
        "design_name": DESIGN_NAMES[role],
        "model": "gpt-5.6-luna",
        "effort": "max",
        "turn_timeout_seconds": 900,
        "usage_timeout_seconds": 30,
        "grade_timeout_seconds": 30,
        "physical_concurrency": 1,
        "transport_proxy_policy": "require-lowercase-http-and-https",
        "prerequisite": build_prerequisite_contract(
            role,
            predecessor_design_sha256=predecessor_design_sha256,
        ),
    }


def _serial_design() -> dict[str, Any]:
    return {
        **_target_design("serial"),
        "cells": [
            {
                "task_id": "GCD",
                "protocol": "primary",
                "M": 1000,
                "pool_size": 1,
                "seed": 20260821,
                "replicate": 0,
            }
        ],
    }


def _build_root_level_serial_bundle(tmp_path: Path) -> dict[str, Any]:
    root = tmp_path / "serial-run"
    root.mkdir()
    design_path = tmp_path / "serial-design.json"
    serial_design = _serial_design()
    _write_json(design_path, serial_design)
    design_sha256 = _hash(design_path)
    target_design = _target_design(
        "smoke",
        predecessor_design_sha256=design_sha256,
    )
    own_policy = build_gate_policy_identity("serial", serial_design)
    own_receipt = build_root_prerequisite_receipt("serial", serial_design)
    execution_policy = build_execution_policy_identity()
    credential = _credential()
    attestation = build_protocol_attestation(
        task="Fix the frozen GCD task.",
        protocol="primary",
        maximum=1000,
        candidate_count=1,
    )
    scientific_identity = build_scientific_plan_identity(
        {
            "design_sha256": design_sha256,
            "tasks_sha256": TASKS_SHA256,
            "base_commit": BASE_COMMIT,
            "task_arm_attestations": [
                {
                    "ordinal": 0,
                    "task_id": "GCD",
                    "protocol": "primary",
                    "maximum": 1000,
                    "pool_size": 1,
                    "seed": 20260821,
                    "replicate": 0,
                    "attestation": attestation,
                }
            ],
            "model": "gpt-5.6-luna",
            "effort": "max",
            "codex": {"sha256": CODEX_SHA256, "version": CODEX_VERSION},
            "grader": GRADER,
            "execution_policy": execution_policy,
            "protocol_suite_revision": gate.PROTOCOL_SUITE_REVISION,
            "pipeline_identity_sha256": PIPELINE_SHA256,
            "prerequisite_policy_identity": own_policy,
        }
    )
    formal_identity = build_formal_execution_identity(
        scientific_identity=scientific_identity,
        credential_epoch_binding=credential,
        prerequisite_receipt=own_receipt,
        execution_policy=execution_policy,
        protocol_suite_revision=gate.PROTOCOL_SUITE_REVISION,
        pipeline_identity_sha256=PIPELINE_SHA256,
    )
    formal_id = formal_identity["formal_execution_run_id"]
    scientific_id = scientific_identity["scientific_plan_id"]
    root_identity = {
        "run_id": formal_id,
        "scientific_plan_id": scientific_id,
        "formal_execution_run_id": formal_id,
        "credential_epoch_binding": credential,
        "execution_policy": execution_policy,
        "protocol_suite_revision": gate.PROTOCOL_SUITE_REVISION,
        "pipeline_identity_sha256": PIPELINE_SHA256,
        "prerequisite_policy_identity": own_policy,
        "prerequisite_receipt": own_receipt,
        "scientific_identity": scientific_identity,
        "formal_execution_identity": formal_identity,
    }
    design_cell = serial_design["cells"][0]
    cell_id = "cell-serial-test"
    (root / "cells" / cell_id).mkdir(parents=True)
    manifest_cell = {
        "ordinal": 0,
        "cell_id": cell_id,
        **design_cell,
        "protocol_attestation": attestation,
    }
    index_cell = {"ordinal": 0, "cell_id": cell_id, **design_cell}
    manifest = {
        "schema_version": 1,
        **root_identity,
        "status": "frozen",
        "manifest_role": "immutable_run_plan_not_runtime_state",
        "benchmark": "QuixBugs",
        "design": {"name": DESIGN_NAMES["serial"], "sha256": design_sha256},
        "frozen_tasks": {
            "sha256": TASKS_SHA256,
            "base_commit": BASE_COMMIT,
            "task_count": 1,
        },
        "runtime": {
            "model": "gpt-5.6-luna",
            "effort": "max",
            "execution_mode": "managed_shared_controlled_clean",
            "formal_trial_required": True,
            "expected_codex_sha256": CODEX_SHA256,
            "expected_codex_version": CODEX_VERSION,
            "grader_runtime": GRADER,
            "turn_timeout_seconds": 900.0,
            "usage_timeout_seconds": 30.0,
            "grade_timeout_seconds": 30.0,
            "physical_concurrency_cap": 1,
            "transport_proxy": {
                "policy": "require-lowercase-http-and-https",
                "applicable": True,
                "required_keys": ["http_proxy", "https_proxy"],
                "values_recorded": False,
                "values_hashed": False,
                "exposed_to_model_shell": False,
            },
        },
        "cell_count": 1,
        "generation_turn_count": 1,
        "cells": [manifest_cell],
    }
    manifest_path = root / "run-manifest.json"
    _write_json(manifest_path, manifest)
    aggregate = {
        "schema_version": 1,
        "run_id": formal_id,
        "status": "completed",
        "cell_count": 1,
        "candidate_count": 1,
    }
    aggregate_path = root / "aggregate.json"
    _write_json(aggregate_path, aggregate)
    index = {
        "schema_version": 1,
        **root_identity,
        "status": "completed",
        "benchmark": "QuixBugs",
        "design_sha256": design_sha256,
        "tasks_sha256": TASKS_SHA256,
        "base_commit": BASE_COMMIT,
        "cell_count": 1,
        "candidate_count": 1,
        "cells": [index_cell],
        "manifest": {"file": "run-manifest.json", "sha256": _hash(manifest_path)},
        "aggregate": {"file": "aggregate.json", "sha256": _hash(aggregate_path)},
        "all_candidates_graded": True,
    }
    _write_json(root / "index.json", index)
    return {
        "root": root,
        "design_path": design_path,
        "target_design": target_design,
        "credential": credential,
        "execution_policy": execution_policy,
    }


def test_frozen_role_chain_and_policy_digests_are_total_and_unique() -> None:
    assert PREDECESSOR_ROLES == {
        "serial": None,
        "smoke": "serial",
        "stage_a": "smoke",
        "stage_b": "stage_a",
        "stage_c": "stage_b",
        "stage_d": "stage_c",
    }
    hashes = [gate_policy_sha256(role) for role in RUN_ROLES]
    assert len(set(hashes)) == len(RUN_ROLES)
    assert all(len(value) == 64 for value in hashes)


def test_shipped_designs_freeze_the_exact_predecessor_file_hash_chain() -> None:
    experiments = Path(__file__).resolve().parent.parent / "experiments"
    predecessor_path: Path | None = None
    for role in RUN_ROLES:
        design_path = experiments / DESIGN_FILES[role]
        design = json.loads(design_path.read_text(encoding="utf-8"))
        identity = build_gate_policy_identity(role, design)
        expected_hash = _hash(predecessor_path) if predecessor_path is not None else None

        assert design["design_name"] == DESIGN_NAMES[role]
        assert identity["predecessor_design_sha256"] == expected_hash
        assert design["prerequisite"]["predecessor_design_sha256"] == expected_hash
        predecessor_path = design_path


def test_gate_policy_identity_contains_only_preregistered_information() -> None:
    design_hash = "1" * 64
    target = _target_design("stage_b", predecessor_design_sha256=design_hash)
    identity = build_gate_policy_identity("stage_b", target)

    assert identity == {
        "schema_version": 1,
        "target_role": "stage_b",
        "required": True,
        "predecessor_role": "stage_a",
        "predecessor_design_name": DESIGN_NAMES["stage_a"],
        "predecessor_design_sha256": design_hash,
        "gate_policy_sha256": gate_policy_sha256("stage_b"),
    }
    assert "run_id" not in identity
    assert "gate_result" not in identity
    validate_gate_policy_identity(identity)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("predecessor_role", "smoke"),
        ("predecessor_design_name", DESIGN_NAMES["smoke"]),
        ("predecessor_design_sha256", "invalid"),
        ("gate_policy_sha256", "0" * 64),
        ("required", False),
    ],
)
def test_gate_policy_rejects_contract_tampering(field: str, value: object) -> None:
    target = _target_design("stage_b", predecessor_design_sha256="1" * 64)
    target["prerequisite"][field] = value
    with pytest.raises(PrerequisiteGateError):
        build_gate_policy_identity("stage_b", target)


def test_root_receipt_uses_same_exact_schema_and_has_no_observation() -> None:
    target = _target_design("serial")
    policy = build_gate_policy_identity("serial", target)
    receipt = build_root_prerequisite_receipt("serial", target)

    assert receipt["policy_identity"] == policy
    assert receipt["predecessor"] is None
    assert receipt["gate_result"]["status"] == "not_applicable"
    assert receipt["gate_result"]["passed"] is True
    assert len(receipt["receipt_sha256"]) == 64
    validate_prerequisite_receipt(receipt, expected_policy_identity=policy)
    encoded = json.dumps(receipt, sort_keys=True)
    assert "prompt" not in encoded
    assert "summary" not in encoded


@pytest.mark.parametrize("field", ["kind", "policy_identity", "gate_result", "receipt_sha256"])
def test_receipt_rejects_missing_or_tampered_fields(field: str) -> None:
    target = _target_design("serial")
    policy = build_gate_policy_identity("serial", target)
    receipt = build_root_prerequisite_receipt("serial", target)
    if field == "receipt_sha256":
        receipt[field] = "0" * 64
    else:
        receipt.pop(field)
    with pytest.raises(PrerequisiteGateError):
        validate_prerequisite_receipt(receipt, expected_policy_identity=policy)


def test_stage_a_gate_requires_all_three_frozen_conditions() -> None:
    passing = [
        {
            "candidate_count": 8,
            "resolved_count": 7,
            "distinct_number_count": 2,
            "selector_disagreement_count": 1,
        },
        {
            "candidate_count": 8,
            "resolved_count": 7,
            "distinct_number_count": 3,
            "selector_disagreement_count": 0,
        },
    ]
    result = gate._evaluate_gate_result("stage_a", passing)
    assert result["resolved_candidate_count"] == 14
    assert result["minimum_distinct_number_count_per_pool"] == 2
    assert result["selector_disagreement_n_4_8_count"] == 1

    mutations = [
        [{**passing[0], "distinct_number_count": 1}, passing[1]],
        [
            {**passing[0], "selector_disagreement_count": 0},
            passing[1],
        ],
        [{**passing[0], "resolved_count": 8}, {**passing[1], "resolved_count": 7}],
        [{**passing[0], "resolved_count": 0}, {**passing[1], "resolved_count": 0}],
    ]
    for metrics in mutations:
        with pytest.raises(PrerequisiteGateError):
            gate._evaluate_gate_result("stage_a", metrics)


@pytest.mark.parametrize("role", ["serial", "smoke", "stage_b", "stage_c", "stage_d"])
def test_non_stage_a_policies_are_completeness_only(role: str) -> None:
    result = gate._evaluate_gate_result(
        role,
        [
            {
                "candidate_count": 1,
                "resolved_count": 0,
                "distinct_number_count": 0,
                "selector_disagreement_count": 0,
            }
        ],
    )
    assert result["passed"] is True
    assert result["minimum_distinct_number_count_per_pool"] is None
    assert result["selector_disagreement_n_4_8_count"] is None


def test_grade_gate_accepts_exact_public_producer_shapes() -> None:
    passing, descriptor, _attestation = _grade_fixture()
    assert _verify_grade_fixture(passing, descriptor) == 1

    failing, descriptor, _attestation = _grade_fixture(status="fail", returncode=2)
    assert _verify_grade_fixture(failing, descriptor) == 0

    timed_out, descriptor, _attestation = _grade_fixture(status="timeout", returncode=-9)
    assert _verify_grade_fixture(timed_out, descriptor) == 0


@pytest.mark.parametrize(
    ("mutation", "error_code"),
    [
        (lambda grade: grade["results"][0].update(task_id="OTHER_TASK"), "grader_result_mismatch"),
        (
            lambda grade: grade["results"][0]["grader"].update(version=2),
            "grader_result_mismatch",
        ),
        (lambda grade: grade["results"][0].update(timeout=True), "grader_result_mismatch"),
        (
            lambda grade: grade["results"][0].update(timeout_seconds=31.0),
            "grader_result_mismatch",
        ),
        (lambda grade: grade["results"][0].update(returncode=1), "grader_result_mismatch"),
        (
            lambda grade: grade["results"][0].update(duration_seconds=True),
            "grader_duration_invalid",
        ),
        (lambda grade: grade.update(timeout_seconds=31.0), "grader_checkpoint_mismatch"),
        (lambda grade: grade.update(candidate_count=True), "grader_checkpoint_mismatch"),
        (
            lambda grade: grade["status_counts"].update({"unexpected": 1}),
            "grader_status_counts_mismatch",
        ),
        (
            lambda grade: grade["status_counts"].update({"pass": True}),
            "grader_status_counts_mismatch",
        ),
        (
            lambda grade: grade["status_counts"].update({"pass": 0, "fail": 1}),
            "grader_status_counts_mismatch",
        ),
        (lambda grade: grade.update(unexpected=True), "grader_checkpoint_mismatch"),
        (
            lambda grade: grade["protocol_attestation"].update(maximum=100),
            "grader_checkpoint_mismatch",
        ),
        (
            lambda grade: grade["results"][0].update(unexpected=True),
            "grader_order_mismatch",
        ),
    ],
)
def test_grade_gate_rejects_fully_resealed_semantic_tampering(
    mutation: Any,
    error_code: str,
) -> None:
    grade, descriptor, _attestation = _grade_fixture()
    mutation(grade)
    with pytest.raises(PrerequisiteGateError, match=error_code):
        _verify_grade_fixture(grade, descriptor)


def _cell_derivation_fixture() -> dict[str, Any]:
    task_prompt = "Fix the frozen GCD task."
    attestation = build_protocol_attestation(
        task=task_prompt,
        protocol="primary",
        maximum=1000,
        candidate_count=4,
    )
    design_cell = {
        "task_id": "GCD",
        "protocol": "primary",
        "M": 1000,
        "pool_size": 4,
        "seed": 20260822,
        "replicate": 3,
    }
    root_ids = {
        "scientific_plan_id": "science-" + "1" * 64,
        "formal_execution_run_id": "formal-" + "2" * 64,
    }
    runtime = {
        "model": "gpt-5.6-luna",
        "effort": "max",
        "turn_timeout_seconds": 900.0,
        "usage_timeout_seconds": 30.0,
        "expected_codex_sha256": CODEX_SHA256,
        "expected_codex_version": CODEX_VERSION,
        "physical_concurrency_cap": 2,
        "transport_proxy": {"policy": "require-lowercase-http-and-https"},
    }
    pipeline_sha256 = "5" * 64
    execution_policy_sha256 = "3" * 64
    credential_sha256 = "4" * 64
    runtime_identity = {
        "model": runtime["model"],
        "effort": runtime["effort"],
        "turn_timeout_seconds": runtime["turn_timeout_seconds"],
        "usage_timeout_seconds": runtime["usage_timeout_seconds"],
        "expected_codex_sha256": runtime["expected_codex_sha256"],
        "expected_codex_version": runtime["expected_codex_version"],
        "transport_proxy_policy": runtime["transport_proxy"]["policy"],
        "scientific_plan_id": root_ids["scientific_plan_id"],
        "pipeline_identity_sha256": pipeline_sha256,
    }
    effective_seed = gate.derive_effective_seed(
        seed=design_cell["seed"],
        replicate=design_cell["replicate"],
        runtime_identity=runtime_identity,
    )
    trial_identity = derive_trial_identity(
        base_commit=BASE_COMMIT,
        task_id=design_cell["task_id"],
        protocol_attestation=attestation,
        pool_size=design_cell["pool_size"],
        physical_concurrency=2,
        seed=effective_seed,
        model=runtime["model"],
        effort=runtime["effort"],
        execution_policy_sha256=execution_policy_sha256,
        scientific_plan_id=root_ids["scientific_plan_id"],
        formal_execution_run_id=root_ids["formal_execution_run_id"],
        credential_epoch_binding_sha256=credential_sha256,
        pipeline_identity_sha256=pipeline_sha256,
    )
    manifest_cell = {
        **design_cell,
        "protocol_attestation": attestation,
        "physical_concurrency": 2,
        "effective_seed": effective_seed,
        "trial_id": trial_identity["trial_id"],
        "candidate_ids": trial_identity["candidate_ids"],
    }
    index_cell = {
        **design_cell,
        "protocol_attestation": attestation,
        "physical_concurrency": 2,
        "effective_seed": effective_seed,
        "trial_id": trial_identity["trial_id"],
    }
    return {
        "design_cell": design_cell,
        "index_cell": index_cell,
        "manifest_cell": manifest_cell,
        "root_ids": root_ids,
        "runtime": runtime,
        "base_commit": BASE_COMMIT,
        "execution_policy_sha256": execution_policy_sha256,
        "credential_epoch_binding_sha256": credential_sha256,
        "pipeline_identity_sha256": pipeline_sha256,
    }


def test_cell_gate_recomputes_effective_seed_concurrency_and_trial_identity() -> None:
    fixture = _cell_derivation_fixture()
    pool_size, effective_seed, trial_inputs = gate._verify_cell_derivations(**fixture)
    assert pool_size == 4
    assert effective_seed == fixture["manifest_cell"]["effective_seed"]
    gate.verify_trial_identity(
        {
            "schema_version": 1,
            "trial_id": fixture["manifest_cell"]["trial_id"],
            "candidate_ids": fixture["manifest_cell"]["candidate_ids"],
            "candidate_order": [
                {"position": position, "candidate_id": candidate_id}
                for position, candidate_id in enumerate(fixture["manifest_cell"]["candidate_ids"])
            ],
        },
        **trial_inputs,
    )


@pytest.mark.parametrize(
    ("field", "value", "error_code"),
    [
        ("physical_concurrency", 1, "cell_physical_concurrency_mismatch"),
        ("physical_concurrency", True, "cell_physical_concurrency_mismatch"),
        ("effective_seed", 7, "cell_effective_seed_mismatch"),
        ("effective_seed", True, "cell_effective_seed_mismatch"),
        ("trial_id", "trial-" + "0" * 20, "cell_trial_identity_mismatch"),
    ],
)
def test_cell_gate_rejects_resealed_derived_identity_tampering(
    field: str,
    value: object,
    error_code: str,
) -> None:
    fixture = _cell_derivation_fixture()
    fixture["manifest_cell"][field] = value
    fixture["index_cell"][field] = value
    with pytest.raises(PrerequisiteGateError, match=error_code):
        gate._verify_cell_derivations(**fixture)


def test_root_hash_chain_builds_observed_receipt(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _build_root_level_serial_bundle(tmp_path)
    monkeypatch.setattr(gate, "_verify_cell", _complete_cell)
    receipt = verify_and_build_prerequisite_receipt(
        "smoke",
        fixture["target_design"],
        fixture["root"],
        expected_credential_epoch_binding=fixture["credential"],
        expected_execution_policy=fixture["execution_policy"],
        expected_tasks_sha256=TASKS_SHA256,
        expected_base_commit=BASE_COMMIT,
        expected_grader_runtime=GRADER,
        expected_codex_sha256=CODEX_SHA256,
        expected_codex_version=CODEX_VERSION,
        expected_pipeline_identity_sha256=PIPELINE_SHA256,
        predecessor_design_path=fixture["design_path"],
    )

    assert receipt["predecessor"]["role"] == "serial"
    assert receipt["predecessor"]["run_id"].startswith("formal-")
    assert receipt["predecessor"]["scientific_plan_id"].startswith("science-")
    assert receipt["gate_result"]["assigned_candidate_count"] == 1
    assert receipt["gate_result"]["complete_candidate_count"] == 1
    validate_prerequisite_receipt(
        receipt,
        expected_policy_identity=receipt["policy_identity"],
    )


@pytest.mark.parametrize(
    ("field", "value", "error_code"),
    [
        ("expected_tasks_sha256", "0" * 64, "target_frozen_inputs_mismatch"),
        ("expected_base_commit", "0" * 40, "target_frozen_inputs_mismatch"),
        (
            "expected_grader_runtime",
            {**GRADER, "protocol_sha256": "0" * 64},
            "target_grader_runtime_mismatch",
        ),
    ],
)
def test_target_expected_inputs_are_external_hard_boundaries(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    value: object,
    error_code: str,
) -> None:
    fixture = _build_root_level_serial_bundle(tmp_path)

    def cell_must_not_run(*_args: object, **_kwargs: object) -> dict[str, int]:
        raise AssertionError("target boundary must reject before cell execution evidence")

    monkeypatch.setattr(gate, "_verify_cell", cell_must_not_run)
    kwargs: dict[str, object] = {
        "expected_credential_epoch_binding": fixture["credential"],
        "expected_execution_policy": fixture["execution_policy"],
        "expected_tasks_sha256": TASKS_SHA256,
        "expected_base_commit": BASE_COMMIT,
        "expected_grader_runtime": GRADER,
        "expected_codex_sha256": CODEX_SHA256,
        "expected_codex_version": CODEX_VERSION,
        "expected_pipeline_identity_sha256": PIPELINE_SHA256,
        "predecessor_design_path": fixture["design_path"],
    }
    kwargs[field] = value

    with pytest.raises(PrerequisiteGateError, match=error_code):
        verify_and_build_prerequisite_receipt(
            "smoke",
            fixture["target_design"],
            fixture["root"],
            **kwargs,
        )


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("turn_timeout_seconds", 901.0),
        ("usage_timeout_seconds", 31.0),
        ("grade_timeout_seconds", 31.0),
        ("physical_concurrency_cap", 2),
        ("transport_proxy", {"policy": "forged-policy"}),
    ],
)
def test_resealed_runtime_must_match_its_frozen_design(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    field: str,
    value: object,
) -> None:
    fixture = _build_root_level_serial_bundle(tmp_path)
    monkeypatch.setattr(gate, "_verify_cell", _complete_cell)
    root = fixture["root"]
    manifest = json.loads((root / "run-manifest.json").read_text(encoding="utf-8"))
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    assert manifest["runtime"]["turn_timeout_seconds"] == 900.0
    assert manifest["runtime"]["physical_concurrency_cap"] == 1
    manifest["runtime"][field] = value
    _reseal_public_manifest(root, manifest, index)

    with pytest.raises(PrerequisiteGateError, match="runtime_identity_mismatch"):
        verify_and_build_prerequisite_receipt(
            "smoke",
            fixture["target_design"],
            root,
            expected_credential_epoch_binding=fixture["credential"],
            expected_execution_policy=fixture["execution_policy"],
            expected_tasks_sha256=TASKS_SHA256,
            expected_base_commit=BASE_COMMIT,
            expected_grader_runtime=GRADER,
            expected_codex_sha256=CODEX_SHA256,
            expected_codex_version=CODEX_VERSION,
            expected_pipeline_identity_sha256=PIPELINE_SHA256,
            predecessor_design_path=fixture["design_path"],
        )


def test_root_hash_chain_rejects_manifest_tamper(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _build_root_level_serial_bundle(tmp_path)
    monkeypatch.setattr(
        gate,
        "_verify_cell",
        lambda *_args, **_kwargs: {
            "candidate_count": 1,
            "resolved_count": 1,
            "distinct_number_count": 1,
            "selector_disagreement_count": 0,
        },
    )
    manifest_path = fixture["root"] / "run-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["formal_execution_run_id"] = "formal-tampered"
    _write_json(manifest_path, manifest)

    with pytest.raises(PrerequisiteGateError, match="index_manifest_binding"):
        verify_and_build_prerequisite_receipt(
            "smoke",
            fixture["target_design"],
            fixture["root"],
            expected_credential_epoch_binding=fixture["credential"],
            expected_execution_policy=fixture["execution_policy"],
            expected_tasks_sha256=TASKS_SHA256,
            expected_base_commit=BASE_COMMIT,
            expected_grader_runtime=GRADER,
            expected_codex_sha256=CODEX_SHA256,
            expected_codex_version=CODEX_VERSION,
            expected_pipeline_identity_sha256=PIPELINE_SHA256,
            predecessor_design_path=fixture["design_path"],
        )


def _reseal_public_manifest(root: Path, manifest: dict[str, Any], index: dict[str, Any]) -> None:
    manifest_path = root / "run-manifest.json"
    _write_json(manifest_path, manifest)
    index["manifest"]["sha256"] = _hash(manifest_path)
    _write_json(root / "index.json", index)


def test_fully_resealed_scientific_and_formal_ids_are_recomputed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _build_root_level_serial_bundle(tmp_path)
    monkeypatch.setattr(
        gate,
        "_verify_cell",
        lambda *_args, **_kwargs: {
            "candidate_count": 1,
            "resolved_count": 1,
            "distinct_number_count": 1,
            "selector_disagreement_count": 0,
        },
    )
    root = fixture["root"]
    manifest = json.loads((root / "run-manifest.json").read_text(encoding="utf-8"))
    index = json.loads((root / "index.json").read_text(encoding="utf-8"))
    manifest["scientific_plan_id"] = "science-" + "0" * 64
    index["scientific_plan_id"] = manifest["scientific_plan_id"]
    manifest["formal_execution_run_id"] = "formal-" + "1" * 64
    manifest["run_id"] = manifest["formal_execution_run_id"]
    index["formal_execution_run_id"] = manifest["formal_execution_run_id"]
    index["run_id"] = manifest["formal_execution_run_id"]
    aggregate = json.loads((root / "aggregate.json").read_text(encoding="utf-8"))
    aggregate["run_id"] = manifest["formal_execution_run_id"]
    _write_json(root / "aggregate.json", aggregate)
    index["aggregate"]["sha256"] = _hash(root / "aggregate.json")
    _reseal_public_manifest(root, manifest, index)

    with pytest.raises(PrerequisiteGateError, match="run_identity_derivation_mismatch"):
        verify_and_build_prerequisite_receipt(
            "smoke",
            fixture["target_design"],
            root,
            expected_credential_epoch_binding=fixture["credential"],
            expected_execution_policy=fixture["execution_policy"],
            expected_tasks_sha256=TASKS_SHA256,
            expected_base_commit=BASE_COMMIT,
            expected_grader_runtime=GRADER,
            expected_codex_sha256=CODEX_SHA256,
            expected_codex_version=CODEX_VERSION,
            expected_pipeline_identity_sha256=PIPELINE_SHA256,
            predecessor_design_path=fixture["design_path"],
        )


def test_fully_resealed_transitive_receipt_tamper_is_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _build_root_level_serial_bundle(tmp_path)
    monkeypatch.setattr(
        gate,
        "_verify_cell",
        lambda *_args, **_kwargs: {
            "candidate_count": 1,
            "resolved_count": 1,
            "distinct_number_count": 1,
            "selector_disagreement_count": 0,
        },
    )
    actual = verify_and_build_prerequisite_receipt(
        "smoke",
        fixture["target_design"],
        fixture["root"],
        expected_credential_epoch_binding=fixture["credential"],
        expected_execution_policy=fixture["execution_policy"],
        expected_tasks_sha256=TASKS_SHA256,
        expected_base_commit=BASE_COMMIT,
        expected_grader_runtime=GRADER,
        expected_codex_sha256=CODEX_SHA256,
        expected_codex_version=CODEX_VERSION,
        expected_pipeline_identity_sha256=PIPELINE_SHA256,
        predecessor_design_path=fixture["design_path"],
    )
    forged = json.loads(json.dumps(actual))
    forged["predecessor"]["run_id"] = "formal-" + "9" * 64
    forged["predecessor"]["formal_execution_run_id"] = forged["predecessor"]["run_id"]
    unsigned = {
        field: forged[field]
        for field in gate.PREREQUISITE_RECEIPT_FIELDS
        if field != "receipt_sha256"
    }
    forged["receipt_sha256"] = gate._document_sha256(
        unsigned,
        namespace=gate._RECEIPT_NAMESPACE,
    )
    # A self-hash alone cannot authenticate rewritten bytes. The fully rehashed
    # forgery is structurally valid, but it cannot equal the receipt recomputed
    # from the immutable ancestor sidecar run.
    validate_prerequisite_receipt(
        forged,
        expected_policy_identity=actual["policy_identity"],
    )
    manifest = {
        "prerequisite_policy_identity": actual["policy_identity"],
        "prerequisite_receipt": forged,
    }
    index = json.loads(json.dumps(manifest))
    with pytest.raises(PrerequisiteGateError, match="predecessor_chain_commitment_mismatch"):
        gate._verify_own_prerequisite_chain(
            manifest,
            index,
            expected_receipt=actual,
        )


def test_receipt_ids_require_science_and_formal_namespaces(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _build_root_level_serial_bundle(tmp_path)
    monkeypatch.setattr(gate, "_verify_cell", _complete_cell)
    receipt = verify_and_build_prerequisite_receipt(
        "smoke",
        fixture["target_design"],
        fixture["root"],
        expected_credential_epoch_binding=fixture["credential"],
        expected_execution_policy=fixture["execution_policy"],
        expected_tasks_sha256=TASKS_SHA256,
        expected_base_commit=BASE_COMMIT,
        expected_grader_runtime=GRADER,
        expected_codex_sha256=CODEX_SHA256,
        expected_codex_version=CODEX_VERSION,
        expected_pipeline_identity_sha256=PIPELINE_SHA256,
        predecessor_design_path=fixture["design_path"],
    )
    mutations = [
        {"scientific_plan_id": "plan-" + "1" * 64},
        {"scientific_plan_id": "science-x"},
        {
            "run_id": "run-" + "2" * 64,
            "formal_execution_run_id": "run-" + "2" * 64,
        },
        {
            "run_id": "formal-y",
            "formal_execution_run_id": "formal-y",
        },
        {"formal_execution_run_id": "formal-" + "3" * 64},
    ]
    for mutation in mutations:
        forged = json.loads(json.dumps(receipt))
        forged["predecessor"].update(mutation)
        unsigned = {
            field: forged[field]
            for field in gate.PREREQUISITE_RECEIPT_FIELDS
            if field != "receipt_sha256"
        }
        forged["receipt_sha256"] = gate._document_sha256(
            unsigned,
            namespace=gate._RECEIPT_NAMESPACE,
        )
        with pytest.raises(PrerequisiteGateError, match="receipt_predecessor_identity"):
            validate_prerequisite_receipt(
                forged,
                expected_policy_identity=receipt["policy_identity"],
            )


def test_nonroot_transitive_verification_requires_ancestor_sidecars(tmp_path: Path) -> None:
    serial_design = _serial_design()
    serial_path = tmp_path / "serial.json"
    _write_json(serial_path, serial_design)
    smoke_design = {
        **_target_design("smoke", predecessor_design_sha256=_hash(serial_path)),
        "cells": [
            {
                "task_id": "GCD",
                "protocol": "primary",
                "M": 1000,
                "pool_size": 1,
                "seed": 1,
                "replicate": 0,
            }
        ],
    }
    smoke_path = tmp_path / "smoke.json"
    _write_json(smoke_path, smoke_design)
    stage_a = _target_design("stage_a", predecessor_design_sha256=_hash(smoke_path))

    with pytest.raises(PrerequisiteGateError, match="ancestor_run_root_missing"):
        verify_and_build_prerequisite_receipt(
            "stage_a",
            stage_a,
            tmp_path / "unused-smoke-run",
            expected_credential_epoch_binding=_credential(),
            expected_execution_policy=build_execution_policy_identity(),
            expected_tasks_sha256=TASKS_SHA256,
            expected_base_commit=BASE_COMMIT,
            expected_grader_runtime=GRADER,
            expected_codex_sha256=CODEX_SHA256,
            expected_codex_version=CODEX_VERSION,
            expected_pipeline_identity_sha256=PIPELINE_SHA256,
            predecessor_design_path=smoke_path,
            require_full_chain=True,
        )


def test_full_chain_recursion_preserves_target_expected_inputs(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    serial_design = _serial_design()
    serial_path = tmp_path / "serial.json"
    _write_json(serial_path, serial_design)
    smoke_design = {
        **_target_design("smoke", predecessor_design_sha256=_hash(serial_path)),
        "cells": serial_design["cells"],
    }
    smoke_path = tmp_path / "smoke.json"
    _write_json(smoke_path, smoke_design)
    stage_a = _target_design("stage_a", predecessor_design_sha256=_hash(smoke_path))
    original = gate._verify_and_build_prerequisite_receipt
    calls: list[tuple[str, str, str, dict[str, Any]]] = []

    def recording_verify(*args: object, **kwargs: Any) -> dict[str, Any]:
        calls.append(
            (
                str(kwargs["expected_tasks_sha256"]),
                str(kwargs["expected_base_commit"]),
                str(kwargs["expected_grader_runtime"]["protocol_sha256"]),
                kwargs["expected_grader_runtime"],
            )
        )
        return original(*args, **kwargs)

    monkeypatch.setattr(gate, "_verify_and_build_prerequisite_receipt", recording_verify)
    with pytest.raises(PrerequisiteGateError, match="predecessor_root_missing"):
        verify_and_build_prerequisite_receipt(
            "stage_a",
            stage_a,
            tmp_path / "unused-smoke-run",
            expected_credential_epoch_binding=_credential(),
            expected_execution_policy=build_execution_policy_identity(),
            expected_tasks_sha256=TASKS_SHA256,
            expected_base_commit=BASE_COMMIT,
            expected_grader_runtime=GRADER,
            expected_codex_sha256=CODEX_SHA256,
            expected_codex_version=CODEX_VERSION,
            expected_pipeline_identity_sha256=PIPELINE_SHA256,
            predecessor_design_path=smoke_path,
            ancestor_run_roots={"serial": tmp_path / "missing-serial-run"},
            ancestor_design_paths={"serial": serial_path},
            require_full_chain=True,
        )

    assert len(calls) == 2
    assert {(tasks, base, grader) for tasks, base, grader, _runtime in calls} == {
        (TASKS_SHA256, BASE_COMMIT, GRADER["protocol_sha256"])
    }
    assert calls[0][3] is calls[1][3]


def test_every_cell_artifact_requires_attested_science_and_execution_bindings() -> None:
    bindings = {
        "scientific_plan_id": "science-" + "1" * 64,
        "formal_execution_run_id": "formal-" + "2" * 64,
        "execution_policy_sha256": "3" * 64,
        "credential_epoch_binding_sha256": "4" * 64,
        "pipeline_identity_sha256": "5" * 64,
    }
    gate._cell_bindings(
        bindings,
        scientific_plan_id=bindings["scientific_plan_id"],
        formal_execution_run_id=bindings["formal_execution_run_id"],
        execution_policy_sha256=bindings["execution_policy_sha256"],
        credential_epoch_binding_sha256=bindings["credential_epoch_binding_sha256"],
        pipeline_identity_sha256=bindings["pipeline_identity_sha256"],
    )
    for field in bindings:
        missing = {key: value for key, value in bindings.items() if key != field}
        with pytest.raises(PrerequisiteGateError, match="cell_execution_binding_mismatch"):
            gate._cell_bindings(
                missing,
                scientific_plan_id=bindings["scientific_plan_id"],
                formal_execution_run_id=bindings["formal_execution_run_id"],
                execution_policy_sha256=bindings["execution_policy_sha256"],
                credential_epoch_binding_sha256=bindings["credential_epoch_binding_sha256"],
                pipeline_identity_sha256=bindings["pipeline_identity_sha256"],
            )


def test_strict_json_rejects_duplicate_and_nonfinite(tmp_path: Path) -> None:
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"ok":true,"ok":true}', encoding="utf-8")
    with pytest.raises(PrerequisiteGateError, match="duplicate_json_key"):
        gate._json_document(duplicate, code="test_json")

    nonfinite = tmp_path / "nonfinite.json"
    nonfinite.write_text('{"value":NaN}', encoding="utf-8")
    with pytest.raises(PrerequisiteGateError, match="nonfinite_json_number"):
        gate._json_document(nonfinite, code="test_json")


def test_single_snapshot_rejects_named_path_replacement_without_leaking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    document = tmp_path / "document.json"
    replacement = tmp_path / "replacement.json"
    _write_json(document, {"value": "original-private-content"})
    _write_json(replacement, {"value": "replacement-private-content"})
    real_read = gate.os.read
    replaced = False

    def replacing_read(file_descriptor: int, count: int) -> bytes:
        nonlocal replaced
        if not replaced:
            replaced = True
            replacement.replace(document)
        return real_read(file_descriptor, count)

    monkeypatch.setattr(gate.os, "read", replacing_read)
    with pytest.raises(PrerequisiteGateError) as captured:
        gate._json_document(document, code="snapshot_path_replaced")

    assert captured.value.code == "snapshot_path_replaced"
    assert captured.value.__cause__ is None
    message = str(captured.value)
    assert str(tmp_path) not in message
    assert "private-content" not in message


def test_active_anchor_rejects_leaf_replacement_without_leaking(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    document = tmp_path / "document.json"
    replacement = tmp_path / "replacement.json"
    _write_json(document, {"value": "original-private-content"})
    _write_json(replacement, {"value": "replacement-private-content"})
    anchor = gate._safe_root(tmp_path)
    token = gate._ACTIVE_ROOT_ANCHORS.set((anchor,))
    real_read = gate.os.read
    replaced = False

    def replacing_read(file_descriptor: int, count: int) -> bytes:
        nonlocal replaced
        if not replaced:
            replaced = True
            replacement.replace(document)
        return real_read(file_descriptor, count)

    monkeypatch.setattr(gate.os, "read", replacing_read)
    try:
        with pytest.raises(PrerequisiteGateError) as captured:
            gate._json_document(document, code="anchored_leaf_replaced")
    finally:
        gate._ACTIVE_ROOT_ANCHORS.reset(token)
        anchor.close()

    assert replaced is True
    assert captured.value.code == "anchored_leaf_replaced"
    assert captured.value.__cause__ is None
    assert str(tmp_path) not in str(captured.value)
    assert "private-content" not in str(captured.value)


def test_verify_rejects_run_root_swap_after_entry_anchor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _build_root_level_serial_bundle(tmp_path)
    root = fixture["root"]
    alternate = tmp_path / "alternate-run"
    displaced = tmp_path / "displaced-run"
    shutil.copytree(root, alternate)
    real_inventory = gate._directory_inventory
    swapped = False

    def swapping_inventory(path: Path, *, code: str) -> set[str]:
        nonlocal swapped
        if not swapped and path == root:
            swapped = True
            root.rename(displaced)
            alternate.rename(root)
        return real_inventory(path, code=code)

    monkeypatch.setattr(gate, "_directory_inventory", swapping_inventory)
    monkeypatch.setattr(gate, "_verify_cell", _complete_cell)
    with pytest.raises(PrerequisiteGateError) as captured:
        verify_and_build_prerequisite_receipt(
            "smoke",
            fixture["target_design"],
            root,
            expected_credential_epoch_binding=fixture["credential"],
            expected_execution_policy=fixture["execution_policy"],
            expected_tasks_sha256=TASKS_SHA256,
            expected_base_commit=BASE_COMMIT,
            expected_grader_runtime=GRADER,
            expected_codex_sha256=CODEX_SHA256,
            expected_codex_version=CODEX_VERSION,
            expected_pipeline_identity_sha256=PIPELINE_SHA256,
            predecessor_design_path=fixture["design_path"],
        )

    assert swapped is True
    assert captured.value.code == "predecessor_root_replaced"
    assert str(tmp_path) not in str(captured.value)


def test_verify_allows_unrelated_sibling_churn_in_named_ancestor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fixture = _build_root_level_serial_bundle(tmp_path)
    root = fixture["root"]
    unrelated = tmp_path / "unrelated-sibling"
    real_inventory = gate._directory_inventory
    churned = False

    def churning_inventory(path: Path, *, code: str) -> set[str]:
        nonlocal churned
        if not churned and path == root:
            churned = True
            unrelated.mkdir()
            unrelated.rmdir()
        return real_inventory(path, code=code)

    monkeypatch.setattr(gate, "_directory_inventory", churning_inventory)
    monkeypatch.setattr(gate, "_verify_cell", _complete_cell)
    receipt = verify_and_build_prerequisite_receipt(
        "smoke",
        fixture["target_design"],
        root,
        expected_credential_epoch_binding=fixture["credential"],
        expected_execution_policy=fixture["execution_policy"],
        expected_tasks_sha256=TASKS_SHA256,
        expected_base_commit=BASE_COMMIT,
        expected_grader_runtime=GRADER,
        expected_codex_sha256=CODEX_SHA256,
        expected_codex_version=CODEX_VERSION,
        expected_pipeline_identity_sha256=PIPELINE_SHA256,
        predecessor_design_path=fixture["design_path"],
    )

    assert churned is True
    assert receipt["gate_result"]["passed"] is True


def test_verify_rejects_named_ancestor_directory_swap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    published = tmp_path / "published"
    published.mkdir()
    fixture = _build_root_level_serial_bundle(published)
    root = fixture["root"]
    alternate = tmp_path / "alternate-published"
    displaced = tmp_path / "displaced-published"
    shutil.copytree(published, alternate)
    real_inventory = gate._directory_inventory
    swapped = False

    def swapping_inventory(path: Path, *, code: str) -> set[str]:
        nonlocal swapped
        if not swapped and path == root:
            swapped = True
            published.rename(displaced)
            alternate.rename(published)
        return real_inventory(path, code=code)

    monkeypatch.setattr(gate, "_directory_inventory", swapping_inventory)
    monkeypatch.setattr(gate, "_verify_cell", _complete_cell)
    with pytest.raises(PrerequisiteGateError) as captured:
        verify_and_build_prerequisite_receipt(
            "smoke",
            fixture["target_design"],
            root,
            expected_credential_epoch_binding=fixture["credential"],
            expected_execution_policy=fixture["execution_policy"],
            expected_tasks_sha256=TASKS_SHA256,
            expected_base_commit=BASE_COMMIT,
            expected_grader_runtime=GRADER,
            expected_codex_sha256=CODEX_SHA256,
            expected_codex_version=CODEX_VERSION,
            expected_pipeline_identity_sha256=PIPELINE_SHA256,
            predecessor_design_path=fixture["design_path"],
        )

    assert swapped is True
    assert captured.value.code == "predecessor_root_replaced"
    assert str(tmp_path) not in str(captured.value)


def test_root_and_cell_leaf_symlinks_fail_without_leaking_paths(tmp_path: Path) -> None:
    root = tmp_path / "run"
    root.mkdir()
    real_index = tmp_path / "real-index.json"
    _write_json(real_index, {"status": "private-root-content"})
    index_link = root / "index.json"
    index_link.symlink_to(real_index)
    with pytest.raises(PrerequisiteGateError) as root_error:
        gate._directory_inventory(root, code="root_leaf_unsafe")
    assert root_error.value.code == "root_leaf_unsafe"

    cell = tmp_path / "cell"
    cell.mkdir()
    real_leaf = tmp_path / "real-cell.json"
    _write_json(real_leaf, {"status": "private-cell-content"})
    cell_link = cell / "cell.json"
    cell_link.symlink_to(real_leaf)
    with pytest.raises(PrerequisiteGateError) as cell_error:
        gate._json_document(cell_link, code="cell_leaf_unsafe")
    assert cell_error.value.code == "cell_leaf_unsafe"

    for error in (root_error.value, cell_error.value):
        message = str(error)
        assert str(tmp_path) not in message
        assert "private-" not in message


def test_root_and_design_symlinks_fail_closed(tmp_path: Path) -> None:
    real_root = tmp_path / "real-root"
    real_root.mkdir()
    root_link = tmp_path / "root-link"
    root_link.symlink_to(real_root, target_is_directory=True)
    with pytest.raises(PrerequisiteGateError, match="predecessor_root_symlink"):
        gate._safe_root(root_link)

    design = tmp_path / "design.json"
    _write_json(design, _serial_design())
    design_link = tmp_path / "design-link.json"
    design_link.symlink_to(design)
    with pytest.raises(PrerequisiteGateError, match="predecessor_design_symlink"):
        gate._design_document(
            "serial",
            expected_sha256=_hash(design),
            predecessor_design_path=design_link,
        )


def _selection_fixture() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    candidate_ids = [f"candidate-{ordinal}" for ordinal in range(4)]
    numbers = [100, 100, 100, 100]
    candidates = []
    for candidate_id, number in zip(candidate_ids, numbers, strict=True):
        candidates.append(
            {
                "candidate_id": candidate_id,
                "ok": True,
                "number": number,
                "artifact": {
                    "ok": True,
                    "patch_file": f"patches/{candidate_id}.patch",
                    "patch_sha256": hashlib.sha256(candidate_id.encode()).hexdigest(),
                },
            }
        )
    selection = nested_prefix_telemetry(
        numbers,
        maximum=1000,
        trial_id="trial-selection-test",
        candidate_ids=candidate_ids,
        tie_seed=42,
    )
    selection.update(
        {
            "protocol": "primary",
            "selection_applicable": True,
            "unavailable_reason": None,
        }
    )
    winners: list[dict[str, Any]] = []
    protected: set[str] = set()
    by_id = {candidate["candidate_id"]: candidate for candidate in candidates}
    for prefix in selection["prefixes"]:
        for selector_name in ("minimum", "beauty"):
            winner = prefix["selectors"][selector_name]["winner"]
            assert winner is not None
            candidate = by_id[winner["candidate_id"]]
            protected.add(winner["candidate_id"])
            winners.append(
                {
                    "n": prefix["n"],
                    "selector": selector_name,
                    "candidate_id": winner["candidate_id"],
                    "number": winner["number"],
                    "patch_file": candidate["artifact"]["patch_file"],
                    "patch_sha256": candidate["artifact"]["patch_sha256"],
                }
            )
    selection["winner_artifacts"] = winners
    selection["protected_candidate_ids"] = [
        candidate_id for candidate_id in candidate_ids if candidate_id in protected
    ]
    return candidates, selection


def test_fully_resealed_fake_selector_disagreement_is_recomputed(tmp_path: Path) -> None:
    candidates, selection = _selection_fixture()
    candidate_ids = [candidate["candidate_id"] for candidate in candidates]
    gate._recompute_selection(
        selection,
        protocol="primary",
        maximum=1000,
        trial_id="trial-selection-test",
        effective_seed=42,
        candidate_ids=candidate_ids,
        candidates=candidates,
    )

    # The actual n=4 selectors agree. Forge a different minimum winner, update
    # the dependent winner/protected aliases, then consistently reseal the
    # public selection and trial alias. Independent recomputation still rejects
    # it; hash self-consistency cannot manufacture a disagreement.
    forged = json.loads(json.dumps(selection))
    prefix = next(item for item in forged["prefixes"] if item["n"] == 4)
    assert prefix["selectors_equivalent"] is True
    prefix["selectors"]["minimum"]["winner"] = {
        "candidate_id": "candidate-0",
        "number": 100,
    }
    prefix["selectors_equivalent"] = False
    minimum_artifact = next(
        item
        for item in forged["winner_artifacts"]
        if item["n"] == 4 and item["selector"] == "minimum"
    )
    minimum_artifact.update(
        {
            "candidate_id": "candidate-0",
            "patch_file": "patches/candidate-0.patch",
            "patch_sha256": hashlib.sha256(b"candidate-0").hexdigest(),
        }
    )
    forged["protected_candidate_ids"] = sorted({*forged["protected_candidate_ids"], "candidate-0"})
    selection_path = tmp_path / "selection.json"
    _write_json(selection_path, forged)
    trial_path = tmp_path / "trial.json"
    _write_json(
        trial_path,
        {
            "selection": forged,
            "selection_artifact": {
                "file": "selection.json",
                "sha256": _hash(selection_path),
            },
        },
    )
    resealed = json.loads(selection_path.read_text(encoding="utf-8"))
    assert json.loads(trial_path.read_text(encoding="utf-8"))["selection"] == resealed
    with pytest.raises(PrerequisiteGateError, match="selection_recomputation_mismatch"):
        gate._recompute_selection(
            resealed,
            protocol="primary",
            maximum=1000,
            trial_id="trial-selection-test",
            effective_seed=42,
            candidate_ids=candidate_ids,
            candidates=candidates,
        )


def _retention_fixture(cell_root: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    candidate_id = "candidate-retention"
    patch_sha = "1" * 64
    metadata_sha = "2" * 64
    trial_sha = "3" * 64
    grade_sha = "4" * 64
    analysis_sha = "5" * 64
    trial = {
        "candidate_order": [candidate_id],
        "candidates": [
            {
                "candidate_id": candidate_id,
                "artifact": {
                    "base_commit": BASE_COMMIT,
                    "head_commit": "6" * 40,
                    "patch_sha256": patch_sha,
                },
            }
        ],
    }
    selection = {"prefixes": []}
    bundle = {
        "schema_version": 1,
        "storage": "public_cell",
        "files": [],
        "patches": [
            {
                "candidate_id": candidate_id,
                "metadata_sha256": metadata_sha,
            }
        ],
    }
    policy = {
        "scope": "per_cell_after_all_candidates",
        "timing": "after_patch_export_grader_analysis_and_public_execution_bundle",
        "cleanup_before_grading_allowed": False,
        "structured_arms": "union_of_all_nested_minimum_and_beauty_winners",
        "vanilla": "candidate_order_first_auditable_reference",
        "applied_rule": {
            "kind": "vanilla_reference",
            "rule": "candidate_order_first",
            "selector_applicable": False,
        },
    }
    prerequisites = {
        "patch_export": {
            "complete": True,
            "candidate_count": 1,
            "trial_sha256": trial_sha,
        },
        "grader": {
            "complete": True,
            "all_candidates_graded": True,
            "grade_sha256": grade_sha,
        },
        "analysis": {"complete": True, "analysis_sha256": analysis_sha},
        "public_execution_bundle": {
            "published": True,
            "bundle_sha256": hashlib.sha256(gate._canonical_json(bundle)).hexdigest(),
            "private_public_hashes_equal": True,
        },
    }
    plan_candidate = {
        "candidate_id": candidate_id,
        "disposition": "retain",
        "roles": [{"kind": "vanilla_reference", "candidate_order_position": 0}],
        "base_commit": BASE_COMMIT,
        "head_commit": "6" * 40,
        "patch_sha256": patch_sha,
        "metadata_sha256": metadata_sha,
    }
    plan = {
        "schema_version": 1,
        "kind": "keynespatch_v3_worktree_retention_plan",
        "status": "ready",
        "trial_id": "trial-retention",
        "protocol": "vanilla",
        "candidate_order": [candidate_id],
        "policy": policy,
        "prerequisites": prerequisites,
        "precleanup": {
            "all_candidate_worktrees_verified": True,
            "verified_candidate_count": 1,
        },
        "retained_candidate_ids": [candidate_id],
        "removed_candidate_ids": [],
        "candidates": [plan_candidate],
        "absolute_paths_recorded": False,
    }
    plan_path = cell_root / "retention-plan.json"
    _write_json(plan_path, plan)
    evidence = {
        "schema_version": 1,
        "kind": "keynespatch_v3_worktree_retention_evidence",
        "status": "completed",
        "trial_id": "trial-retention",
        "protocol": "vanilla",
        "plan": {
            "file": "retention-plan.json",
            "sha256": _hash(plan_path),
            "public_private_content_equal": True,
        },
        "policy": policy,
        "prerequisites": prerequisites,
        "retained_candidate_ids": [candidate_id],
        "removed_candidate_ids": [],
        "candidates": [
            {
                **plan_candidate,
                "precleanup_verified": True,
                "final_state": "retained_verified",
            }
        ],
        "resume_verification": {
            "retained_worktrees_reverified": True,
            "removed_worktrees_absent_and_unregistered": True,
        },
        "absolute_paths_recorded": False,
    }
    evidence_path = cell_root / "retention.json"
    _write_json(evidence_path, evidence)
    artifacts = {
        "grade": {"file": "grade.json", "sha256": grade_sha},
        "analysis": {"file": "analysis.json", "sha256": analysis_sha},
        "worktree_retention": {
            "schema_version": 1,
            "plan": {
                "file": "retention-plan.json",
                "sha256": _hash(plan_path),
                "storage": "public_cell_and_private_execution_root",
            },
            "evidence": {
                "file": "retention.json",
                "sha256": _hash(evidence_path),
                "storage": "public_cell_and_private_execution_root",
            },
            "public_private_hashes_equal": True,
        },
    }
    inputs = {
        "descriptor": {"trial_id": "trial-retention", "protocol": "vanilla"},
        "trial": trial,
        "selection": selection,
        "bundle": bundle,
        "trial_sha256": trial_sha,
    }
    return artifacts, inputs


def test_fully_resealed_retention_tamper_is_recomputed(tmp_path: Path) -> None:
    artifacts, inputs = _retention_fixture(tmp_path)
    gate._verify_retention_artifacts(tmp_path, artifacts=artifacts, **inputs)

    plan_path = tmp_path / "retention-plan.json"
    evidence_path = tmp_path / "retention.json"
    forged_plan = json.loads(plan_path.read_text(encoding="utf-8"))
    forged_plan["candidates"][0]["disposition"] = "remove"
    forged_plan["retained_candidate_ids"] = []
    forged_plan["removed_candidate_ids"] = ["candidate-retention"]
    _write_json(plan_path, forged_plan)
    forged_evidence = json.loads(evidence_path.read_text(encoding="utf-8"))
    forged_evidence["plan"]["sha256"] = _hash(plan_path)
    forged_evidence["candidates"][0]["disposition"] = "remove"
    forged_evidence["candidates"][0]["final_state"] = "removed_verified_absent"
    forged_evidence["retained_candidate_ids"] = []
    forged_evidence["removed_candidate_ids"] = ["candidate-retention"]
    _write_json(evidence_path, forged_evidence)
    artifacts["worktree_retention"]["plan"]["sha256"] = _hash(plan_path)
    artifacts["worktree_retention"]["evidence"]["sha256"] = _hash(evidence_path)

    with pytest.raises(PrerequisiteGateError, match="retention_plan_recomputation_mismatch"):
        gate._verify_retention_artifacts(tmp_path, artifacts=artifacts, **inputs)
