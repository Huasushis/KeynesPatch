from __future__ import annotations

import contextlib
import hashlib
import json
import subprocess
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

import runner.v3_pilot as pilot_module
from runner.formal_evidence import FORMAL_EVIDENCE_SCHEMA_VERSION
from runner.oauth_profile import (
    OAuthProfileBusyError,
    locked_oauth_profile,
    run_device_login,
    validate_oauth_profile,
)
from runner.protocol_attestation import RAW_HASH_FIELDS, build_protocol_attestation
from runner.quixbugs import preflight_grader_runtime
from runner.selectors import nested_prefix_telemetry
from runner.v3_gate import build_prerequisite_contract
from runner.v3_orchestrator import (
    OrchestrationError,
    OrchestratorConfig,
    build_plan,
    derive_effective_seed,
)
from runner.v3_orchestrator import (
    orchestrate as orchestrate_trial,
)
from runner.v3_pilot import (
    PilotConfig,
    PilotError,
    build_pilot_plan,
    load_pilot_design,
    run_pilot,
)
from runner.worktrees import create_detached_worktrees, export_candidate_patch, freeze_base


def _git(repository: Path, *args: str) -> str:
    process = subprocess.run(
        ("git", "-C", str(repository), *args),
        check=True,
        capture_output=True,
        text=True,
    )
    return process.stdout.strip()


def _repository(tmp_path: Path) -> tuple[Path, str]:
    repository = tmp_path / "sanitized-base"
    repository.mkdir(mode=0o700)
    _git(repository, "init", "-q")
    _git(repository, "config", "user.name", "Pilot Test")
    _git(repository, "config", "user.email", "pilot@example.invalid")
    (repository / "program.py").write_text("def answer():\n    return 0\n", encoding="utf-8")
    _git(repository, "add", "program.py")
    _git(repository, "commit", "-qm", "frozen base")
    return repository, _git(repository, "rev-parse", "HEAD")


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _frozen_tasks(tmp_path: Path, commit: str) -> tuple[Path, dict[str, Any]]:
    prompt = "Fix the defect in program.py and run the focused test."
    task = {
        "task_id": "GCD",
        "task_prompt": prompt,
        "task_prompt_sha256": _sha256_text(prompt),
        "base_commit": commit,
        "program_path": "python_programs/gcd.py",
        "pytest_target": "python_testcases/test_gcd.py",
        "program_sha256": "1" * 64,
        "pytest_target_sha256": "2" * 64,
        "protected_tree_sha256": "3" * 64,
        "immutable_tree_sha256": "4" * 64,
    }
    document = {
        "schema_version": 1,
        "benchmark": "QuixBugs",
        "sample_size": 1,
        "base_commit": commit,
        "source_provenance": {
            "repository_url": "https://example.invalid/quixbugs-test.git",
            "commit": "a" * 40,
            "commit_verified": True,
            "working_tree_clean": True,
            "expected_sanitized_base_commit": commit,
            "canonical": True,
        },
        "tasks": [task],
    }
    path = tmp_path / "frozen.tasks.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return path, document


def _write_design(tmp_path: Path, cells: list[dict[str, Any]]) -> Path:
    design = {
        "schema_version": 1,
        "benchmark": "QuixBugs",
        "design_name": "quixbugs-v3-serial-coding-smoke",
        "design_kind": "screening",
        "description": "A test-only screening design, not a benchmark estimate.",
        "model": "gpt-5.6-luna",
        "effort": "max",
        "physical_concurrency": 2,
        "turn_timeout_seconds": 30,
        "usage_timeout_seconds": 5,
        "grade_timeout_seconds": 2,
        "transport_proxy_policy": "require-lowercase-http-and-https",
        "prerequisite": build_prerequisite_contract("serial"),
        "cells": cells,
    }
    path = tmp_path / "design.json"
    path.write_text(json.dumps(design), encoding="utf-8")
    return path


def _cell(protocol: str, *, pool_size: int = 2, maximum: int = 100) -> dict[str, Any]:
    return {
        "task_id": "GCD",
        "protocol": protocol,
        "M": maximum,
        "pool_size": pool_size,
        "seed": 17,
        "replicate": 0,
    }


def _hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _private_work_root(config: PilotConfig) -> Path:
    return (
        config.work_dir
        if config.work_dir is not None
        else config.output_dir.parent / f".{config.output_dir.name}.keynespatch-private"
    )


def _formal_preflight_document() -> dict[str, Any]:
    return {
        "schema_version": FORMAL_EVIDENCE_SCHEMA_VERSION,
        "ok": True,
        "account": {"available": True, "count": 1, "type_verified": True},
        "instruction_sources": {
            "count": 0,
            "files": [],
            "scope_counts": {"workspace": 0},
        },
    }


def test_public_boundary_allows_only_numeric_workspace_scope_counts() -> None:
    pilot_module._assert_public({"scope_counts": {"workspace": 0}})

    for private_value in ("relative/private/path", {"path": "relative/private/path"}, False):
        with pytest.raises(PilotError, match="private field 'workspace'"):
            pilot_module._assert_public({"workspace": private_value})


def _finalized_oauth_profile(
    tmp_path: Path,
    profile: Path,
) -> tuple[Path, Path, str, str]:
    codex = tmp_path / "fake-pinned-codex"
    if not codex.exists():
        codex.write_text(
            "#!/bin/sh\n"
            'if [ "$1" = "--version" ]; then\n'
            "  printf 'codex-cli 0.149.0\\n'\n"
            "  exit 0\n"
            "fi\n"
            "umask 077\n"
            "printf '{}' > \"$CODEX_HOME/auth.json\"\n",
            encoding="utf-8",
        )
        codex.chmod(0o755)
    codex_sha256 = _hash(codex)
    codex_version = "codex-cli 0.149.0"
    if profile.exists():
        validate_oauth_profile(profile)
        return profile, codex, codex_sha256, codex_version
    run_device_login(
        profile,
        codex=str(codex),
        expected_codex_sha256=codex_sha256,
        expected_codex_version=codex_version,
        base_env={
            "HOME": str(tmp_path / "test-home"),
            "PATH": str(codex.parent),
            "http_proxy": "http://proxy.invalid",
            "https_proxy": "http://proxy.invalid",
        },
    )
    return profile, codex, codex_sha256, codex_version


class FakeExecution:
    def __init__(self) -> None:
        self.protocol_calls: list[str] = []
        self.graded_ids: list[list[str]] = []

    async def orchestrate(self, config: OrchestratorConfig) -> dict[str, Any]:
        self.protocol_calls.append(config.protocol)
        preview = build_plan(config)
        output = config.output_dir
        output.mkdir(parents=True)
        (output / "patches").mkdir()
        candidate_ids = preview["candidate_ids"]
        base = freeze_base(config.base_repo, config.base_commit)
        worktrees = create_detached_worktrees(
            base,
            output / "worktrees",
            candidate_ids,
        )
        worktrees_by_id = {candidate.candidate_id: candidate for candidate in worktrees}
        numbers = [10 + ordinal * 30 for ordinal in range(config.pool_size)]
        if config.protocol == "vanilla":
            selected_numbers: list[int | None] = [None] * config.pool_size
        else:
            selected_numbers = numbers
        selection = nested_prefix_telemetry(
            selected_numbers,
            maximum=config.maximum,
            trial_id=preview["trial_id"],
            candidate_ids=candidate_ids,
            tie_seed=config.seed,
        )
        selection.update(
            {
                "protocol": config.protocol,
                "selection_applicable": config.protocol != "vanilla",
                "unavailable_reason": (
                    "vanilla_has_no_number" if config.protocol == "vanilla" else None
                ),
                "winner_artifacts": [],
                "protected_candidate_ids": candidate_ids,
            }
        )
        (output / "manifest.json").write_text(
            json.dumps({**preview, "dry_run": False}),
            encoding="utf-8",
        )
        (output / "selection.json").write_text(json.dumps(selection), encoding="utf-8")
        records: list[dict[str, Any]] = []
        checkpoint_lines: list[str] = []
        for ordinal, candidate_id in enumerate(candidate_ids):
            candidate = worktrees_by_id[candidate_id]
            (candidate.path / "program.py").write_text(
                f"def answer():\n    return {ordinal + 1}\n",
                encoding="utf-8",
            )
            patch_artifact = export_candidate_patch(base, candidate, output / "patches")
            record: dict[str, Any] = {
                "schema_version": 1,
                "candidate_id": candidate_id,
                "trial_ordinal": ordinal,
                "ok": True,
                "token_usage": {
                    "total": {
                        "totalTokens": 100 + ordinal,
                        "inputTokens": 70,
                        "outputTokens": 20,
                        "reasoningOutputTokens": 10,
                    }
                },
                "item_type_counts": {
                    "commandExecution": 1,
                    "agentMessage": 1,
                    "reasoning": 2,
                },
                "trajectory": {"instruction_sources": []},
                "wall_s": 0.25 + ordinal,
                "patch_sha256": patch_artifact.patch_sha256,
                "patch_file": f"patches/{candidate_id}.patch",
                "patch_bytes": patch_artifact.patch_bytes,
                "artifact": {
                    "ok": True,
                    "patch_file": f"patches/{candidate_id}.patch",
                    "metadata_file": f"patches/{candidate_id}.json",
                    "patch_sha256": patch_artifact.patch_sha256,
                    "patch_bytes": patch_artifact.patch_bytes,
                    "base_commit": preview["base"]["commit"],
                    "head_commit": preview["base"]["commit"],
                },
            }
            if config.protocol != "vanilla":
                record["number"] = numbers[ordinal]
            records.append(record)
            checkpoint_lines.append(json.dumps(record, sort_keys=True))
        checkpoint_path = output / "candidate-checkpoints.jsonl"
        checkpoint_path.write_text("\n".join(checkpoint_lines) + "\n", encoding="utf-8")
        trial = {
            "schema_version": 1,
            "trial_id": preview["trial_id"],
            "status": "completed",
            "manifest": {"file": "manifest.json", "sha256": _hash(output / "manifest.json")},
            "checkpoint": {
                "file": "candidate-checkpoints.jsonl",
                "sha256": _hash(checkpoint_path),
            },
            "selection_artifact": {
                "file": "selection.json",
                "sha256": _hash(output / "selection.json"),
            },
            "selection": selection,
            "candidate_order": candidate_ids,
            "candidates": records,
        }
        (output / "trial.json").write_text(json.dumps(trial), encoding="utf-8")
        return trial

    def grade(
        self,
        candidates: Mapping[str, Path],
        task: Mapping[str, Any],
        checkpoint_path: Path,
        *,
        timeout_seconds: float,
    ) -> dict[str, Any]:
        candidate_ids = list(candidates)
        self.graded_ids.append(candidate_ids)
        assert all(path.is_dir() for path in candidates.values())
        grader_identity = preflight_grader_runtime().to_public_dict()
        results = [
            {
                "candidate_id": candidate_id,
                "task_id": task["task_id"],
                "status": "pass" if ordinal % 2 else "fail",
                "returncode": 0 if ordinal % 2 else 1,
                "duration_seconds": 0.1,
                "timeout": False,
                "timeout_seconds": timeout_seconds,
                "grader": grader_identity,
            }
            for ordinal, candidate_id in enumerate(candidate_ids)
        ]
        document = {
            "schema_version": 2,
            "benchmark": "QuixBugs",
            "task_id": task["task_id"],
            "base_commit": task["base_commit"],
            "task_prompt_sha256": task["task_prompt_sha256"],
            "candidate_count": len(candidate_ids),
            "candidate_ids": candidate_ids,
            "all_candidates_graded": True,
            "timeout_seconds": timeout_seconds,
            "grader": grader_identity,
            "status_counts": {
                "pass": sum(item["status"] == "pass" for item in results),
                "fail": sum(item["status"] == "fail" for item in results),
                "timeout": 0,
                "infra": 0,
            },
            "results": results,
        }
        checkpoint_path.write_text(json.dumps(document), encoding="utf-8")
        return document


class DurableAbortExecution:
    def __init__(
        self,
        *,
        close_fails: bool = False,
        error_code: str = "app_server_timeout",
        error_stage: str = "turn_completion",
        connection_state: str | None = "connection_uncertain",
    ) -> None:
        self.close_fails = close_fails
        self.error_code = error_code
        self.error_stage = error_stage
        self.connection_state = connection_state
        self.calls = 0
        self.grade_calls = 0

    async def orchestrate(self, config: OrchestratorConfig) -> dict[str, Any]:
        self.calls += 1
        close_fails = self.close_fails
        error_code = self.error_code
        error_stage = self.error_stage
        connection_state = self.connection_state
        attestation = build_protocol_attestation(
            task=config.task_prompt,
            protocol=config.protocol,
            maximum=config.maximum,
            candidate_count=config.pool_size,
        )

        class Client:
            async def close(self) -> None:
                if close_fails:
                    raise RuntimeError(
                        "private close failure /absolute/private/path account@example.invalid"
                    )

        async def timed_out_runner(_client: object, **_kwargs: Any) -> dict[str, Any]:
            error = {
                "code": error_code,
                "stage": error_stage,
                "message": "private timeout detail",
            }
            if connection_state is not None:
                error["connection_state"] = connection_state
            return {
                "schema_version": 1,
                "ok": False,
                "protocol": config.protocol,
                "maximum": config.maximum if config.protocol != "vanilla" else None,
                **{field: attestation[field] for field in RAW_HASH_FIELDS},
                "instruction_sources": [],
                "error": error,
            }

        return await orchestrate_trial(
            config,
            client=Client(),
            trajectory_runner=timed_out_runner,
        )

    def forbidden_grade(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
        self.grade_calls += 1
        raise AssertionError("an aborted cell must never be graded")


class DurablePreflightAbortExecution:
    def __init__(self, *, policy_rejection: bool) -> None:
        self.policy_rejection = policy_rejection
        self.calls = 0
        self.trajectory_calls = 0
        self.grade_calls = 0

    async def orchestrate(self, config: OrchestratorConfig) -> dict[str, Any]:
        self.calls += 1

        class Client:
            async def close(self) -> None:
                return None

        async def failing_preflight(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
            if self.policy_rejection:
                raise OrchestrationError("private policy detail")
            raise RuntimeError("private transport detail")

        async def forbidden_trajectory(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
            self.trajectory_calls += 1
            raise AssertionError("trajectory must not start after a failed preflight")

        return await orchestrate_trial(
            config,
            client=Client(),
            preflight_required=True,
            preflight_runner=failing_preflight,
            trajectory_runner=forbidden_trajectory,
        )

    def forbidden_grade(self, *_args: Any, **_kwargs: Any) -> dict[str, Any]:
        self.grade_calls += 1
        raise AssertionError("a preflight-aborted cell must never be graded")


def _config(
    tmp_path: Path,
    repository: Path,
    design_path: Path,
    tasks_path: Path,
    **overrides: Any,
) -> PilotConfig:
    oauth_profile = tmp_path / "dedicated-oauth-profile"
    oauth_profile, codex, codex_sha256, codex_version = _finalized_oauth_profile(
        tmp_path,
        oauth_profile,
    )
    values: dict[str, Any] = {
        "design_path": design_path,
        "tasks_path": tasks_path,
        "base_repo": repository,
        "output_dir": tmp_path / "pilot-output",
        "oauth_profile": oauth_profile,
        "codex": str(codex),
        "expected_codex_sha256": codex_sha256,
        "expected_codex_version": codex_version,
    }
    values.update(overrides)
    return PilotConfig(**values)


def test_dry_plan_is_write_free_and_contains_only_hash_of_prompt(tmp_path: Path) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("vanilla"), _cell("primary")])
    config = _config(
        tmp_path,
        repository,
        design_path,
        tasks_path,
        oauth_profile=None,
        dry_run=True,
    )

    plan = build_pilot_plan(config, frozen_loader=lambda _: tasks)

    assert plan["status"] == "planned"
    assert plan["cell_count"] == 2
    assert plan["generation_turn_count"] == 4
    assert plan["runtime"]["cell_execution"] == "serial_in_frozen_order"
    assert plan["cells"][0]["physical_concurrency"] == 2
    assert plan["scientific_plan_id"].startswith("science-")
    assert plan["scientific_identity"]["scientific_plan_id"] == plan["scientific_plan_id"]
    assert plan["formal_execution_identity"] is None
    assert plan["formal_execution_run_id"] is None
    assert plan["run_id"] is None
    assert plan["credential_epoch_binding"] is None
    assert plan["prerequisite_receipt"] is None
    assert plan["protocol_suite_revision"] == "same-turn-v3-self-risk-3"
    assert plan["cells"][0]["scientific_plan_id"] == plan["scientific_plan_id"]
    assert plan["cells"][0]["formal_execution_run_id"] is None
    assert plan["cells"][0]["credential_epoch_binding_sha256"] is None
    assert plan["cells"][0]["protocol_attestation"]["protocol"] == "vanilla"
    assert not config.output_dir.exists()
    serialized = json.dumps(plan, sort_keys=True)
    assert tasks["tasks"][0]["task_prompt"] not in serialized
    assert str(tmp_path) not in serialized
    assert '"task_prompt"' not in serialized

    different_runtime = replace(
        config,
        oauth_profile=tmp_path / "other-unread-profile",
        expected_codex_sha256=None,
        expected_codex_version=None,
    )
    repeated = build_pilot_plan(different_runtime, frozen_loader=lambda _: tasks)
    assert repeated["scientific_identity"] == plan["scientific_identity"]
    assert repeated["scientific_plan_id"] == plan["scientific_plan_id"]
    assert repeated["run_id"] is None
    assert repeated["formal_execution_run_id"] is None


def test_batch_grades_every_candidate_and_aggregates_in_frozen_ordinal_order(
    tmp_path: Path,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("vanilla"), _cell("primary")])
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()

    index = run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        orchestrator_runner=fake.orchestrate,
        grader_runner=fake.grade,
    )

    assert fake.protocol_calls == ["vanilla", "primary"]
    assert [len(ids) for ids in fake.graded_ids] == [2, 2]
    assert index["status"] == "completed"
    assert index["cell_count"] == 2
    assert index["candidate_count"] == 4
    assert index["run_id"].startswith("diagnostic-")
    assert index["formal_execution_identity"] is None
    assert index["formal_execution_run_id"] is None
    assert index["credential_epoch_binding"] is None
    manifest_path = config.output_dir / "run-manifest.json"
    assert index["manifest"] == {
        "file": "run-manifest.json",
        "sha256": _hash(manifest_path),
    }
    manifest_identity = json.loads(manifest_path.read_text(encoding="utf-8"))
    for field in pilot_module._ROOT_IDENTITY_FIELDS:
        assert index[field] == manifest_identity[field]
    aggregate = json.loads((config.output_dir / "aggregate.json").read_text())
    assert [item["global_ordinal"] for item in aggregate["running_number_series"]] == list(range(4))
    assert [item["number"] for item in aggregate["running_number_series"]] == [
        None,
        None,
        10,
        40,
    ]
    assert [item["cell_cumulative_number_mean"] for item in aggregate["running_number_series"]] == [
        None,
        None,
        10,
        25,
    ]
    assert [
        item["stratum_cumulative_number_mean"] for item in aggregate["running_number_series"]
    ] == [None, None, 10, 25]
    assert [item["normalized_number"] for item in aggregate["running_number_series"]] == [
        None,
        None,
        0.1,
        0.4,
    ]
    assert [item["cell_mean_delta"] for item in aggregate["running_number_series"]] == [
        None,
        None,
        None,
        15,
    ]
    assert [item["stratum_mean_delta"] for item in aggregate["running_number_series"]] == [
        None,
        None,
        None,
        15,
    ]
    assert [
        item["stratum_normalized_cumulative_number_mean"]
        for item in aggregate["running_number_series"]
    ] == [None, None, 0.1, 0.25]
    assert [
        item["stratum_normalized_mean_delta"] for item in aggregate["running_number_series"]
    ] == [None, None, None, 0.15]
    total_token_series = [
        item["cumulative_token_usage"]["total_tokens"]
        for item in aggregate["running_number_series"]
    ]
    assert [item["reported_value"] for item in total_token_series] == [100, 101, 100, 101]
    assert [item["reported_count"] for item in total_token_series] == [1, 2, 3, 4]
    assert [item["missing_count"] for item in total_token_series] == [0, 0, 0, 0]
    assert [item["cumulative_sum"] for item in total_token_series] == [100, 201, 301, 402]
    assert [item["running_mean"] for item in total_token_series] == [
        100,
        100.5,
        pytest.approx(301 / 3),
        100.5,
    ]
    assert [item["cell"]["assigned_count"] for item in total_token_series] == [1, 2, 1, 2]
    assert aggregate["running_mean_policy"] == ("separate_by_protocol_and_M_never_mix_probe_scales")
    assert len(aggregate["primary_vanilla_comparisons"]) == 1
    assert aggregate["primary_vanilla_comparisons"][0]["comparison"]["estimand"].startswith(
        "descriptive_"
    )
    for indexed_cell in index["cells"]:
        cell_root = config.output_dir / "cells" / indexed_cell["cell_id"]
        for name in ("grade.json", "analysis.json"):
            artifact = json.loads((cell_root / name).read_text(encoding="utf-8"))
            assert artifact["protocol_attestation"] == indexed_cell["protocol_attestation"]
            for field in (
                "scientific_plan_id",
                "formal_execution_run_id",
                "execution_policy_sha256",
                "credential_epoch_binding_sha256",
                "pipeline_identity_sha256",
            ):
                assert artifact[field] == indexed_cell[field]

    public = "\n".join(
        path.read_text(encoding="utf-8")
        for path in config.output_dir.rglob("*")
        if path.is_file() and path.suffix in {".json", ".jsonl"}
    )
    assert tasks["tasks"][0]["task_prompt"] not in public
    assert str(tmp_path) not in public
    for key in ('"summary"', '"stdout"', '"stderr"'):
        assert key not in public
    assert '"reasoning_tokens"' in public
    assert not list(config.output_dir.rglob(".git"))


def test_stage_running_mean_continues_across_cells_in_the_same_probe_stratum(
    tmp_path: Path,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    first = _cell("primary")
    second = {**_cell("primary"), "replicate": 1}
    design_path = _write_design(tmp_path, [first, second])
    config = _config(tmp_path, repository, design_path, tasks_path)

    run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        orchestrator_runner=FakeExecution().orchestrate,
        grader_runner=FakeExecution().grade,
    )

    aggregate = json.loads((config.output_dir / "aggregate.json").read_text())
    running = aggregate["running_number_series"]
    assert [item["number"] for item in running] == [10, 40, 10, 40]
    assert [item["cell_mean_delta"] for item in running] == [None, 15, None, 15]
    assert [item["stratum_cumulative_number_mean"] for item in running] == [10, 25, 20, 25]
    assert [item["stratum_mean_delta"] for item in running] == [None, 15, -5, 5]
    assert [item["stratum_normalized_mean_delta"] for item in running] == [
        None,
        0.15,
        -0.05,
        0.05,
    ]
    published_patches = list(config.output_dir.rglob("*.patch"))
    assert len(published_patches) == 4
    assert all(path.parent.name == "patches" for path in published_patches)
    private_root = config.output_dir.parent / f".{config.output_dir.name}.keynespatch-private"
    assert list(private_root.rglob("*.patch"))
    assert list(private_root.rglob("worktrees"))


def test_formal_plan_binds_root_receipt_and_credential_epoch_without_execution(
    tmp_path: Path,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    design = load_pilot_design(design_path)
    execution_policy = pilot_module.build_execution_policy_identity()
    status = validate_oauth_profile(config.oauth_profile, require_auth=True)
    credential = pilot_module._credential_binding(status)
    receipt = pilot_module.build_root_prerequisite_receipt("serial", design)

    plan = pilot_module._build_plan_from_documents(
        config,
        design,
        tasks,
        design_sha256=_hash(design_path),
        tasks_sha256=_hash(tasks_path),
        plan_builder=build_plan,
        execution_mode="managed_shared_controlled_clean",
        identity_mode=pilot_module._IDENTITY_FORMAL,
        credential_epoch_binding=credential,
        prerequisite_receipt=receipt,
        execution_policy_identity=execution_policy,
    )

    assert plan["run_id"] == plan["formal_execution_run_id"]
    assert plan["formal_execution_run_id"].startswith("formal-")
    assert plan["formal_execution_identity"]["run_id"] == plan["run_id"]
    assert plan["credential_epoch_binding"] == credential
    assert plan["prerequisite_receipt"] == receipt
    assert plan["cells"][0]["formal_execution_run_id"] == plan["run_id"]
    assert (
        plan["cells"][0]["credential_epoch_binding_sha256"]
        == credential["credential_epoch_binding_sha256"]
    )
    assert not config.output_dir.exists()

    rotated_status = replace(
        status,
        credential_epoch="245426ff-dc6c-413b-a7ed-ae6e82379ea1",
    )
    rotated = pilot_module._credential_binding(rotated_status)
    rotated_plan = pilot_module._build_plan_from_documents(
        config,
        design,
        tasks,
        design_sha256=_hash(design_path),
        tasks_sha256=_hash(tasks_path),
        plan_builder=build_plan,
        execution_mode="managed_shared_controlled_clean",
        identity_mode=pilot_module._IDENTITY_FORMAL,
        credential_epoch_binding=rotated,
        prerequisite_receipt=receipt,
        execution_policy_identity=execution_policy,
    )
    assert rotated_plan["scientific_plan_id"] == plan["scientific_plan_id"]
    assert rotated_plan["formal_execution_run_id"] != plan["formal_execution_run_id"]


def test_retention_runs_only_after_public_bundle_and_keeps_exact_policy_set(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(
        tmp_path,
        [_cell("vanilla", pool_size=4), _cell("primary", pool_size=4)],
    )
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()
    original_remove = pilot_module.remove_detached_worktree
    removal_observations: list[tuple[str, str]] = []

    def checked_remove(*args: Any, **kwargs: Any) -> None:
        worktree = Path(kwargs["path"])
        cell_id = worktree.parents[2].name
        public_cell = config.output_dir / "cells" / cell_id
        private_cell = worktree.parents[1]
        assert (public_cell / "grade.json").is_file()
        assert (public_cell / "analysis.json").is_file()
        assert (public_cell / "trial.json").is_file()
        assert (public_cell / "candidate-checkpoints.jsonl").is_file()
        assert (public_cell / "patches" / f"{kwargs['candidate_id']}.patch").is_file()
        assert (public_cell / "retention-plan.json").is_file()
        assert (private_cell / "retention-plan.json").is_file()
        assert not (public_cell / "retention.json").exists()
        removal_observations.append((cell_id, kwargs["candidate_id"]))
        original_remove(*args, **kwargs)

    monkeypatch.setattr(pilot_module, "remove_detached_worktree", checked_remove)
    index = run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        orchestrator_runner=fake.orchestrate,
        grader_runner=fake.grade,
    )

    assert removal_observations
    private_root = _private_work_root(config)
    for cell in index["cells"]:
        cell_id = cell["cell_id"]
        public_cell = config.output_dir / "cells" / cell_id
        private_cell = private_root / "cells" / cell_id / "orchestration"
        trial = json.loads((public_cell / "trial.json").read_text(encoding="utf-8"))
        plan = json.loads((public_cell / "retention-plan.json").read_text(encoding="utf-8"))
        evidence = json.loads((public_cell / "retention.json").read_text(encoding="utf-8"))
        record = json.loads((public_cell / "cell.json").read_text(encoding="utf-8"))
        candidate_ids = trial["candidate_order"]
        if cell["protocol"] == "vanilla":
            expected_retained = {candidate_ids[0]}
            assert plan["policy"]["applied_rule"] == {
                "kind": "vanilla_reference",
                "rule": "candidate_order_first",
                "selector_applicable": False,
            }
        else:
            expected_retained = {
                selector["winner"]["candidate_id"]
                for prefix in trial["selection"]["prefixes"]
                for selector in prefix["selectors"].values()
                if selector["winner"] is not None
            }
            assert plan["policy"]["applied_rule"]["rule"] == (
                "union_of_all_nested_minimum_and_beauty_winners"
            )
        expected_removed = set(candidate_ids) - expected_retained
        assert plan["retained_candidate_ids"] == [
            candidate_id for candidate_id in candidate_ids if candidate_id in expected_retained
        ]
        assert plan["removed_candidate_ids"] == [
            candidate_id for candidate_id in candidate_ids if candidate_id in expected_removed
        ]
        assert evidence["retained_candidate_ids"] == plan["retained_candidate_ids"]
        assert evidence["removed_candidate_ids"] == plan["removed_candidate_ids"]
        assert {path.name for path in (private_cell / "worktrees").iterdir()} == (expected_retained)
        assert all(
            candidate["final_state"]
            == (
                "retained_verified"
                if candidate["candidate_id"] in expected_retained
                else "removed_verified_absent"
            )
            for candidate in evidence["candidates"]
        )

        for name in ("retention-plan.json", "retention.json"):
            public_path = public_cell / name
            private_path = private_cell / name
            assert public_path.read_bytes() == private_path.read_bytes()
            binding_name = "plan" if name == "retention-plan.json" else "evidence"
            assert record["artifacts"]["worktree_retention"][binding_name]["sha256"] == (
                _hash(public_path)
            )
        bundle = record["artifacts"]["execution_bundle"]
        bundle_sha256 = hashlib.sha256(
            json.dumps(
                bundle,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        ).hexdigest()
        assert plan["prerequisites"]["public_execution_bundle"] == {
            "published": True,
            "bundle_sha256": bundle_sha256,
            "private_public_hashes_equal": True,
        }
        serialized = json.dumps(evidence, sort_keys=True)
        assert str(tmp_path) not in serialized
        assert evidence["absolute_paths_recorded"] is False


def test_retention_plan_resumes_after_first_verified_loser_removal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=4)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()
    original_remove = pilot_module.remove_detached_worktree
    removed_before_interrupt: list[str] = []

    def interrupt_after_remove(*args: Any, **kwargs: Any) -> None:
        original_remove(*args, **kwargs)
        removed_before_interrupt.append(kwargs["candidate_id"])
        raise RuntimeError("simulated interruption during final retention")

    monkeypatch.setattr(pilot_module, "remove_detached_worktree", interrupt_after_remove)
    with pytest.raises(RuntimeError, match="simulated interruption"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=fake.orchestrate,
            grader_runner=fake.grade,
        )
    assert len(removed_before_interrupt) == 1
    cell_root = next((config.output_dir / "cells").iterdir())
    private_cell = _private_work_root(config) / "cells" / cell_root.name / "orchestration"
    assert (cell_root / "grade.json").is_file()
    assert (cell_root / "analysis.json").is_file()
    assert (cell_root / "retention-plan.json").is_file()
    assert not (cell_root / "retention.json").exists()
    assert not (private_cell / "worktrees" / removed_before_interrupt[0]).exists()

    async def must_not_regenerate(config: OrchestratorConfig) -> dict[str, Any]:
        del config
        raise AssertionError("retention resume must not regenerate candidates")

    def must_not_regrade(*args: Any, **kwargs: Any) -> dict[str, Any]:
        del args, kwargs
        raise AssertionError("retention resume must not regrade candidates")

    monkeypatch.setattr(pilot_module, "remove_detached_worktree", original_remove)
    index = run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        orchestrator_runner=must_not_regenerate,
        grader_runner=must_not_regrade,
    )

    assert index["status"] == "completed"
    assert len(fake.graded_ids) == 1
    evidence = json.loads((cell_root / "retention.json").read_text(encoding="utf-8"))
    assert removed_before_interrupt[0] in evidence["removed_candidate_ids"]
    assert evidence["resume_verification"] == {
        "retained_worktrees_reverified": True,
        "removed_worktrees_absent_and_unregistered": True,
    }
    retained_id = evidence["retained_candidate_ids"][0]
    (private_cell / "worktrees" / retained_id / "program.py").write_text(
        "def answer():\n    return 'retention drift'\n",
        encoding="utf-8",
    )
    with pytest.raises(PilotError, match="failed retention verification"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=must_not_regenerate,
            grader_runner=must_not_regrade,
        )


def test_resume_verifies_hashes_skips_complete_cells_and_rejects_tampering(
    tmp_path: Path,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary")])
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()
    first = run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        orchestrator_runner=fake.orchestrate,
        grader_runner=fake.grade,
    )

    async def must_not_run(config: OrchestratorConfig) -> dict[str, Any]:
        del config
        raise AssertionError("completed cell should have been resumed")

    def must_not_grade(*args: object, **kwargs: object) -> dict[str, Any]:
        del args, kwargs
        raise AssertionError("completed cell should not be regraded")

    second = run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        orchestrator_runner=must_not_run,
        grader_runner=must_not_grade,
    )
    assert second == first

    cell_id = first["cells"][0]["cell_id"]
    private_root = config.output_dir.parent / f".{config.output_dir.name}.keynespatch-private"
    patch_path = next(
        (private_root / "cells" / cell_id / "orchestration" / "patches").glob("*.patch")
    )
    original_patch = patch_path.read_bytes()
    patch_path.write_bytes(original_patch + b"tamper")
    with pytest.raises(PilotError, match="digest verification"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=must_not_run,
            grader_runner=must_not_grade,
        )
    patch_path.write_bytes(original_patch)

    public_patch = config.output_dir / "cells" / cell_id / "patches" / patch_path.name
    original_public_patch = public_patch.read_bytes()
    public_patch.write_bytes(original_public_patch + b"tamper")
    with pytest.raises(PilotError, match="differs from private execution evidence"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=must_not_run,
            grader_runner=must_not_grade,
        )
    public_patch.write_bytes(original_public_patch)

    analysis_path = config.output_dir / "cells" / cell_id / "analysis.json"
    analysis = json.loads(analysis_path.read_text())
    analysis["outcomes"]["grader_pass_count"] = 99
    analysis_path.write_text(json.dumps(analysis), encoding="utf-8")
    with pytest.raises(PilotError, match="hashes do not verify"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=must_not_run,
            grader_runner=must_not_grade,
        )


def test_design_is_strict_and_superseded_stage1_is_execution_disabled() -> None:
    root = Path(__file__).resolve().parent.parent
    smoke = load_pilot_design(root / "experiments" / "quixbugs_smoke.json")
    with pytest.raises(PilotError, match="superseded and execution-disabled"):
        load_pilot_design(root / "experiments" / "quixbugs_stage1.json")

    assert sum(cell["pool_size"] for cell in smoke["cells"]) == 4
    assert (
        max(min(smoke["physical_concurrency"], cell["pool_size"]) for cell in smoke["cells"]) == 2
    )
    staged_turns = {
        "quixbugs_stage_a_primary_core.json": 16,
        "quixbugs_stage_b_schema_control.json": 8,
        "quixbugs_stage_c_self_risk.json": 16,
        "quixbugs_stage_d_range_mechanics.json": 16,
    }
    for filename, turn_count in staged_turns.items():
        staged = load_pilot_design(root / "experiments" / filename)
        assert sum(cell["pool_size"] for cell in staged["cells"]) == turn_count
        assert staged["physical_concurrency"] <= 2
        assert staged["transport_proxy_policy"] == "require-lowercase-http-and-https"
    assert sum(staged_turns.values()) == 56


def test_resume_rejects_fully_resealed_grade_identity_tampering(tmp_path: Path) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()
    index = run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        orchestrator_runner=fake.orchestrate,
        grader_runner=fake.grade,
    )
    indexed_cell = index["cells"][0]
    cell_root = config.output_dir / "cells" / indexed_cell["cell_id"]
    grade_path = cell_root / "grade.json"
    grade = json.loads(grade_path.read_text(encoding="utf-8"))
    grade["scientific_plan_id"] = "science-" + "0" * 64
    grade_path.write_text(json.dumps(grade), encoding="utf-8")
    cell_path = cell_root / "cell.json"
    cell = json.loads(cell_path.read_text(encoding="utf-8"))
    cell["artifacts"]["grade"]["sha256"] = _hash(grade_path)
    cell_path.write_text(json.dumps(cell), encoding="utf-8")
    index_path = config.output_dir / "index.json"
    resealed_index = json.loads(index_path.read_text(encoding="utf-8"))
    resealed_index["cells"][0]["checkpoint"]["sha256"] = _hash(cell_path)
    index_path.write_text(json.dumps(resealed_index), encoding="utf-8")

    with pytest.raises(PilotError, match="grade checkpoint execution identity"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=fake.orchestrate,
            grader_runner=fake.grade,
        )


@pytest.mark.parametrize(
    ("status", "returncode", "timeout"),
    (
        ("pass", 1, False),
        ("fail", 0, False),
        ("fail", 3, False),
        ("timeout", None, True),
    ),
)
def test_grade_verifier_rejects_status_returncode_mismatches(
    tmp_path: Path,
    status: str,
    returncode: int | None,
    timeout: bool,
) -> None:
    repository, commit = _repository(tmp_path)
    _, tasks = _frozen_tasks(tmp_path, commit)
    task = tasks["tasks"][0]
    checkpoint = tmp_path / "grade.json"
    fake = FakeExecution()
    grade = fake.grade(
        {"candidate-a": repository},
        task,
        checkpoint,
        timeout_seconds=2,
    )
    grade["results"][0].update(
        {
            "status": status,
            "returncode": returncode,
            "timeout": timeout,
        }
    )
    grade["status_counts"] = {
        name: int(name == status) for name in ("pass", "fail", "timeout", "infra")
    }

    with pytest.raises(PilotError, match="grade result is internally inconsistent"):
        pilot_module._verify_grade(
            grade,
            task=task,
            candidate_ids=["candidate-a"],
            expected_grader=grade["grader"],
            cell_plan=None,
        )


def test_grade_verifier_accepts_reaped_timeout_returncode(tmp_path: Path) -> None:
    repository, commit = _repository(tmp_path)
    _, tasks = _frozen_tasks(tmp_path, commit)
    task = tasks["tasks"][0]
    checkpoint = tmp_path / "grade.json"
    fake = FakeExecution()
    grade = fake.grade(
        {"candidate-a": repository},
        task,
        checkpoint,
        timeout_seconds=2,
    )
    grade["results"][0].update(
        {
            "status": "timeout",
            "returncode": -9,
            "timeout": True,
        }
    )
    grade["status_counts"] = {"pass": 0, "fail": 0, "timeout": 1, "infra": 0}

    pilot_module._verify_grade(
        grade,
        task=task,
        candidate_ids=["candidate-a"],
        expected_grader=grade["grader"],
        cell_plan=None,
    )


def test_resume_rejects_fully_resealed_completed_trial_identity(tmp_path: Path) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()
    index = run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        orchestrator_runner=fake.orchestrate,
        grader_runner=fake.grade,
    )
    cell_id = index["cells"][0]["cell_id"]
    private_cell = _private_work_root(config) / "cells" / cell_id / "orchestration"
    manifest_path = private_cell / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["trial_identity"]["trial_id"] = "trial-" + "0" * 20
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    trial_path = private_cell / "trial.json"
    trial = json.loads(trial_path.read_text(encoding="utf-8"))
    trial["manifest"]["sha256"] = _hash(manifest_path)
    trial_path.write_text(json.dumps(trial), encoding="utf-8")

    with pytest.raises(PilotError, match="trial identity does not recompute"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=fake.orchestrate,
            grader_runner=fake.grade,
        )


def test_nonroot_design_requires_direct_prerequisite_before_execution_output(
    tmp_path: Path,
) -> None:
    root = Path(__file__).resolve().parent.parent
    repository, commit = _repository(tmp_path)
    tasks_path, _tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    design = json.loads(design_path.read_text(encoding="utf-8"))
    design["design_name"] = "quixbugs-v3-smoke"
    design["prerequisite"] = build_prerequisite_contract(
        "smoke",
        predecessor_design_sha256=_hash(root / "experiments" / "quixbugs_serial_smoke.json"),
    )
    design_path.write_text(json.dumps(design), encoding="utf-8")
    loaded = load_pilot_design(design_path)
    config = PilotConfig(
        design_path=design_path,
        tasks_path=tasks_path,
        base_repo=repository,
        output_dir=tmp_path / "must-stay-absent",
        prerequisite=None,
    )

    with pytest.raises(PilotError, match="requires --prerequisite"):
        pilot_module._formal_prerequisite_receipt(
            config,
            loaded,
            credential_epoch_binding={},
            execution_policy={},
            tasks_sha256=_hash(tasks_path),
            base_commit=commit,
            grader_runtime=pilot_module._grader_runtime(),
        )
    assert not config.output_dir.exists()


def test_private_fields_from_orchestrator_are_rejected_before_analysis(tmp_path: Path) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()

    async def unsafe(config: OrchestratorConfig) -> dict[str, Any]:
        trial = await fake.orchestrate(config)
        trial["summary"] = "must not persist"
        (config.output_dir / "trial.json").write_text(json.dumps(trial), encoding="utf-8")
        return trial

    with pytest.raises(PilotError, match="private field"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=unsafe,
            grader_runner=fake.grade,
        )


@pytest.mark.parametrize("sensitive_key", ["https_proxy", "httpsProxy", "accessToken"])
def test_sensitive_value_from_orchestrator_is_rejected(
    tmp_path: Path,
    sensitive_key: str,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()

    async def unsafe(config: OrchestratorConfig) -> dict[str, Any]:
        trial = await fake.orchestrate(config)
        trial[sensitive_key] = "http://must-not-persist.invalid"
        (config.output_dir / "trial.json").write_text(json.dumps(trial), encoding="utf-8")
        return trial

    with pytest.raises(PilotError, match="private field"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=unsafe,
            grader_runner=fake.grade,
        )


def test_invalid_design_rejects_unknown_fields(tmp_path: Path) -> None:
    path = _write_design(tmp_path, [_cell("primary")])
    document = json.loads(path.read_text())
    document["unfrozen_override"] = True
    path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(PilotError, match="unknown fields"):
        load_pilot_design(path)


def test_replicates_derive_distinct_trial_and_candidate_identities(tmp_path: Path) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    first = _cell("primary")
    second = {**first, "replicate": 1}
    design_path = _write_design(tmp_path, [first, second])
    config = _config(
        tmp_path,
        repository,
        design_path,
        tasks_path,
        oauth_profile=None,
        dry_run=True,
    )

    plan = build_pilot_plan(config, frozen_loader=lambda _: tasks)

    assert plan["cells"][0]["effective_seed"] != plan["cells"][1]["effective_seed"]
    assert plan["cells"][0]["trial_id"] != plan["cells"][1]["trial_id"]
    assert plan["cells"][0]["candidate_ids"] != plan["cells"][1]["candidate_ids"]


def test_resume_recomputes_effective_seed_from_the_frozen_raw_design(tmp_path: Path) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()
    run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        orchestrator_runner=fake.orchestrate,
        grader_runner=fake.grade,
    )

    manifest_path = config.output_dir / "run-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    seed_runtime_identity = {
        "model": manifest["runtime"]["model"],
        "effort": manifest["runtime"]["effort"],
        "turn_timeout_seconds": manifest["runtime"]["turn_timeout_seconds"],
        "usage_timeout_seconds": manifest["runtime"]["usage_timeout_seconds"],
        "expected_codex_sha256": pilot_module._FROZEN_CODEX_SHA256,
        "expected_codex_version": pilot_module._FROZEN_CODEX_VERSION,
        "transport_proxy_policy": manifest["runtime"]["transport_proxy"]["policy"],
        "scientific_plan_id": manifest["scientific_plan_id"],
        "pipeline_identity_sha256": manifest["pipeline_identity_sha256"],
    }
    cell = manifest["cells"][0]
    assert cell["effective_seed"] == derive_effective_seed(
        seed=cell["seed"],
        replicate=cell["replicate"],
        runtime_identity=seed_runtime_identity,
    )
    cell["seed"] += 1
    cell["effective_seed"] = derive_effective_seed(
        seed=cell["seed"],
        replicate=cell["replicate"],
        runtime_identity=seed_runtime_identity,
    )
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(PilotError, match="existing run-manifest.json does not match"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=fake.orchestrate,
            grader_runner=fake.grade,
        )


def test_pilot_aborts_before_later_cell_after_orchestrator_poison(tmp_path: Path) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(
        tmp_path,
        [_cell("primary", pool_size=1), _cell("vanilla", pool_size=1)],
    )
    config = _config(tmp_path, repository, design_path, tasks_path)
    calls = 0

    async def poisoned_orchestrator(_config: OrchestratorConfig) -> dict[str, Any]:
        nonlocal calls
        calls += 1
        raise OrchestrationError("shared App Server poisoned")

    with pytest.raises(OrchestrationError, match="poisoned"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=poisoned_orchestrator,
        )

    assert calls == 1


def test_durable_aborted_trial_is_verified_published_and_stops_the_batch(
    tmp_path: Path,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(
        tmp_path,
        [_cell("primary", pool_size=1), _cell("vanilla", pool_size=1)],
    )
    config = _config(tmp_path, repository, design_path, tasks_path)
    execution = DurableAbortExecution()
    plan = build_pilot_plan(config, frozen_loader=lambda _: tasks)
    first_cell_id = plan["cells"][0]["cell_id"]
    later_cell_id = plan["cells"][1]["cell_id"]

    with pytest.raises(PilotError, match="durable aborted cell"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=execution.orchestrate,
            grader_runner=execution.forbidden_grade,
        )

    assert execution.calls == 1
    assert execution.grade_calls == 0
    public_cell = config.output_dir / "cells" / first_cell_id
    private_cell = _private_work_root(config) / "cells" / first_cell_id / "orchestration"
    assert not (config.output_dir / "cells" / later_cell_id).exists()
    assert {path.name for path in public_cell.iterdir()} == {
        "cell.json",
        "manifest.json",
        "candidate-checkpoints.jsonl",
        "trial.json",
        "patches",
    }
    assert not (config.output_dir / "aggregate.json").exists()
    assert not (config.output_dir / "index.json").exists()
    assert not (public_cell / "grade.json").exists()
    assert not (public_cell / "analysis.json").exists()
    assert not (public_cell / "selection.json").exists()
    assert not (public_cell / "retention-plan.json").exists()
    assert not (public_cell / "retention.json").exists()

    trial = json.loads((public_cell / "trial.json").read_text(encoding="utf-8"))
    cell = json.loads((public_cell / "cell.json").read_text(encoding="utf-8"))
    assert trial["status"] == "aborted"
    assert trial["abort"]["origin"]["error"] == {
        "code": "app_server_timeout",
        "stage": "turn_completion",
        "connection_state": "connection_uncertain",
    }
    assert "selection" not in trial
    assert "selection_artifact" not in trial
    assert "formal_trial_eligible" not in trial["runtime"]
    assert cell["status"] == "aborted"
    assert cell["all_candidates_graded"] is False
    assert cell["post_generation"] == {
        "grader_run": False,
        "analysis_run": False,
        "retention_run": False,
        "completed_aggregate_eligible": False,
    }
    assert cell["artifacts"]["trial"]["sha256"] == _hash(public_cell / "trial.json")
    assert cell["artifacts"]["execution_bundle"]["status"] == "aborted"
    checkpoint = cell["checkpoint"]
    checkpoint_payload = dict(cell)
    checkpoint_payload.pop("checkpoint")
    assert checkpoint == {
        "algorithm": "sha256",
        "scope": "canonical_cell_record_without_checkpoint",
        "sha256": hashlib.sha256(
            json.dumps(
                checkpoint_payload,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            ).encode("utf-8")
        ).hexdigest(),
    }
    assert len(cell["artifacts"]["execution_bundle"]["patches"]) == 1
    assert cell["artifacts"]["execution_bundle"]["patches"][0]["status"] == ("durable")
    for relative in (
        "manifest.json",
        "candidate-checkpoints.jsonl",
        "trial.json",
    ):
        assert (public_cell / relative).read_bytes() == (private_cell / relative).read_bytes()
    for public_patch in (public_cell / "patches").iterdir():
        assert (
            public_patch.read_bytes() == (private_cell / "patches" / public_patch.name).read_bytes()
        )
    public_payload = b"\n".join(
        path.read_bytes() for path in public_cell.rglob("*") if path.is_file()
    )
    assert b"private timeout detail" not in public_payload
    assert str(tmp_path).encode() not in public_payload


@pytest.mark.parametrize(
    ("error_code", "error_stage"),
    [
        ("observable_stream_integrity_unavailable", "usage"),
        ("observable_stream_lost", "turn_completion"),
        ("thread_surface_audit_failed", "loaded_thread_surface"),
    ],
)
def test_durable_abort_accepts_only_frozen_stream_and_thread_surface_causes(
    tmp_path: Path,
    error_code: str,
    error_stage: str,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    execution = DurableAbortExecution(
        error_code=error_code,
        error_stage=error_stage,
        connection_state=None,
    )
    cell_id = build_pilot_plan(config, frozen_loader=lambda _: tasks)["cells"][0]["cell_id"]

    with pytest.raises(PilotError, match="durable aborted cell"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=execution.orchestrate,
            grader_runner=execution.forbidden_grade,
        )

    public_trial = json.loads(
        (config.output_dir / "cells" / cell_id / "trial.json").read_text(encoding="utf-8")
    )
    assert public_trial["abort"]["origin"]["error"] == {
        "code": error_code,
        "stage": error_stage,
    }
    assert public_trial["runtime"]["candidate_batch"] == {
        "status": "aborted",
        "reason": "shared_app_server_poisoned",
        "app_server_poisoned": True,
        "app_server_closed": True,
        "reusable": False,
        "patch_export_performed": True,
    }
    assert execution.grade_calls == 0


@pytest.mark.parametrize(
    ("policy_rejection", "error_code"),
    [
        (True, "preflight_policy_rejected"),
        (False, "preflight_transport_failed"),
    ],
)
def test_failed_preflight_is_published_as_terminal_aborted_without_a_trajectory(
    tmp_path: Path,
    policy_rejection: bool,
    error_code: str,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=2)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    execution = DurablePreflightAbortExecution(policy_rejection=policy_rejection)
    cell_id = build_pilot_plan(config, frozen_loader=lambda _: tasks)["cells"][0]["cell_id"]

    with pytest.raises(PilotError, match="durable aborted cell"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=execution.orchestrate,
            grader_runner=execution.forbidden_grade,
        )

    public_cell = config.output_dir / "cells" / cell_id
    trial = json.loads((public_cell / "trial.json").read_text(encoding="utf-8"))
    assert not (public_cell / "preflight.json").exists()
    assert trial["abort"]["origin"]["error"] == {
        "code": error_code,
        "stage": "preflight",
    }
    assert trial["runtime"]["preflight"] == {
        "required": True,
        "performed": True,
        "ok": False,
        "error": {"code": error_code, "stage": "preflight"},
    }
    assert [candidate["abort"]["role"] for candidate in trial["candidates"]] == [
        "poison_origin",
        "not_started",
    ]
    assert all(
        candidate["abort"]["trajectory_state"] == "not_started" for candidate in trial["candidates"]
    )
    assert execution.calls == 1
    assert execution.trajectory_calls == 0
    assert execution.grade_calls == 0


def test_aborted_cell_resume_is_verify_only_and_never_overwrites(
    tmp_path: Path,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    execution = DurableAbortExecution()
    with pytest.raises(PilotError, match="durable aborted cell"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=execution.orchestrate,
            grader_runner=execution.forbidden_grade,
        )
    before = {
        str(path.relative_to(tmp_path)): _hash(path)
        for root in (config.output_dir, _private_work_root(config))
        for path in root.rglob("*")
        if path.is_file()
    }

    async def forbidden_orchestrator(_config: OrchestratorConfig) -> dict[str, Any]:
        raise AssertionError("a durable aborted cell must never be replayed")

    with pytest.raises(PilotError, match="durable aborted cell"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=forbidden_orchestrator,
            grader_runner=execution.forbidden_grade,
        )
    after = {
        str(path.relative_to(tmp_path)): _hash(path)
        for root in (config.output_dir, _private_work_root(config))
        for path in root.rglob("*")
        if path.is_file()
    }
    assert after == before
    assert execution.calls == 1
    assert execution.grade_calls == 0


def test_partial_private_aborted_trial_is_finalized_without_replay(
    tmp_path: Path,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    execution = DurableAbortExecution()
    cell_id = build_pilot_plan(config, frozen_loader=lambda _: tasks)["cells"][0]["cell_id"]

    async def interrupted_after_durable_trial(cell_config: OrchestratorConfig) -> dict[str, Any]:
        try:
            return await execution.orchestrate(cell_config)
        except OrchestrationError as exc:
            assert exc.artifact == "trial.json"
            raise RuntimeError("interrupted after durable abort") from None

    with pytest.raises(RuntimeError, match="interrupted after durable abort"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=interrupted_after_durable_trial,
            grader_runner=execution.forbidden_grade,
        )
    public_cell = config.output_dir / "cells" / cell_id
    private_trial = _private_work_root(config) / "cells" / cell_id / "orchestration" / "trial.json"
    assert private_trial.is_file()
    assert not (public_cell / "cell.json").exists()

    async def forbidden_orchestrator(_config: OrchestratorConfig) -> dict[str, Any]:
        raise AssertionError("a partial durable aborted trial must never be replayed")

    with pytest.raises(PilotError, match="durable aborted cell"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=forbidden_orchestrator,
            grader_runner=execution.forbidden_grade,
        )
    assert json.loads((public_cell / "cell.json").read_text(encoding="utf-8"))["status"] == (
        "aborted"
    )
    assert execution.calls == 1
    assert execution.grade_calls == 0


def test_returned_aborted_trial_without_durable_exception_signal_is_rejected(
    tmp_path: Path,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    execution = DurableAbortExecution()

    async def swallowed_signal(cell_config: OrchestratorConfig) -> dict[str, Any]:
        try:
            return await execution.orchestrate(cell_config)
        except OrchestrationError as exc:
            assert exc.artifact == "trial.json"
            return json.loads((cell_config.output_dir / "trial.json").read_text(encoding="utf-8"))

    with pytest.raises(PilotError, match="without a durable signal"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=swallowed_signal,
            grader_runner=execution.forbidden_grade,
        )
    assert execution.calls == 1
    assert execution.grade_calls == 0


def test_aborted_close_failure_publishes_suppression_without_patch_directory(
    tmp_path: Path,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=2)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    execution = DurableAbortExecution(close_fails=True)
    plan = build_pilot_plan(config, frozen_loader=lambda _: tasks)
    cell_id = plan["cells"][0]["cell_id"]

    with pytest.raises(PilotError, match="durable aborted cell"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=execution.orchestrate,
            grader_runner=execution.forbidden_grade,
        )

    public_cell = config.output_dir / "cells" / cell_id
    assert {path.name for path in public_cell.iterdir()} == {
        "cell.json",
        "manifest.json",
        "candidate-checkpoints.jsonl",
        "trial.json",
    }
    trial = json.loads((public_cell / "trial.json").read_text(encoding="utf-8"))
    record = json.loads((public_cell / "cell.json").read_text(encoding="utf-8"))
    assert trial["abort"]["patch_export_performed"] is False
    assert trial["abort"]["app_server_closed_before_patch_export"] is False
    assert all(
        candidate["artifact"]["error"]["code"] == "patch_export_suppressed"
        for candidate in trial["candidates"]
    )
    assert all(
        patch["status"] == "unavailable" and patch["error"]["code"] == "patch_export_suppressed"
        for patch in record["artifacts"]["execution_bundle"]["patches"]
    )
    assert execution.grade_calls == 0
    payload = b"\n".join(path.read_bytes() for path in public_cell.rglob("*") if path.is_file())
    assert b"private close failure" not in payload
    assert b"account@example.invalid" not in payload


@pytest.mark.parametrize(
    ("tamper", "error_pattern"),
    [
        ("connection-state", "origin evidence"),
        ("candidate-field", "candidate record"),
        ("candidate-counts", "candidate counts"),
        ("token-usage", "token usage"),
        ("trial-identity", "trial identity does not recompute"),
    ],
)
def test_aborted_resume_rejects_resealed_noncanonical_private_schema(
    tmp_path: Path,
    tamper: str,
    error_pattern: str,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    execution = DurableAbortExecution()
    cell_id = build_pilot_plan(config, frozen_loader=lambda _: tasks)["cells"][0]["cell_id"]
    with pytest.raises(PilotError, match="durable aborted cell"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=execution.orchestrate,
            grader_runner=execution.forbidden_grade,
        )

    private_cell = _private_work_root(config) / "cells" / cell_id / "orchestration"
    trial_path = private_cell / "trial.json"
    trial = json.loads(trial_path.read_text(encoding="utf-8"))
    candidate = trial["candidates"][0]
    if tamper == "connection-state":
        error = {
            "code": "app_server_timeout",
            "stage": "turn_completion",
            "connection_state": "invented_state",
        }
        trial["abort"]["origin"]["error"] = error
        candidate["trajectory"]["error"] = error
    elif tamper == "candidate-field":
        candidate["unexpected_safe_field"] = True
    elif tamper == "candidate-counts":
        trial["candidate_counts"]["requested"] = 2
    elif tamper == "token-usage":
        trial["token_usage"]["reported_candidates"] = 99
    else:
        manifest_path = private_cell / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["trial_identity"]["trial_id"] = "trial-" + "0" * 20
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        trial["manifest"]["sha256"] = _hash(manifest_path)
    checkpoint_path = private_cell / "candidate-checkpoints.jsonl"
    checkpoint_path.write_text(
        "".join(json.dumps(item, sort_keys=True) + "\n" for item in trial["candidates"]),
        encoding="utf-8",
    )
    trial["checkpoint"]["sha256"] = _hash(checkpoint_path)
    trial_path.write_text(json.dumps(trial), encoding="utf-8")

    async def forbidden_orchestrator(_config: OrchestratorConfig) -> dict[str, Any]:
        raise AssertionError("a resealed aborted cell must never be replayed")

    with pytest.raises(PilotError, match=error_pattern):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=forbidden_orchestrator,
            grader_runner=execution.forbidden_grade,
        )
    assert execution.calls == 1
    assert execution.grade_calls == 0


@pytest.mark.parametrize(
    "tamper",
    ["private-selection", "private-formal", "private-checkpoint", "public-trial"],
)
def test_aborted_resume_rejects_private_or_public_evidence_tampering(
    tmp_path: Path,
    tamper: str,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    execution = DurableAbortExecution()
    plan = build_pilot_plan(config, frozen_loader=lambda _: tasks)
    cell_id = plan["cells"][0]["cell_id"]
    with pytest.raises(PilotError, match="durable aborted cell"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=execution.orchestrate,
            grader_runner=execution.forbidden_grade,
        )
    public_cell = config.output_dir / "cells" / cell_id
    private_cell = _private_work_root(config) / "cells" / cell_id / "orchestration"
    if tamper == "private-checkpoint":
        with (private_cell / "candidate-checkpoints.jsonl").open("a", encoding="utf-8") as handle:
            handle.write("\n")
    elif tamper == "public-trial":
        with (public_cell / "trial.json").open("a", encoding="utf-8") as handle:
            handle.write(" \n")
    else:
        trial_path = private_cell / "trial.json"
        trial = json.loads(trial_path.read_text(encoding="utf-8"))
        if tamper == "private-selection":
            trial["selection"] = {}
        else:
            trial["runtime"]["formal_trial_eligible"] = False
        trial_path.write_text(json.dumps(trial), encoding="utf-8")

    async def forbidden_orchestrator(_config: OrchestratorConfig) -> dict[str, Any]:
        raise AssertionError("tampered aborted evidence must never be replayed")

    with pytest.raises(PilotError):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=forbidden_orchestrator,
            grader_runner=execution.forbidden_grade,
        )
    assert execution.calls == 1
    assert execution.grade_calls == 0


def test_aborted_public_inventory_rejects_completed_only_artifacts(
    tmp_path: Path,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    execution = DurableAbortExecution()
    plan = build_pilot_plan(config, frozen_loader=lambda _: tasks)
    cell_id = plan["cells"][0]["cell_id"]
    with pytest.raises(PilotError, match="durable aborted cell"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=execution.orchestrate,
            grader_runner=execution.forbidden_grade,
        )
    (config.output_dir / "cells" / cell_id / "grade.json").write_text("{}\n", encoding="utf-8")

    with pytest.raises(PilotError, match="unexpected artifact|not exact"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=execution.orchestrate,
            grader_runner=execution.forbidden_grade,
        )
    assert execution.calls == 1


def test_completed_public_inventory_is_exact_even_before_resume_loading(
    tmp_path: Path,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    execution = FakeExecution()
    run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        orchestrator_runner=execution.orchestrate,
        grader_runner=execution.grade,
    )
    cell_id = build_pilot_plan(config, frozen_loader=lambda _: tasks)["cells"][0]["cell_id"]
    (config.output_dir / "cells" / cell_id / "analysis.json").unlink()

    async def forbidden_orchestrator(_config: OrchestratorConfig) -> dict[str, Any]:
        raise AssertionError("a terminal completed cell must never be regenerated")

    with pytest.raises(PilotError, match="completed public cell inventory is not exact"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=forbidden_orchestrator,
            grader_runner=execution.grade,
        )
    assert execution.protocol_calls == ["primary"]


def test_resume_continues_from_completed_private_trial_without_regeneration(
    tmp_path: Path,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary")])
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()

    def interrupted_grade(*args: object, **kwargs: object) -> dict[str, Any]:
        del args, kwargs
        raise RuntimeError("simulated interruption after candidate generation")

    with pytest.raises(RuntimeError, match="simulated interruption"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=fake.orchestrate,
            grader_runner=interrupted_grade,
        )
    assert fake.protocol_calls == ["primary"]

    async def must_not_regenerate(config: OrchestratorConfig) -> dict[str, Any]:
        del config
        raise AssertionError("completed private trial must be resumed")

    index = run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        orchestrator_runner=must_not_regenerate,
        grader_runner=fake.grade,
    )
    assert index["status"] == "completed"
    assert fake.protocol_calls == ["primary"]
    assert len(fake.graded_ids) == 1


def test_base_overlap_and_unpinned_real_run_fail_before_writes(tmp_path: Path) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    oauth_profile = tmp_path / "dedicated-oauth-profile"
    oauth_profile, _codex, _codex_sha256, _codex_version = _finalized_oauth_profile(
        tmp_path,
        oauth_profile,
    )
    unpinned = PilotConfig(
        design_path=design_path,
        tasks_path=tasks_path,
        base_repo=repository,
        output_dir=tmp_path / "unpinned-output",
        oauth_profile=oauth_profile,
    )
    with pytest.raises(PilotError, match="require both Codex"):
        run_pilot(unpinned, frozen_loader=lambda _: tasks)
    assert not unpinned.output_dir.exists()

    overlap = _config(
        tmp_path,
        repository,
        design_path,
        tasks_path,
        output_dir=repository / "results",
    )
    with pytest.raises(PilotError, match="overlaps the frozen base"):
        run_pilot(overlap, frozen_loader=lambda _: tasks)
    assert not overlap.output_dir.exists()


def test_real_session_rejects_nonfrozen_codex_pins_before_writes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("http_proxy", "http://present.invalid")
    monkeypatch.setenv("https_proxy", "http://present.invalid")
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)

    with pytest.raises(PilotError, match="exact frozen Codex"):
        run_pilot(config, frozen_loader=lambda _: tasks)

    assert not config.output_dir.exists()
    assert not _private_work_root(config).exists()


def test_production_batch_holds_one_profile_lock_and_reuses_one_app_server(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy_secret = "http://proxy-credential-must-not-be-recorded.invalid:8080"
    monkeypatch.setenv("http_proxy", proxy_secret)
    monkeypatch.setenv("https_proxy", proxy_secret)
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("vanilla"), _cell("primary")])
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()
    session_enters = 0
    session_exits = 0
    managed_calls: list[dict[str, Any]] = []
    active_client = object()
    managed_audit = object()

    @contextlib.asynccontextmanager
    async def fake_session(oauth_lease: object, **kwargs: Any):
        nonlocal session_enters, session_exits
        session_enters += 1
        assert oauth_lease.root == config.oauth_profile.resolve()
        assert kwargs["read_only_paths"]
        assert kwargs["expected_codex_sha256"] == config.expected_codex_sha256
        assert kwargs["expected_codex_version"] == config.expected_codex_version
        # The pilot owns the exclusive lease for the whole managed session.
        with pytest.raises(OAuthProfileBusyError):
            with locked_oauth_profile(config.oauth_profile, blocking=False):
                raise AssertionError("a second profile writer must never enter")
        try:
            yield SimpleNamespace(
                client=active_client,
                controlled_runtime_audit=managed_audit,
            )
        finally:
            session_exits += 1

    async def managed_orchestrate(config: OrchestratorConfig, **kwargs: Any) -> dict[str, Any]:
        managed_calls.append(kwargs)
        trial = await fake.orchestrate(config)
        preflight_path = config.output_dir / "preflight.json"
        preflight_path.write_text(
            json.dumps(_formal_preflight_document()),
            encoding="utf-8",
        )
        trial["runtime"] = {
            "mode": "managed_shared_controlled_clean",
            "formal_trial_eligible": True,
            "preflight": {
                "required": True,
                "performed": True,
                "ok": True,
                "file": "preflight.json",
                "sha256": _hash(preflight_path),
            },
        }
        (config.output_dir / "trial.json").write_text(json.dumps(trial), encoding="utf-8")
        return trial

    monkeypatch.setattr(pilot_module, "orchestrate", managed_orchestrate)
    index = run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        grader_runner=fake.grade,
        session_factory=fake_session,
    )

    assert index["status"] == "completed"
    assert session_enters == 1
    assert session_exits == 1
    assert len(managed_calls) == 2
    assert all(call["client"] is active_client for call in managed_calls)
    assert all(call["controlled_runtime_audit"] is managed_audit for call in managed_calls)
    assert all(call["preflight_required"] is True for call in managed_calls)
    manifest = json.loads((config.output_dir / "run-manifest.json").read_text())
    private_manifest = json.loads(
        (_private_work_root(config) / "run-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["runtime"]["execution_mode"] == "managed_shared_controlled_clean"
    assert manifest["runtime"]["app_server_processes_per_invocation_cap"] == 1
    assert manifest["runtime"]["app_server_processes_max_concurrent"] == 1
    assert manifest["runtime"]["oauth"]["exclusive_profile_lock_scope"] == "entire_batch"
    assert manifest["runtime"]["oauth"]["daily_codex_profile_allowed"] is False
    assert "private_runtime_binding" not in manifest
    assert private_manifest["private_runtime_binding"]["execution_mode"] == (
        "managed_shared_controlled_clean"
    )
    assert private_manifest["private_runtime_binding"] == {
        "execution_mode": "managed_shared_controlled_clean",
        "credential_epoch_binding_sha256": None,
        "profile_uuid_recorded": False,
        "credential_epoch_recorded": False,
    }
    assert "profile_uuid_sha256" not in json.dumps(private_manifest, sort_keys=True)
    index_document = json.loads((config.output_dir / "index.json").read_text())
    assert index_document["transport_proxy"] == {
        "policy": "require-lowercase-http-and-https",
        "presence_checked": True,
        "keys_present": ["http_proxy", "https_proxy"],
        "values_recorded": False,
        "values_hashed": False,
        "exposed_to_model_shell": False,
    }
    public_payload = "\n".join(
        path.read_text(encoding="utf-8") for path in config.output_dir.rglob("*.json")
    )
    assert proxy_secret not in public_payload


def test_formal_managed_preflight_abort_is_terminal_and_never_graded(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("http_proxy", "http://present.invalid")
    monkeypatch.setenv("https_proxy", "http://present.invalid")
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    execution = DurablePreflightAbortExecution(policy_rejection=True)
    session_exits = 0

    @contextlib.asynccontextmanager
    async def fake_session(*_args: Any, **_kwargs: Any):
        nonlocal session_exits
        try:
            yield SimpleNamespace(client=object(), controlled_runtime_audit=object())
        finally:
            session_exits += 1

    async def managed_orchestrate(
        cell_config: OrchestratorConfig,
        **_kwargs: Any,
    ) -> dict[str, Any]:
        try:
            return await execution.orchestrate(cell_config)
        except OrchestrationError as exc:
            assert exc.artifact == "trial.json"
            trial_path = cell_config.output_dir / "trial.json"
            trial = json.loads(trial_path.read_text(encoding="utf-8"))
            trial["runtime"].update(
                {
                    "mode": "managed_shared_controlled_clean",
                    "client_injected": True,
                    "client_origin": "orchestrator_managed_session",
                    "controlled_clean_guarantee": True,
                    "production_components": True,
                }
            )
            trial["runtime"].pop("caller_runtime_audit_supplied", None)
            trial_path.write_text(json.dumps(trial), encoding="utf-8")
            raise OrchestrationError("durable managed abort", artifact="trial.json") from None

    monkeypatch.setattr(pilot_module, "orchestrate", managed_orchestrate)
    with pytest.raises(PilotError, match="durable aborted cell"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            grader_runner=execution.forbidden_grade,
            session_factory=fake_session,
        )

    assert session_exits == 1
    assert execution.trajectory_calls == 0
    assert execution.grade_calls == 0
    assert not (config.output_dir / "index.json").exists()


@pytest.mark.parametrize(
    ("runtime_mode", "instruction_sources", "preflight_document", "expected_error"),
    [
        (
            "managed_shared_controlled_clean",
            [{"scope": "workspace", "relative_path": "AGENTS.md", "sha256": "b" * 64}],
            _formal_preflight_document(),
            "empty instruction-source set",
        ),
        (
            "controlled_clean",
            [],
            _formal_preflight_document(),
            "managed shared runtime preflight",
        ),
        (
            "managed_shared_controlled_clean",
            [],
            {"schema_version": 1, "ok": True, "instruction_sources": {"count": 0}},
            "verify ChatGPT OAuth",
        ),
        (
            "managed_shared_controlled_clean",
            [],
            {
                **_formal_preflight_document(),
                "account": {"available": True, "count": 1.0, "type_verified": True},
            },
            "verify ChatGPT OAuth",
        ),
        (
            "managed_shared_controlled_clean",
            [],
            {**_formal_preflight_document(), "instruction_sources": {"count": False}},
            "verify ChatGPT OAuth",
        ),
    ],
)
def test_formal_pilot_rejects_invalid_runtime_provenance_before_grading(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    runtime_mode: str,
    instruction_sources: list[dict[str, str]],
    preflight_document: dict[str, Any],
    expected_error: str,
) -> None:
    monkeypatch.setenv("http_proxy", "http://present.invalid")
    monkeypatch.setenv("https_proxy", "http://present.invalid")
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()

    @contextlib.asynccontextmanager
    async def fake_session(*args: Any, **kwargs: Any):
        del args, kwargs
        yield SimpleNamespace(client=object(), controlled_runtime_audit=object())

    async def managed_orchestrate(config: OrchestratorConfig, **kwargs: Any) -> dict[str, Any]:
        del kwargs
        trial = await fake.orchestrate(config)
        trial["candidates"][0]["trajectory"]["instruction_sources"] = instruction_sources
        checkpoint_path = config.output_dir / "candidate-checkpoints.jsonl"
        checkpoint_path.write_text(
            "\n".join(json.dumps(item, sort_keys=True) for item in trial["candidates"]) + "\n",
            encoding="utf-8",
        )
        trial["checkpoint"]["sha256"] = _hash(checkpoint_path)
        preflight_path = config.output_dir / "preflight.json"
        preflight_path.write_text(
            json.dumps(preflight_document),
            encoding="utf-8",
        )
        trial["runtime"] = {
            "mode": runtime_mode,
            "formal_trial_eligible": True,
            "preflight": {
                "required": True,
                "performed": True,
                "ok": True,
                "file": "preflight.json",
                "sha256": _hash(preflight_path),
            },
        }
        (config.output_dir / "trial.json").write_text(json.dumps(trial), encoding="utf-8")
        return trial

    def forbidden_grade(*args: Any, **kwargs: Any) -> dict[str, Any]:
        del args, kwargs
        raise AssertionError("instruction-source failure must happen before grading")

    monkeypatch.setattr(pilot_module, "orchestrate", managed_orchestrate)
    with pytest.raises(PilotError, match=expected_error):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            grader_runner=forbidden_grade,
            session_factory=fake_session,
        )


def test_real_pilot_rejects_current_codex_home_as_oauth_profile(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    assert config.oauth_profile is not None
    monkeypatch.setenv("CODEX_HOME", str(config.oauth_profile))

    with pytest.raises(PilotError, match="valid dedicated experiment profile"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
        )
    assert not config.output_dir.exists()


def test_real_pilot_requires_both_lowercase_transport_proxy_keys(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    monkeypatch.setenv("http_proxy", "http://present.invalid")
    monkeypatch.delenv("https_proxy", raising=False)

    with pytest.raises(PilotError, match="lower-case http_proxy and https_proxy"):
        run_pilot(config, frozen_loader=lambda _: tasks)
    assert not config.output_dir.exists()


def test_credential_epoch_revalidation_rejects_reauthentication(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    profile, _codex, _sha256, _version = _finalized_oauth_profile(
        tmp_path,
        tmp_path / "epoch-bound-profile",
    )
    initial = validate_oauth_profile(profile, require_auth=True)
    expected = pilot_module._credential_binding(initial)
    rotated = replace(
        initial,
        credential_epoch="245426ff-dc6c-413b-a7ed-ae6e82379ea1",
    )
    monkeypatch.setattr(
        pilot_module,
        "validate_oauth_profile",
        lambda *_args, **_kwargs: rotated,
    )

    with pytest.raises(PilotError, match="credential epoch changed"):
        pilot_module._revalidate_credential_binding(
            PilotConfig(
                design_path=tmp_path / "unused-design.json",
                tasks_path=tmp_path / "unused-tasks.json",
                base_repo=tmp_path,
                output_dir=tmp_path / "unused-output",
                oauth_profile=profile,
            ),
            expected,
        )


def test_injected_runner_does_not_validate_or_open_an_oauth_profile(tmp_path: Path) -> None:
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = PilotConfig(
        design_path=design_path,
        tasks_path=tasks_path,
        base_repo=repository,
        output_dir=tmp_path / "injected-output",
        oauth_profile=tmp_path / "intentionally-missing-profile",
    )
    fake = FakeExecution()

    index = run_pilot(
        config,
        frozen_loader=lambda _: tasks,
        orchestrator_runner=fake.orchestrate,
        grader_runner=fake.grade,
    )

    assert index["status"] == "completed"
    assert not config.oauth_profile.exists()
    manifest = json.loads((config.output_dir / "run-manifest.json").read_text())
    assert manifest["run_id"].startswith("diagnostic-")
    assert manifest["formal_execution_identity"] is None
    assert manifest["formal_execution_run_id"] is None
    assert manifest["credential_epoch_binding"] is None
    assert manifest["runtime"]["execution_mode"] == "injected_test_only"
    assert manifest["runtime"]["formal_trial_required"] is False
    assert manifest["runtime"]["app_server_processes_per_invocation_cap"] == 0
    assert manifest["runtime"]["oauth"] == {
        "applicable": False,
        "profile_required": False,
        "profile_usage_policy": "not_used",
        "profile_kind": None,
        "provenance_seal_required": False,
        "credential_store": None,
        "forced_login_method": None,
        "account_read_preflight": "not_performed_in_injected_test_path",
        "profile_path_recorded": False,
        "credential_content_read_by_harness": False,
        "credential_content_copied_by_harness": False,
        "daily_codex_profile_allowed": False,
        "exclusive_profile_lock_scope": "not_applicable",
        "refresh_writer_processes_per_invocation_cap": 0,
    }


def test_managed_diagnostic_cannot_resume_through_the_injected_test_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("http_proxy", "http://present.invalid")
    monkeypatch.setenv("https_proxy", "http://present.invalid")
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    fake = FakeExecution()

    @contextlib.asynccontextmanager
    async def fake_session(*args: Any, **kwargs: Any):
        del args, kwargs
        yield SimpleNamespace(client=object(), controlled_runtime_audit=object())

    async def managed_orchestrate(config: OrchestratorConfig, **kwargs: Any) -> dict[str, Any]:
        del kwargs
        trial = await fake.orchestrate(config)
        preflight_path = config.output_dir / "preflight.json"
        preflight_path.write_text(
            json.dumps(_formal_preflight_document()),
            encoding="utf-8",
        )
        trial["runtime"] = {
            "mode": "managed_shared_controlled_clean",
            "formal_trial_eligible": True,
            "preflight": {
                "required": True,
                "performed": True,
                "ok": True,
                "file": "preflight.json",
                "sha256": _hash(preflight_path),
            },
        }
        (config.output_dir / "trial.json").write_text(json.dumps(trial), encoding="utf-8")
        return trial

    def interrupted_grade(*args: Any, **kwargs: Any) -> dict[str, Any]:
        del args, kwargs
        raise RuntimeError("stop after formal candidate persistence")

    monkeypatch.setattr(pilot_module, "orchestrate", managed_orchestrate)
    with pytest.raises(RuntimeError, match="stop after formal candidate persistence"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            grader_runner=interrupted_grade,
            session_factory=fake_session,
        )
    assert fake.protocol_calls == ["primary"]

    with pytest.raises(PilotError, match="run-manifest.json does not match the frozen run"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            orchestrator_runner=fake.orchestrate,
            grader_runner=fake.grade,
        )
    assert fake.protocol_calls == ["primary"]


def test_managed_cell_profile_must_match_the_batch_lease(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("http_proxy", "http://present.invalid")
    monkeypatch.setenv("https_proxy", "http://present.invalid")
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    config = _config(tmp_path, repository, design_path, tasks_path)
    mismatched_root = tmp_path / "different-profile"
    mismatched_root.mkdir(mode=0o700)

    @contextlib.contextmanager
    def mismatched_lock(*args: Any, **kwargs: Any):
        del args, kwargs
        yield SimpleNamespace(
            root=mismatched_root.resolve(),
            status=validate_oauth_profile(config.oauth_profile),
        )

    @contextlib.asynccontextmanager
    async def fake_session(*args: Any, **kwargs: Any):
        del args, kwargs
        yield SimpleNamespace(client=object(), controlled_runtime_audit=object())

    async def forbidden_orchestrate(*args: Any, **kwargs: Any) -> dict[str, Any]:
        del args, kwargs
        raise AssertionError("a mismatched profile must fail before orchestration")

    monkeypatch.setattr(pilot_module, "orchestrate", forbidden_orchestrate)
    with pytest.raises(PilotError, match="does not match the batch profile lease"):
        run_pilot(
            config,
            frozen_loader=lambda _: tasks,
            profile_lock_factory=mismatched_lock,
            session_factory=fake_session,
        )


@pytest.mark.parametrize("relationship", ["inside_base", "equals_output", "contains_work"])
def test_real_pilot_rejects_oauth_profile_overlap_before_writes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    relationship: str,
) -> None:
    monkeypatch.setenv("http_proxy", "http://present.invalid")
    monkeypatch.setenv("https_proxy", "http://present.invalid")
    repository, commit = _repository(tmp_path)
    tasks_path, tasks = _frozen_tasks(tmp_path, commit)
    design_path = _write_design(tmp_path, [_cell("primary", pool_size=1)])
    output_dir = tmp_path / "pilot-output"
    work_dir = tmp_path / "pilot-private"
    if relationship == "inside_base":
        # A fresh formal OAuth profile must not be created below a writable
        # parent; make the deliberately overlapping fixture private first.
        repository.chmod(0o700)
        profile = repository / "experiment-oauth"
    elif relationship == "equals_output":
        profile = output_dir
    else:
        profile = tmp_path / "oauth-parent"
        work_dir = profile / "private-work"
    profile, codex, codex_sha256, codex_version = _finalized_oauth_profile(
        tmp_path,
        profile,
    )
    config = PilotConfig(
        design_path=design_path,
        tasks_path=tasks_path,
        base_repo=repository,
        output_dir=output_dir,
        work_dir=work_dir,
        oauth_profile=profile,
        codex=str(codex),
        expected_codex_sha256=codex_sha256,
        expected_codex_version=codex_version,
    )

    with pytest.raises(PilotError, match="oauth_profile must be disjoint"):
        run_pilot(config, frozen_loader=lambda _: tasks)
    if relationship != "equals_output":
        assert not output_dir.exists()
