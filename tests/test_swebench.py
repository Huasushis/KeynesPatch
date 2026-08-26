import hashlib
import json
from copy import deepcopy
from pathlib import Path

import pytest

from runner import swebench
from runner.swebench import (
    SWEbenchError,
    SWEbenchGradeResult,
    SWEbenchGraderRuntime,
    load_frozen_swebench_tasks,
)


def _task_document():
    prompt = swebench._task_prompt("Fix the regression.")
    base_commit = "a" * 40
    return {
        "schema_version": 1,
        "benchmark": "SWE-bench Lite",
        "dataset": "SWE-bench/SWE-bench_Lite",
        "split": "test",
        "sample_size": 1,
        "base_commit": base_commit,
        "source_provenance": {
            "repository": "org/repository",
            "instance_id": "org__repository-123",
            "dataset_base_commit": base_commit,
            "image": "swebench/sweb.eval.x86_64.org_1776_repository-123",
            "image_id": f"sha256:{'b' * 64}",
            "image_head": "c" * 40,
            "image_content_equal_to_base": True,
            "image_mode_only_delta": True,
        },
        "tasks": [
            {
                "task_id": "org__repository-123",
                "task_prompt": prompt,
                "task_prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
                "base_commit": base_commit,
                "fail_to_pass_count": 1,
                "pass_to_pass_count": 7,
                "difficulty": None,
            }
        ],
    }


def _write_document(path, document):
    path.write_text(json.dumps(document), encoding="utf-8")


def test_load_frozen_swebench_tasks_accepts_exact_answer_free_document(tmp_path):
    path = tmp_path / "tasks.json"
    document = _task_document()
    _write_document(path, document)

    loaded = load_frozen_swebench_tasks(path)

    assert loaded == document
    serialized = json.dumps(loaded)
    assert '"patch"' not in serialized
    assert '"test_patch"' not in serialized
    assert '"eval_script"' not in serialized


@pytest.mark.parametrize(
    "mutate",
    [
        lambda document: document.update({"patch": "answer"}),
        lambda document: document["source_provenance"].update({"test_patch": "hidden"}),
        lambda document: document["tasks"][0].update({"eval_script": "hidden"}),
        lambda document: document["tasks"][0].update({"task_prompt_sha256": "0" * 64}),
        lambda document: document["tasks"][0].update({"fail_to_pass_count": True}),
        lambda document: document["tasks"][0].update({"pass_to_pass_count": 0}),
    ],
)
def test_load_frozen_swebench_tasks_rejects_tampering_and_answer_fields(tmp_path, mutate):
    path = tmp_path / "tasks.json"
    document = deepcopy(_task_document())
    mutate(document)
    _write_document(path, document)

    with pytest.raises(SWEbenchError):
        load_frozen_swebench_tasks(path)


def test_task_prompt_is_stable_and_does_not_claim_answer_visibility():
    prompt = swebench._task_prompt("  Fix the regression.  ")

    assert prompt.endswith("Fix the regression.")
    assert "frozen grader is external and hidden" in prompt
    assert "reference patch" not in prompt.casefold()


def test_pinned_rg_rejects_an_unfrozen_executable(tmp_path, monkeypatch):
    executable = tmp_path / "rg"
    executable.write_bytes(b"not the frozen binary")
    executable.chmod(0o755)
    monkeypatch.setattr(swebench.shutil, "which", lambda _name: str(executable))

    with pytest.raises(SWEbenchError, match="frozen identity"):
        swebench._pinned_rg()


def test_grader_public_projection_excludes_private_test_material(tmp_path):
    runtime = SWEbenchGraderRuntime(
        instance_id="org__repository-123",
        dataset="dataset",
        split="test",
        image="swebench/sweb.eval.x86_64.org_1776_repository-123",
        image_id=f"sha256:{'b' * 64}",
        image_head="c" * 40,
        base_commit="a" * 40,
        fail_to_pass_count=1,
        pass_to_pass_count=7,
        swebench_version="5.0.2",
        datasets_version="5.0.1",
        rg_sha256=swebench.EXPECTED_RG_SHA256,
        protocol_sha256="d" * 64,
        test_spec={"private": "test material"},
        rg_path=Path(tmp_path / "rg"),
    )

    public = runtime.to_public_dict()

    assert "test_spec" not in public
    assert "rg_path" not in public
    assert "private" not in json.dumps(public)


def test_empty_patch_baseline_writes_content_safe_exclusive_record(tmp_path, monkeypatch):
    tasks_path = tmp_path / "tasks.json"
    _write_document(tasks_path, _task_document())
    runtime = SWEbenchGraderRuntime(
        instance_id="org__repository-123",
        dataset="dataset",
        split="test",
        image="swebench/sweb.eval.x86_64.org_1776_repository-123",
        image_id=f"sha256:{'b' * 64}",
        image_head="c" * 40,
        base_commit="a" * 40,
        fail_to_pass_count=1,
        pass_to_pass_count=7,
        swebench_version="5.0.2",
        datasets_version="5.0.1",
        rg_sha256=swebench.EXPECTED_RG_SHA256,
        protocol_sha256="d" * 64,
        test_spec={"private": "test material"},
        rg_path=tmp_path / "rg",
    )
    monkeypatch.setattr(swebench, "preflight_swebench_grader", lambda _tasks: runtime)

    def fake_grade(**kwargs):
        assert kwargs["patch_path"].read_bytes() == b""
        return SWEbenchGradeResult(
            candidate_id="empty-patch-negative-baseline",
            task_id=runtime.instance_id,
            status="fail",
            duration_seconds=1.25,
            timeout_seconds=600.0,
            resolved=False,
            runtime=runtime,
        )

    monkeypatch.setattr(swebench, "grade_swebench_patch", fake_grade)
    output = tmp_path / "baseline.json"
    result = swebench.run_empty_patch_baseline(
        tasks_path=tasks_path,
        output_path=output,
        private_log_root=tmp_path / "private",
        timeout_seconds=600.0,
    )

    assert result["gate_pass"] is True
    assert result["empty_patch_sha256"] == hashlib.sha256(b"").hexdigest()
    assert "test material" not in output.read_text(encoding="utf-8")
    with pytest.raises(SWEbenchError, match="overwrite"):
        swebench.run_empty_patch_baseline(
            tasks_path=tasks_path,
            output_path=output,
            private_log_root=tmp_path / "private-2",
            timeout_seconds=600.0,
        )
