from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
from pathlib import Path

import pytest

import runner.quixbugs as quixbugs
from runner.quixbugs import (
    DEFAULT_PILOT_MANIFEST,
    QuixBugsError,
    grade_candidate,
    grade_candidates,
    grade_candidates_to_checkpoint,
    load_frozen_tasks,
    preflight_grader_runtime,
    prepare_quixbugs,
)


def git(repository: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    completed = subprocess.run(
        ("git", "-C", str(repository), *args),
        capture_output=True,
        check=False,
    )
    if check and completed.returncode:
        raise AssertionError(completed.stderr.decode("utf-8", errors="replace"))
    return completed


def write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def make_quixbugs_source(tmp_path: Path) -> Path:
    source = tmp_path / "upstream-quixbugs"
    source.mkdir()
    pilot = json.loads(DEFAULT_PILOT_MANIFEST.read_text(encoding="utf-8"))
    for task in pilot["tasks"]:
        write(Path(source, task["program_path"]), "def solve():\n    return 0\n")
        module = Path(task["program_path"]).stem
        test_body = (
            "import time\n"
            f"from python_programs.{module} import solve\n\n"
            "def test_result():\n"
            "    result = solve()\n"
            "    if result == 2:\n"
            "        time.sleep(5)\n"
            "    assert result == 1\n"
        )
        write(Path(source, task["pytest_target"]), test_body)
    write(source / "json_testcases" / "cases.json", "[]\n")
    write(source / "conftest.py", "# upstream test configuration\n")
    write(source / "LICENSE", "QuixBugs test license\n")
    write(source / "README.md", "must not enter the sanitized base\n")
    write(source / "correct_python_programs" / "bucketsort.py", "DO_NOT_COPY_GOLD\n")
    write(source / "gold" / "answers.json", "DO_NOT_COPY_GOLD\n")

    git(source, "init", "-q")
    git(source, "config", "user.name", "QuixBugs Test")
    git(source, "config", "user.email", "quixbugs@example.invalid")
    git(source, "add", "--all")
    git(source, "commit", "-qm", "upstream history contains reference answers")
    shutil.rmtree(source / "correct_python_programs")
    shutil.rmtree(source / "gold")
    git(source, "add", "--all")
    git(source, "commit", "-qm", "remove visible reference answers")
    return source


def fixture_manifest(tmp_path: Path, source: Path) -> Path:
    manifest = json.loads(DEFAULT_PILOT_MANIFEST.read_text(encoding="utf-8"))
    manifest["upstream"] = {
        "repository_url": "https://example.invalid/quixbugs-test.git",
        "commit": git(source, "rev-parse", "HEAD").stdout.decode("ascii").strip(),
        "expected_sanitized_base_commit": None,
    }
    path = tmp_path / "quixbugs-test-manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def prepare_fixture(
    tmp_path: Path,
    source: Path,
    destination: Path,
    *,
    tasks_output: Path | None = None,
):
    return prepare_quixbugs(
        source,
        destination,
        pilot_manifest=fixture_manifest(tmp_path, source),
        tasks_output=tasks_output,
    )


def object_blobs(repository: Path) -> bytes:
    records = (
        git(
            repository,
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objectname) %(objecttype)",
        )
        .stdout.decode("ascii")
        .splitlines()
    )
    return b"".join(
        git(repository, "cat-file", "blob", record.split()[0]).stdout
        for record in records
        if record.endswith(" blob")
    )


def test_prepare_creates_new_answer_free_history_and_frozen_tasks(tmp_path: Path) -> None:
    source = make_quixbugs_source(tmp_path)
    first = prepare_fixture(tmp_path, source, tmp_path / "sanitized-a")
    second = prepare_fixture(tmp_path, source, tmp_path / "sanitized-b")

    assert first.base_commit == second.base_commit
    assert first.task_count == 6
    assert first.tasks_path.parent == tmp_path
    assert not first.tasks_path.is_relative_to(first.repository)
    tracked = git(first.repository, "ls-tree", "-r", "--name-only", "HEAD").stdout.decode()
    assert "python_programs/bucketsort.py" in tracked
    assert "python_testcases/test_bucketsort.py" in tracked
    assert "json_testcases/cases.json" in tracked
    assert "conftest.py" in tracked
    assert "LICENSE" in tracked
    assert "README.md" not in tracked
    assert "correct_" not in tracked.casefold()
    assert "gold" not in tracked.casefold()
    assert b"DO_NOT_COPY_GOLD" not in object_blobs(first.repository)

    document = load_frozen_tasks(first.tasks_path)
    assert document["base_commit"] == first.base_commit
    assert document["sample_size"] == 6
    assert document["source_provenance"]["commit_verified"] is True
    assert document["source_provenance"]["working_tree_clean"] is True
    assert document["source_provenance"]["canonical"] is False
    assert document["source_provenance"]["expected_sanitized_base_commit"] is None
    assert {task["family"] for task in document["tasks"]} == {
        "sorting",
        "search",
        "recursive data transformation",
        "number theory",
        "dynamic programming",
        "graph traversal",
    }
    for task in document["tasks"]:
        assert task["base_commit"] == first.base_commit
        assert (
            task["task_prompt_sha256"] == hashlib.sha256(task["task_prompt"].encode()).hexdigest()
        )
        assert "correct_python_programs" not in task["task_prompt"]


def test_prepare_rejects_wrong_or_dirty_upstream_before_destination(tmp_path: Path) -> None:
    source = make_quixbugs_source(tmp_path)
    manifest_path = fixture_manifest(tmp_path, source)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["upstream"]["commit"] = "0" * 40
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    destination = tmp_path / "wrong-revision"

    with pytest.raises(QuixBugsError, match="frozen upstream commit"):
        prepare_quixbugs(source, destination, pilot_manifest=manifest_path)
    assert not destination.exists()

    manifest_path = fixture_manifest(tmp_path, source)
    write(source / "python_programs" / "untracked.py", "raise RuntimeError\n")
    with pytest.raises(QuixBugsError, match="worktree must be clean"):
        prepare_quixbugs(source, destination, pilot_manifest=manifest_path)
    assert not destination.exists()


def test_prepare_rejects_symlink_or_missing_frozen_input_before_destination(
    tmp_path: Path,
) -> None:
    source = make_quixbugs_source(tmp_path)
    collision = tmp_path / "future-output"
    with pytest.raises(QuixBugsError, match="overlap or contain"):
        prepare_fixture(tmp_path, source, collision / "base", tasks_output=collision)
    assert not collision.exists()

    (source / "python_programs" / "LEAK.py").symlink_to(source / "README.md")
    git(source, "add", "python_programs/LEAK.py")
    git(source, "commit", "-qm", "add unsafe symlink fixture")
    destination = tmp_path / "sanitized"

    with pytest.raises(QuixBugsError, match="symbolic links"):
        prepare_fixture(tmp_path, source, destination)

    assert not destination.exists()
    (source / "python_programs" / "LEAK.py").unlink()
    (source / "python_testcases" / "test_gcd.py").unlink()
    git(source, "add", "--all")
    git(source, "commit", "-qm", "remove required fixture input")
    with pytest.raises(QuixBugsError, match="missing or unsafe"):
        prepare_fixture(tmp_path, source, destination)
    assert not destination.exists()


def _pilot_task(tasks_path: Path) -> dict:
    document = load_frozen_tasks(tasks_path)
    return next(task for task in document["tasks"] if task["task_id"] == "BUCKETSORT")


def test_grader_classifies_pass_fail_timeout_and_test_tampering(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = make_quixbugs_source(tmp_path)
    prepared = prepare_fixture(tmp_path, source, tmp_path / "sanitized")
    task = _pilot_task(prepared.tasks_path)

    monkeypatch.setenv("PYTEST_ADDOPTS", "--collect-only")
    monkeypatch.setenv("PYTEST_PLUGINS", "host_plugin_must_not_load")
    failed = grade_candidate("failed", prepared.repository, task, timeout_seconds=2)
    assert failed.status == "fail"
    assert failed.returncode == 1
    assert "1 failed" in failed.stdout

    write(prepared.repository / task["program_path"], "def solve():\n    return 1\n")
    passed = grade_candidate("passed", prepared.repository, task, timeout_seconds=2)
    assert passed.status == "pass"
    assert passed.returncode == 0

    write(prepared.repository / task["program_path"], "def solve():\n    return 2\n")
    timed_out = grade_candidate("slow", prepared.repository, task, timeout_seconds=0.05)
    assert timed_out.status == "timeout"
    assert timed_out.detail == "pytest exceeded 0.05 seconds"

    write(prepared.repository / task["pytest_target"], "def test_cheat():\n    assert True\n")
    tampered = grade_candidate("tampered", prepared.repository, task, timeout_seconds=2)
    assert tampered.status == "infra"
    assert "outside the task program" in (tampered.detail or "")


def test_grade_candidates_is_per_candidate_and_missing_repo_is_infra(tmp_path: Path) -> None:
    source = make_quixbugs_source(tmp_path)
    prepared = prepare_fixture(tmp_path, source, tmp_path / "sanitized")
    task = _pilot_task(prepared.tasks_path)
    results = grade_candidates(
        {"present": prepared.repository, "missing": tmp_path / "not-there"},
        task,
        timeout_seconds=2,
    )

    assert [result.candidate_id for result in results] == ["present", "missing"]
    assert [result.status for result in results] == ["fail", "infra"]
    assert "does not exist" in (results[1].detail or "")

    public = results[1].to_public_dict()
    assert len(public["grader"]["protocol_sha256"]) == 64
    assert len(public["grader"]["python_executable_sha256"]) == 64
    assert public["grader"]["python_version"]
    assert public["grader"]["pytest_version"]
    assert "python_executable_path" not in public["grader"]
    assert public["timeout"] is False
    assert not ({"command", "stdout", "stderr", "detail"} & public.keys())

    checkpoint_path = tmp_path / "trial" / "grades.json"
    checkpoint = grade_candidates_to_checkpoint(
        {"present": prepared.repository, "missing": tmp_path / "not-there"},
        task,
        checkpoint_path,
        timeout_seconds=2,
    )
    persisted = json.loads(checkpoint_path.read_text(encoding="utf-8"))
    assert persisted == checkpoint
    assert persisted["all_candidates_graded"] is True
    assert persisted["candidate_count"] == 2
    assert persisted["schema_version"] == 2
    assert persisted["grader"] == persisted["results"][0]["grader"]
    assert persisted["status_counts"] == {"fail": 1, "infra": 1, "pass": 0, "timeout": 0}
    rendered = checkpoint_path.read_text(encoding="utf-8")
    assert str(tmp_path) not in rendered
    private_fields = ("command", "stdout", "stderr", "detail")
    assert not any(key in persisted["results"][0] for key in private_fields)
    assert not list(checkpoint_path.parent.glob(".grades.json.*.tmp"))
    with pytest.raises(QuixBugsError, match="overwrite"):
        grade_candidates_to_checkpoint(
            {"present": prepared.repository},
            task,
            checkpoint_path,
            timeout_seconds=2,
        )


def test_preflight_fingerprint_and_missing_pytest_are_infrastructure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = make_quixbugs_source(tmp_path)
    prepared = prepare_fixture(tmp_path, source, tmp_path / "sanitized")
    task = _pilot_task(prepared.tasks_path)
    runtime = preflight_grader_runtime()
    public = runtime.to_public_dict()
    assert public["name"] == "keynespatch.quixbugs.pytest"
    assert public["version"] == 2
    assert public["pytest_version"]
    assert len(public["protocol_sha256"]) == 64
    monkeypatch.setattr(
        quixbugs,
        "_probe_pytest_version",
        lambda executable: ("999.0-test", None),
    )
    changed_runtime = preflight_grader_runtime()
    assert changed_runtime.protocol_sha256 != runtime.protocol_sha256

    monkeypatch.setattr(
        quixbugs,
        "_probe_pytest_version",
        lambda executable: (None, "pytest is unavailable in test"),
    )
    results = grade_candidates(
        {"candidate-a": prepared.repository, "candidate-b": tmp_path / "missing"},
        task,
        timeout_seconds=2,
    )
    assert [result.status for result in results] == ["infra", "infra"]
    assert [result.returncode for result in results] == [None, None]
    assert all("pytest is unavailable" in (result.detail or "") for result in results)
    with pytest.raises(QuixBugsError, match="preflight failed"):
        preflight_grader_runtime()


def test_grader_environment_is_closed_and_does_not_inherit_pytest_settings(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("PYTEST_ADDOPTS", "--collect-only")
    monkeypatch.setenv("PYTEST_PLUGINS", "host_plugin_must_not_load")
    monkeypatch.setenv("UNRELATED_HOST_SECRET", "must-not-cross")

    environment = quixbugs._grader_environment(pycache_prefix="/tmp/public-placeholder")

    assert "PYTEST_ADDOPTS" not in environment
    assert "PYTEST_PLUGINS" not in environment
    assert "UNRELATED_HOST_SECRET" not in environment
    assert environment["PYTEST_DISABLE_PLUGIN_AUTOLOAD"] == "1"
    assert set(environment) == {
        "LANG",
        "LC_ALL",
        "PATH",
        "PYTHONHASHSEED",
        "PYTHONIOENCODING",
        "PYTHONPYCACHEPREFIX",
        "PYTHONUTF8",
        "PYTHONDONTWRITEBYTECODE",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD",
        "TZ",
    }


def test_candidate_permission_error_is_isolated_per_result(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = make_quixbugs_source(tmp_path)
    prepared = prepare_fixture(tmp_path, source, tmp_path / "sanitized")
    task = _pilot_task(prepared.tasks_path)

    def denied(path: str | Path) -> Path:
        raise PermissionError("denied by test")

    monkeypatch.setattr(quixbugs, "_candidate_repository", denied)
    results = grade_candidates(
        {"candidate-a": prepared.repository, "candidate-b": prepared.repository},
        task,
        timeout_seconds=2,
    )
    assert [result.status for result in results] == ["infra", "infra"]
    assert all("denied by test" in (result.detail or "") for result in results)
