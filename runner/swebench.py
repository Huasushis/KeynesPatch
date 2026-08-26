"""Prepare one answer-free SWE-bench base and run its frozen Docker grader.

The candidate repository is copied from an already-cached official evaluation
image and reset to the dataset's exact base commit.  Dataset answer fields and
the generated evaluation script are loaded only in the host-side grader; they
are never written into the candidate repository or its public task document.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import importlib.metadata
import json
import re
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from runner.v5_broker import MAX_TOOL_OUTPUT_BYTES, ActionExecution

DEFAULT_DATASET = "SWE-bench/SWE-bench_Lite"
DEFAULT_SPLIT = "test"
GRADER_NAME = "swebench.harness.run_evaluation"
GRADER_VERSION = 1
EXPECTED_RG_SHA256 = "e62198eb19b136b88c330af83647b5a962cb99b6b1f066758568f12de1974849"
_INSTANCE_ID = re.compile(r"[A-Za-z0-9_.-]+__[A-Za-z0-9_.-]+-[0-9]+\Z")
_IMAGE_NAME = re.compile(r"swebench/sweb\.eval\.[A-Za-z0-9_./:-]+\Z")
_OBJECT_ID = re.compile(r"[0-9a-f]{40,64}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_GRADER_LOCK = threading.Lock()


class SWEbenchError(RuntimeError):
    """A SWE-bench preparation, command, or grading invariant failed."""


@dataclass(frozen=True, slots=True)
class PreparedSWEbench:
    """One exact public candidate base plus its external task document."""

    repository: Path
    tasks_path: Path
    instance_id: str
    base_commit: str
    image: str
    image_id: str
    image_head: str


@dataclass(frozen=True, slots=True)
class SWEbenchGraderRuntime:
    """Pinned host-side grader identity; ``test_spec`` remains private."""

    instance_id: str
    dataset: str
    split: str
    image: str
    image_id: str
    image_head: str
    base_commit: str
    fail_to_pass_count: int
    pass_to_pass_count: int
    swebench_version: str
    datasets_version: str
    rg_sha256: str
    protocol_sha256: str
    test_spec: Any = field(repr=False, compare=False)
    rg_path: Path = field(repr=False, compare=False)

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "name": GRADER_NAME,
            "version": GRADER_VERSION,
            "protocol_sha256": self.protocol_sha256,
            "dataset": self.dataset,
            "split": self.split,
            "image": self.image,
            "image_id": self.image_id,
            "image_head": self.image_head,
            "base_commit": self.base_commit,
            "fail_to_pass_count": self.fail_to_pass_count,
            "pass_to_pass_count": self.pass_to_pass_count,
            "swebench_version": self.swebench_version,
            "datasets_version": self.datasets_version,
            "rg_sha256": self.rg_sha256,
        }


GradeStatus = Literal["pass", "fail", "timeout", "infra"]


@dataclass(frozen=True, slots=True)
class SWEbenchGradeResult:
    """Content-free public result for one official container evaluation."""

    candidate_id: str
    task_id: str
    status: GradeStatus
    duration_seconds: float
    timeout_seconds: float
    resolved: bool | None
    runtime: SWEbenchGraderRuntime
    detail_code: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "candidate_id": self.candidate_id,
            "task_id": self.task_id,
            "status": self.status,
            "duration_seconds": self.duration_seconds,
            "timeout": self.status == "timeout",
            "timeout_seconds": self.timeout_seconds,
            "resolved": self.resolved,
            "detail_code": self.detail_code,
            "grader": self.runtime.to_public_dict(),
        }


def _canonical_json(value: object) -> bytes:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode()


def _sha256_json(value: object) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _pinned_rg() -> tuple[Path, str]:
    candidate = shutil.which("rg")
    if candidate is None:
        raise SWEbenchError("the Codex ripgrep companion is unavailable")
    try:
        path = Path(candidate).resolve(strict=True)
    except OSError as exc:
        raise SWEbenchError("the Codex ripgrep companion is unavailable") from exc
    if not path.is_file() or not path.stat().st_mode & 0o111:
        raise SWEbenchError("the Codex ripgrep companion is not executable")
    identity = _sha256_file(path)
    if identity != EXPECTED_RG_SHA256:
        raise SWEbenchError("the ripgrep companion does not match the frozen identity")
    return path, identity


def _run(
    argv: Sequence[str],
    *,
    cwd: Path | None = None,
    timeout: float = 120.0,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    try:
        completed = subprocess.run(
            tuple(argv),
            cwd=cwd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise SWEbenchError(f"command failed to complete: {argv[0]}") from exc
    if check and completed.returncode != 0:
        raise SWEbenchError(f"command returned nonzero: {argv[0]}")
    return completed


def _text(completed: subprocess.CompletedProcess[bytes]) -> str:
    try:
        return completed.stdout.decode("utf-8", errors="strict").strip()
    except UnicodeError as exc:
        raise SWEbenchError("command returned non-UTF-8 output") from exc


def _docker_image_id(image: str) -> str:
    if not _IMAGE_NAME.fullmatch(image):
        raise SWEbenchError("dataset returned an invalid evaluation image name")
    identity = _text(_run(("docker", "image", "inspect", "--format", "{{.Id}}", image), timeout=30))
    if not identity.startswith("sha256:") or not _SHA256.fullmatch(
        identity.removeprefix("sha256:")
    ):
        raise SWEbenchError("Docker returned an invalid image identity")
    return identity


def _load_instance(dataset: str, split: str, instance_id: str) -> Mapping[str, Any]:
    if not _INSTANCE_ID.fullmatch(instance_id):
        raise SWEbenchError("invalid SWE-bench instance ID")
    try:
        from swebench.harness.run_evaluation import load_instances

        rows = load_instances(dataset, split, [instance_id], None)
    except Exception as exc:
        raise SWEbenchError("could not load the frozen SWE-bench instance") from exc
    if len(rows) != 1 or rows[0].get("instance_id") != instance_id:
        raise SWEbenchError("dataset did not return exactly the requested instance")
    return rows[0]


def _json_list(value: object, field_name: str) -> list[Any]:
    try:
        parsed = json.loads(value) if isinstance(value, str) else value
    except json.JSONDecodeError as exc:
        raise SWEbenchError(f"dataset field {field_name} is invalid JSON") from exc
    if not isinstance(parsed, list):
        raise SWEbenchError(f"dataset field {field_name} must be a list")
    return parsed


def _git(repository: Path, *args: str, timeout: float = 120.0) -> str:
    return _text(
        _run(
            (
                "git",
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "core.autocrlf=false",
                "-C",
                str(repository),
                *args,
            ),
            timeout=timeout,
        )
    )


def _normalized_tree(repository: Path, commit: str) -> tuple[tuple[str, str, str], ...]:
    output = _git(repository, "ls-tree", "-rz", "--full-tree", commit)
    records: list[tuple[str, str, str]] = []
    for raw in output.split("\0"):
        if not raw:
            continue
        metadata, separator, path = raw.partition("\t")
        pieces = metadata.split()
        if not separator or len(pieces) != 3:
            raise SWEbenchError("Git returned an invalid tree record")
        mode, object_type, object_id = pieces
        normalized_mode = "regular" if mode in {"100644", "100755"} else mode
        records.append((normalized_mode, object_type, f"{object_id}\0{path}"))
    return tuple(records)


def _fresh_path(path: str | Path, label: str) -> Path:
    requested = Path(path).expanduser().absolute()
    if requested.exists() or requested.is_symlink():
        raise SWEbenchError(f"{label} must be a fresh path")
    return requested.resolve(strict=False)


def _write_json_exclusive(path: Path, document: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    try:
        with path.open("x", encoding="utf-8") as handle:
            handle.write(content)
    except FileExistsError as exc:
        raise SWEbenchError("refusing to overwrite a frozen task document") from exc


def _task_prompt(problem_statement: str) -> str:
    return (
        "Resolve the following repository issue. Inspect the existing implementation, "
        "make the smallest correct source change, and validate it with relevant tests. "
        "Do not modify tests or benchmark metadata. The frozen grader is external and "
        "hidden.\n\n"
        f"{problem_statement.strip()}"
    )


def prepare_swebench_task(
    *,
    instance_id: str,
    destination: str | Path,
    tasks_output: str | Path,
    dataset: str = DEFAULT_DATASET,
    split: str = DEFAULT_SPLIT,
) -> PreparedSWEbench:
    """Copy a cached evaluation image's source and freeze one public task."""

    repository = _fresh_path(destination, "candidate repository")
    task_path = _fresh_path(tasks_output, "task document")
    if (
        repository == task_path
        or repository in task_path.parents
        or task_path in repository.parents
    ):
        raise SWEbenchError("task document and candidate repository must be disjoint")
    instance = _load_instance(dataset, split, instance_id)
    base_commit = instance.get("base_commit")
    image = instance.get("image")
    repo_name = instance.get("repo")
    problem_statement = instance.get("problem_statement")
    if not isinstance(base_commit, str) or not _OBJECT_ID.fullmatch(base_commit):
        raise SWEbenchError("dataset returned an invalid base commit")
    if not isinstance(image, str) or not _IMAGE_NAME.fullmatch(image):
        raise SWEbenchError("dataset returned an invalid image name")
    if not isinstance(repo_name, str) or not repo_name:
        raise SWEbenchError("dataset returned an invalid repository name")
    if not isinstance(problem_statement, str) or not problem_statement.strip():
        raise SWEbenchError("dataset returned an empty problem statement")
    fail_to_pass = _json_list(instance.get("FAIL_TO_PASS"), "FAIL_TO_PASS")
    pass_to_pass = _json_list(instance.get("PASS_TO_PASS"), "PASS_TO_PASS")
    image_id = _docker_image_id(image)

    repository.parent.mkdir(parents=True, exist_ok=True)
    container_name = f"keynespatch-prepare-{uuid.uuid4().hex}"
    container_id: str | None = None
    try:
        container_id = _text(
            _run(
                (
                    "docker",
                    "create",
                    "--name",
                    container_name,
                    "--network",
                    "none",
                    "--entrypoint",
                    "/bin/bash",
                    image,
                    "-lc",
                    "exit 0",
                ),
                timeout=60,
            )
        )
        repository.mkdir(mode=0o755)
        _run(("docker", "cp", f"{container_id}:/testbed/.", str(repository)), timeout=600)
    except Exception:
        if repository.exists() and not any(repository.iterdir()):
            repository.rmdir()
        raise
    finally:
        if container_id is not None:
            _run(("docker", "rm", "--force", container_id), timeout=30, check=False)

    try:
        if repository.is_symlink() or not (repository / ".git").is_dir():
            raise SWEbenchError("copied testbed is not a standalone Git repository")
        if _git(repository, "rev-parse", "--show-toplevel") != str(repository):
            raise SWEbenchError("copied testbed Git root does not match destination")
        image_head = _git(repository, "rev-parse", "--verify", "HEAD^{commit}")
        if not _OBJECT_ID.fullmatch(image_head):
            raise SWEbenchError("copied image has an invalid Git HEAD")
        if _git(repository, "status", "--porcelain=v1", "--untracked-files=all"):
            raise SWEbenchError("copied image testbed is not clean")
        ancestry = _run(
            ("git", "-C", str(repository), "merge-base", "--is-ancestor", base_commit, image_head),
            check=False,
        )
        if ancestry.returncode != 0:
            raise SWEbenchError("dataset base commit is not an ancestor of image HEAD")
        if _normalized_tree(repository, base_commit) != _normalized_tree(repository, image_head):
            raise SWEbenchError("image HEAD differs from the dataset base in file content")
        _git(repository, "reset", "--hard", base_commit)
        if _git(repository, "rev-parse", "HEAD") != base_commit:
            raise SWEbenchError("candidate repository did not reset to the dataset base")
        if _git(repository, "status", "--porcelain=v1", "--untracked-files=all"):
            raise SWEbenchError("candidate repository is not clean after reset")
    except Exception:
        # The caller supplied a fresh destination.  Keep a non-empty failed copy
        # for inspection instead of recursively deleting it here.
        raise

    prompt = _task_prompt(problem_statement)
    document = {
        "schema_version": 1,
        "benchmark": "SWE-bench Lite",
        "dataset": dataset,
        "split": split,
        "sample_size": 1,
        "base_commit": base_commit,
        "source_provenance": {
            "repository": repo_name,
            "instance_id": instance_id,
            "dataset_base_commit": base_commit,
            "image": image,
            "image_id": image_id,
            "image_head": image_head,
            "image_content_equal_to_base": True,
            "image_mode_only_delta": image_head != base_commit,
        },
        "tasks": [
            {
                "task_id": instance_id,
                "task_prompt": prompt,
                "task_prompt_sha256": hashlib.sha256(prompt.encode()).hexdigest(),
                "base_commit": base_commit,
                "fail_to_pass_count": len(fail_to_pass),
                "pass_to_pass_count": len(pass_to_pass),
                "difficulty": instance.get("difficulty"),
            }
        ],
    }
    _write_json_exclusive(task_path, document)
    return PreparedSWEbench(
        repository=repository,
        tasks_path=task_path,
        instance_id=instance_id,
        base_commit=base_commit,
        image=image,
        image_id=image_id,
        image_head=image_head,
    )


def load_frozen_swebench_tasks(path: str | Path) -> dict[str, Any]:
    """Load and validate the answer-free task document used by V5."""

    source = Path(path).expanduser().resolve(strict=True)
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise SWEbenchError("could not read frozen SWE-bench task document") from exc
    tasks = document.get("tasks") if isinstance(document, dict) else None
    provenance = document.get("source_provenance") if isinstance(document, dict) else None
    required_document_keys = {
        "schema_version",
        "benchmark",
        "dataset",
        "split",
        "sample_size",
        "base_commit",
        "source_provenance",
        "tasks",
    }
    required_provenance_keys = {
        "repository",
        "instance_id",
        "dataset_base_commit",
        "image",
        "image_id",
        "image_head",
        "image_content_equal_to_base",
        "image_mode_only_delta",
    }
    if (
        not isinstance(document, dict)
        or set(document) != required_document_keys
        or document.get("schema_version") != 1
        or document.get("benchmark") != "SWE-bench Lite"
        or not isinstance(document.get("dataset"), str)
        or not document["dataset"]
        or not isinstance(document.get("split"), str)
        or not document["split"]
        or not isinstance(tasks, list)
        or len(tasks) != 1
        or document.get("sample_size") != 1
        or not isinstance(provenance, dict)
        or set(provenance) != required_provenance_keys
    ):
        raise SWEbenchError("invalid frozen SWE-bench task document")
    task = tasks[0]
    required_task_keys = {
        "task_id",
        "task_prompt",
        "task_prompt_sha256",
        "base_commit",
        "fail_to_pass_count",
        "pass_to_pass_count",
        "difficulty",
    }
    if not isinstance(task, dict) or set(task) != required_task_keys:
        raise SWEbenchError("invalid frozen SWE-bench task fields")
    prompt = task.get("task_prompt")
    task_id = task.get("task_id")
    base_commit = task.get("base_commit")
    if (
        not isinstance(task_id, str)
        or not _INSTANCE_ID.fullmatch(task_id)
        or not isinstance(prompt, str)
        or not prompt.strip()
        or hashlib.sha256(prompt.encode()).hexdigest() != task.get("task_prompt_sha256")
        or not isinstance(base_commit, str)
        or not _OBJECT_ID.fullmatch(base_commit)
        or document.get("base_commit") != base_commit
        or provenance.get("instance_id") != task_id
        or provenance.get("dataset_base_commit") != base_commit
    ):
        raise SWEbenchError("frozen SWE-bench identity or prompt hash mismatch")
    for field_name in ("fail_to_pass_count", "pass_to_pass_count"):
        value = task.get(field_name)
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise SWEbenchError("frozen SWE-bench test counts are invalid")
    image = provenance.get("image")
    image_id = provenance.get("image_id")
    image_head = provenance.get("image_head")
    if (
        not isinstance(image, str)
        or not _IMAGE_NAME.fullmatch(image)
        or not isinstance(image_id, str)
        or not image_id.startswith("sha256:")
        or not _SHA256.fullmatch(image_id.removeprefix("sha256:"))
        or not isinstance(image_head, str)
        or not _OBJECT_ID.fullmatch(image_head)
        or not isinstance(provenance.get("repository"), str)
        or not provenance["repository"]
        or provenance.get("image_content_equal_to_base") is not True
        or not isinstance(provenance.get("image_mode_only_delta"), bool)
    ):
        raise SWEbenchError("frozen SWE-bench image provenance is invalid")
    return document


def preflight_swebench_grader(tasks: Mapping[str, Any]) -> SWEbenchGraderRuntime:
    """Bind the installed harness and cached image to the public task record."""

    task = tasks["tasks"][0]
    provenance = tasks["source_provenance"]
    dataset = tasks["dataset"]
    split = tasks["split"]
    instance = _load_instance(dataset, split, task["task_id"])
    for field_name, expected in (
        ("base_commit", task["base_commit"]),
        ("image", provenance["image"]),
    ):
        if instance.get(field_name) != expected:
            raise SWEbenchError(f"dataset {field_name} changed after preparation")
    problem = instance.get("problem_statement")
    if not isinstance(problem, str) or _task_prompt(problem) != task["task_prompt"]:
        raise SWEbenchError("dataset problem statement changed after preparation")
    image_id = _docker_image_id(provenance["image"])
    if image_id != provenance["image_id"]:
        raise SWEbenchError("cached evaluation image identity changed")
    try:
        from swebench.harness.utils import make_test_spec

        test_spec = make_test_spec(dict(instance))
        swebench_version = importlib.metadata.version("swebench")
        datasets_version = importlib.metadata.version("datasets")
        rg_path, rg_sha256 = _pinned_rg()
    except Exception as exc:
        raise SWEbenchError("installed SWE-bench grader preflight failed") from exc
    protocol = {
        "name": GRADER_NAME,
        "version": GRADER_VERSION,
        "dataset": dataset,
        "split": split,
        "instance_id": task["task_id"],
        "image_id": image_id,
        "base_commit": task["base_commit"],
        "classification": {
            "resolved_true": "pass",
            "resolved_false": "fail",
            "timeout": "timeout",
            "missing_report": "infra",
        },
        "private_test_material_written_to_candidate": False,
        "command_rg_sha256": rg_sha256,
    }
    return SWEbenchGraderRuntime(
        instance_id=task["task_id"],
        dataset=dataset,
        split=split,
        image=provenance["image"],
        image_id=image_id,
        image_head=provenance["image_head"],
        base_commit=task["base_commit"],
        fail_to_pass_count=task["fail_to_pass_count"],
        pass_to_pass_count=task["pass_to_pass_count"],
        swebench_version=swebench_version,
        datasets_version=datasets_version,
        rg_sha256=rg_sha256,
        protocol_sha256=_sha256_json(protocol),
        test_spec=test_spec,
        rg_path=rg_path,
    )


def grade_swebench_patch(
    *,
    candidate_id: str,
    patch_path: str | Path,
    runtime: SWEbenchGraderRuntime,
    private_log_root: str | Path,
    timeout_seconds: float,
) -> SWEbenchGradeResult:
    """Apply one exported patch to a fresh official image and classify it."""

    if timeout_seconds <= 0:
        raise ValueError("timeout must be positive")
    patch_file = Path(patch_path).resolve(strict=True)
    try:
        patch = patch_file.read_text(encoding="utf-8")
    except (OSError, UnicodeError) as exc:
        raise SWEbenchError("candidate patch is not readable UTF-8") from exc
    log_root = Path(private_log_root).expanduser().absolute()
    log_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    prediction = {
        "instance_id": runtime.instance_id,
        "model_name_or_path": f"keynespatch__{candidate_id}",
        "model_patch": patch,
    }
    run_id = f"v5-{uuid.uuid4().hex}"
    started = time.monotonic()
    report: object = None
    detail_code: str | None = None
    try:
        import docker
        from swebench.harness import run_evaluation

        with _GRADER_LOCK:
            original_log_root = run_evaluation.RUN_EVALUATION_LOG_DIR
            run_evaluation.RUN_EVALUATION_LOG_DIR = log_root
            try:
                client = docker.from_env(timeout=max(1800, round(timeout_seconds) + 60))
                result = run_evaluation.run_instance(
                    runtime.test_spec,
                    prediction,
                    client,
                    run_id,
                    timeout=max(1, round(timeout_seconds)),
                    skip_patch=not bool(patch.strip()),
                )
                report = result[1] if isinstance(result, tuple) and len(result) == 2 else None
            finally:
                run_evaluation.RUN_EVALUATION_LOG_DIR = original_log_root
    except Exception as exc:
        detail_code = f"grader_exception_{type(exc).__name__}"
    duration = time.monotonic() - started
    resolved: bool | None = None
    if isinstance(report, Mapping):
        instance_report = report.get(runtime.instance_id)
        if isinstance(instance_report, Mapping) and isinstance(
            instance_report.get("resolved"), bool
        ):
            resolved = instance_report["resolved"]
    if resolved is True:
        status: GradeStatus = "pass"
    elif resolved is False:
        status = "fail"
    elif duration >= timeout_seconds:
        status = "timeout"
        detail_code = detail_code or "grader_timeout_or_missing_report"
    else:
        status = "infra"
        detail_code = detail_code or "grader_missing_report"
    return SWEbenchGradeResult(
        candidate_id=candidate_id,
        task_id=runtime.instance_id,
        status=status,
        duration_seconds=duration,
        timeout_seconds=timeout_seconds,
        resolved=resolved,
        runtime=runtime,
        detail_code=detail_code,
    )


def run_empty_patch_baseline(
    *,
    tasks_path: str | Path,
    output_path: str | Path,
    private_log_root: str | Path,
    timeout_seconds: float,
) -> dict[str, Any]:
    """Run and exclusively record the required answer-free negative baseline."""

    output = Path(output_path).expanduser().absolute()
    if output.exists():
        raise SWEbenchError("refusing to overwrite baseline output")
    tasks = load_frozen_swebench_tasks(tasks_path)
    runtime = preflight_swebench_grader(tasks)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="keynespatch-empty-patch-") as temporary:
        patch_path = Path(temporary) / "empty.patch"
        patch_path.touch(mode=0o600)
        grade = grade_swebench_patch(
            candidate_id="empty-patch-negative-baseline",
            patch_path=patch_path,
            runtime=runtime,
            private_log_root=private_log_root,
            timeout_seconds=timeout_seconds,
        )
    document = {
        "schema_version": 1,
        "design": "swebench-empty-patch-negative-baseline",
        "task_id": runtime.instance_id,
        "base_commit": runtime.base_commit,
        "empty_patch_sha256": hashlib.sha256(b"").hexdigest(),
        "expected_status": "fail",
        "status": grade.status,
        "gate_pass": grade.status == "fail",
        "duration_seconds": grade.duration_seconds,
        "timeout_seconds": grade.timeout_seconds,
        "resolved": grade.resolved,
        "detail_code": grade.detail_code,
        "grader": runtime.to_public_dict(),
        "private_test_material_written_to_public_record": False,
    }
    content = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    try:
        with output.open("x", encoding="utf-8") as handle:
            handle.write(content)
    except FileExistsError as exc:
        raise SWEbenchError("refusing to overwrite baseline output") from exc
    return document


def _bounded(value: bytes) -> str:
    if len(value) <= MAX_TOOL_OUTPUT_BYTES:
        return value.decode("utf-8", errors="replace")
    marker = b"\n[output truncated by KeynesPatch]"
    return (value[: MAX_TOOL_OUTPUT_BYTES - len(marker)] + marker).decode("utf-8", errors="replace")


def _container_command(
    *,
    image: str,
    image_id: str,
    rg_path: Path,
    rg_sha256: str,
    argv: Sequence[str],
    workspace: Path,
    timeout: float,
) -> ActionExecution:
    if _docker_image_id(image) != image_id:
        raise SWEbenchError("evaluation image identity changed before command execution")
    if _sha256_file(rg_path) != rg_sha256:
        raise SWEbenchError("the pinned ripgrep companion changed")
    container_name = f"keynespatch-command-{uuid.uuid4().hex}"
    script = (
        "mkdir -p /tmp/keynespatch-home && "
        "export HOME=/tmp/keynespatch-home && "
        "tar -C /candidate --exclude='./.git' --exclude='.git' -cf - . "
        "| tar --no-same-owner --no-same-permissions -C /testbed -xf - && "
        "git -C /testbed config core.fileMode false && "
        "source /opt/miniconda3/bin/activate testbed && "
        'cd /testbed && exec "$@"'
    )
    created: str | None = None
    timed_out = False
    stdout = b""
    stderr = b""
    exit_code = 125
    try:
        created = _text(
            _run(
                (
                    "docker",
                    "create",
                    "--name",
                    container_name,
                    "--network",
                    "none",
                    "--pids-limit",
                    "1024",
                    "--security-opt",
                    "no-new-privileges",
                    "--cap-drop",
                    "ALL",
                    "--tmpfs",
                    "/tmp:rw,nosuid,nodev,size=2147483648",
                    "--entrypoint",
                    "/bin/bash",
                    image,
                    "-lc",
                    script,
                    "keynespatch-command",
                    *argv,
                ),
                timeout=60,
            )
        )
        _run(
            ("docker", "cp", f"{workspace}/.", f"{created}:/candidate"),
            timeout=300,
        )
        _run(
            ("docker", "cp", str(rg_path), f"{created}:/usr/local/bin/rg"),
            timeout=60,
        )
        try:
            completed = subprocess.run(
                ("docker", "start", "--attach", created),
                stdin=subprocess.DEVNULL,
                capture_output=True,
                check=False,
                timeout=timeout,
            )
            stdout = completed.stdout
            stderr = completed.stderr
            inspected = _text(
                _run(
                    ("docker", "inspect", "--format", "{{.State.ExitCode}}", created),
                    timeout=30,
                )
            )
            exit_code = int(inspected)
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout = exc.stdout or b""
            stderr = exc.stderr or b""
            exit_code = 124
    finally:
        if created is not None:
            _run(("docker", "rm", "--force", created), timeout=30, check=False)
    response = json.dumps(
        {
            "exit_code": exit_code,
            "stdout": _bounded(stdout),
            "stderr": _bounded(stderr),
            "timed_out": timed_out,
        },
        ensure_ascii=False,
        separators=(",", ":"),
    )
    encoded = response.encode()
    return ActionExecution(
        success=True,
        response_text=response,
        public={
            "status": "executed",
            "action_kind": "command",
            "exit_code": exit_code,
            "timed_out": timed_out,
            "executor": "swebench-container",
            "network_enabled": False,
            "filesystem_side_effects_persisted": False,
            "image_id": image_id,
            "rg_sha256": rg_sha256,
            "result_sha256": hashlib.sha256(encoded).hexdigest(),
            "result_bytes": len(encoded),
        },
    )


def swebench_command_executor(
    runtime: SWEbenchGraderRuntime,
):
    """Return the async command hook consumed by :func:`execute_step_action`."""

    async def execute(argv: Sequence[str], workspace: Path, timeout: float) -> ActionExecution:
        return await asyncio.to_thread(
            _container_command,
            image=runtime.image,
            image_id=runtime.image_id,
            rg_path=runtime.rg_path,
            rg_sha256=runtime.rg_sha256,
            argv=argv,
            workspace=workspace,
            timeout=timeout,
        )

    return execute


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare = subparsers.add_parser("prepare")
    prepare.add_argument("--instance-id", required=True)
    prepare.add_argument("--destination", required=True)
    prepare.add_argument("--tasks-output", required=True)
    prepare.add_argument("--dataset", default=DEFAULT_DATASET)
    prepare.add_argument("--split", default=DEFAULT_SPLIT)
    baseline = subparsers.add_parser("baseline")
    baseline.add_argument("--tasks", required=True)
    baseline.add_argument("--output", required=True)
    baseline.add_argument("--private-log-root")
    baseline.add_argument("--timeout", type=float, default=600.0)
    return parser


def main() -> None:
    args = _parser().parse_args()
    if args.command == "prepare":
        prepared = prepare_swebench_task(
            instance_id=args.instance_id,
            destination=args.destination,
            tasks_output=args.tasks_output,
            dataset=args.dataset,
            split=args.split,
        )
        print(
            json.dumps(
                {
                    "instance_id": prepared.instance_id,
                    "base_commit": prepared.base_commit,
                    "image_id": prepared.image_id,
                    "image_head": prepared.image_head,
                    "repository": str(prepared.repository),
                    "tasks": str(prepared.tasks_path),
                },
                ensure_ascii=False,
                sort_keys=True,
            )
        )
    elif args.command == "baseline":
        output = Path(args.output).expanduser().absolute()
        private_log_root = args.private_log_root or str(
            output.parent / f".{output.stem}.swebench-grader-private"
        )
        document = run_empty_patch_baseline(
            tasks_path=args.tasks,
            output_path=output,
            private_log_root=private_log_root,
            timeout_seconds=args.timeout,
        )
        print(
            json.dumps(
                {
                    "task_id": document["task_id"],
                    "status": document["status"],
                    "gate_pass": document["gate_pass"],
                    "output_sha256": _sha256_file(output),
                },
                ensure_ascii=False,
                sort_keys=True,
            )
        )
        if not document["gate_pass"]:
            raise SystemExit(2)


if __name__ == "__main__":
    main()
