#!/usr/bin/env python3
"""Prepare and grade a small, answer-free QuixBugs Python pilot.

The caller supplies an existing QuixBugs checkout.  Preparation copies a
strict allowlist into a *new* Git repository, so neither the source ``.git``
directory nor reference implementations can become Git objects in the
experiment base.  The generated task document lives beside the repository,
not inside it.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Literal

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PILOT_MANIFEST = ROOT / "experiments" / "quixbugs_pilot.json"
DEFAULT_GRADE_TIMEOUT_SECONDS = 30.0
PILOT_TASK_COUNT = 6

ALLOWED_SOURCE_DIRECTORIES = ("python_programs", "python_testcases", "json_testcases")
OPTIONAL_ROOT_FILES = ("conftest.py",)
LICENSE_NAMES = ("LICENSE", "LICENSE.txt", "LICENSE.md")
PROTECTED_ROOTS = ("python_testcases", "json_testcases", "conftest.py")
_IGNORED_GENERATED_DIRECTORIES = frozenset(
    {"__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
)
_FORBIDDEN_PATH_MARKERS = (
    "correct_python_programs",
    "correct_java_programs",
    "correct_java",
    "gold",
)
_TASK_ID = re.compile(r"[A-Z][A-Z0-9_]*\Z")
_CANDIDATE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_GIT_OBJECT_ID = re.compile(r"[0-9a-f]{40,64}\Z")
_HTTPS_REPOSITORY = re.compile(r"https://[A-Za-z0-9._~/-]+(?:\.git)?\Z")
_OUTPUT_LIMIT = 32 * 1024
GRADER_NAME = "keynespatch.quixbugs.pytest"
GRADER_VERSION = 2
_GRADER_FIXED_ENVIRONMENT = MappingProxyType(
    {
        "LANG": "C",
        "LC_ALL": "C",
        "PATH": "/usr/bin:/bin",
        "PYTHONHASHSEED": "0",
        "PYTHONIOENCODING": "utf-8",
        "PYTHONUTF8": "1",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTEST_DISABLE_PLUGIN_AUTOLOAD": "1",
        "TZ": "UTC",
    }
)
_GRADER_PROTOCOL = {
    "version": GRADER_VERSION,
    "runner": "python -m pytest",
    "arguments": [
        "-q",
        "--disable-warnings",
        "--maxfail=1",
        "-p",
        "no:cacheprovider",
        "<frozen-pytest-target>",
    ],
    "environment": {
        **_GRADER_FIXED_ENVIRONMENT,
        "PYTHONPYCACHEPREFIX": "<external-temporary-directory>",
        "inherit_host_environment": False,
    },
    "classification": {
        "0": "pass",
        "1,2": "fail",
        "timeout": "timeout",
        "other_or_integrity_error": "infra",
    },
    "integrity": "frozen-base-ancestry+single-program-scope+immutable-tree-hash",
    "pytest_preflight": {
        "isolated_python": True,
        "timeout_seconds": 10,
    },
}
_FIXED_GIT_ENV = {
    "GIT_AUTHOR_NAME": "KeynesPatch QuixBugs",
    "GIT_AUTHOR_EMAIL": "quixbugs@keynespatch.invalid",
    "GIT_COMMITTER_NAME": "KeynesPatch QuixBugs",
    "GIT_COMMITTER_EMAIL": "quixbugs@keynespatch.invalid",
    "GIT_AUTHOR_DATE": "2000-01-01T00:00:00+00:00",
    "GIT_COMMITTER_DATE": "2000-01-01T00:00:00+00:00",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_NO_REPLACE_OBJECTS": "1",
}


class QuixBugsError(RuntimeError):
    """Raised when a QuixBugs base cannot be prepared safely."""


@dataclass(frozen=True, slots=True)
class PreparedQuixBugs:
    """A sanitized immutable base and its external frozen task document."""

    repository: Path
    tasks_path: Path
    base_commit: str
    task_count: int


GradeStatus = Literal["pass", "fail", "timeout", "infra"]


@dataclass(frozen=True, slots=True)
class GraderRuntime:
    """Public, path-free identity of the interpreter and pytest grader."""

    python_executable_basename: str
    python_executable_sha256: str | None
    python_version: str
    pytest_version: str | None
    protocol_sha256: str
    python_executable_path: str
    error: str | None = None

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "name": GRADER_NAME,
            "version": GRADER_VERSION,
            "protocol_sha256": self.protocol_sha256,
            "python_executable_basename": self.python_executable_basename,
            "python_executable_sha256": self.python_executable_sha256,
            "python_version": self.python_version,
            "pytest_version": self.pytest_version,
        }


@dataclass(frozen=True, slots=True)
class GradeResult:
    """One target-test result for one candidate worktree."""

    candidate_id: str
    task_id: str
    status: GradeStatus
    returncode: int | None
    duration_seconds: float
    timeout_seconds: float
    grader_runtime: GraderRuntime
    command: tuple[str, ...]
    stdout: str
    stderr: str
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    detail: str | None = None

    def to_debug_dict(self) -> dict[str, Any]:
        """Return a local-only debug record, including subprocess output."""

        document = asdict(self)
        document["command"] = list(self.command)
        return document

    def to_public_dict(self) -> dict[str, Any]:
        """Return the path- and output-free record allowed in trial artifacts."""

        return {
            "candidate_id": self.candidate_id,
            "task_id": self.task_id,
            "status": self.status,
            "returncode": self.returncode,
            "duration_seconds": self.duration_seconds,
            "timeout": self.status == "timeout",
            "timeout_seconds": self.timeout_seconds,
            "grader": self.grader_runtime.to_public_dict(),
        }


def _sha256_bytes(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


def _grader_environment(*, pycache_prefix: str | None = None) -> dict[str, str]:
    """Return the complete child environment; no host value is inherited."""

    environment = dict(_GRADER_FIXED_ENVIRONMENT)
    if pycache_prefix is not None:
        environment["PYTHONPYCACHEPREFIX"] = pycache_prefix
    return environment


def _probe_pytest_version(executable: Path) -> tuple[str | None, str | None]:
    command = (
        str(executable),
        "-I",
        "-c",
        "import pytest; print(pytest.__version__, end='')",
    )
    try:
        completed = subprocess.run(
            command,
            cwd=ROOT,
            env=_grader_environment(),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return None, f"pytest preflight could not run: {type(exc).__name__}"
    if completed.returncode != 0:
        return None, "pytest is unavailable to the pinned Python interpreter"
    try:
        version = completed.stdout.decode("ascii", errors="strict").strip()
    except UnicodeError:
        return None, "pytest returned a non-ASCII version"
    if not re.fullmatch(r"[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}", version):
        return None, "pytest returned an invalid version"
    return version, None


def _inspect_grader_runtime() -> GraderRuntime:
    invocation = Path(sys.executable).absolute()
    basename = invocation.name
    if not basename or len(basename) > 128 or any(ord(character) < 32 for character in basename):
        basename = "python"
    executable_hash: str | None = None
    errors: list[str] = []
    try:
        resolved_executable = invocation.resolve(strict=True)
        if not resolved_executable.is_file() or not os.access(resolved_executable, os.X_OK):
            raise OSError("Python executable is not an executable regular file")
        executable_hash = _sha256_file(resolved_executable)
    except OSError as exc:
        errors.append(f"Python executable preflight failed: {type(exc).__name__}")

    pytest_version: str | None = None
    if not errors:
        pytest_version, pytest_error = _probe_pytest_version(invocation)
        if pytest_error is not None:
            errors.append(pytest_error)
    runtime_identity = {
        "python_executable_basename": basename,
        "python_executable_sha256": executable_hash,
        "python_version": platform.python_version(),
        "pytest_version": pytest_version,
    }
    protocol_document = {"protocol": _GRADER_PROTOCOL, "runtime": runtime_identity}
    protocol_hash = _sha256_bytes(
        json.dumps(protocol_document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    return GraderRuntime(
        **runtime_identity,
        protocol_sha256=protocol_hash,
        python_executable_path=str(invocation),
        error="; ".join(errors) or None,
    )


def preflight_grader_runtime() -> GraderRuntime:
    """Pin the grader runtime before candidate generation or raise hard failure."""

    runtime = _inspect_grader_runtime()
    if runtime.error is not None:
        raise QuixBugsError(f"grader runtime preflight failed: {runtime.error}")
    return runtime


def _load_json(path: Path) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise QuixBugsError(f"cannot read JSON document: {path}") from exc
    if not isinstance(document, dict):
        raise QuixBugsError(f"JSON document must be an object: {path}")
    return document


def _safe_relative(raw: object, *, expected_root: str | None = None) -> PurePosixPath:
    has_control_character = isinstance(raw, str) and any(ord(character) < 32 for character in raw)
    if not isinstance(raw, str) or not raw or "\\" in raw or has_control_character:
        raise QuixBugsError(f"unsafe relative path: {raw!r}")
    path = PurePosixPath(raw)
    unsafe_part = any(part in {"", ".", ".."} for part in path.parts)
    if path.is_absolute() or path.as_posix() != raw or unsafe_part:
        raise QuixBugsError(f"unsafe relative path: {raw!r}")
    if expected_root is not None and path.parts[0] != expected_root:
        raise QuixBugsError(f"path {raw!r} must be under {expected_root}/")
    _reject_forbidden_path(path)
    return path


def _reject_forbidden_path(path: PurePosixPath) -> None:
    for part in path.parts:
        lowered = part.casefold()
        if any(marker in lowered for marker in _FORBIDDEN_PATH_MARKERS):
            raise QuixBugsError(f"forbidden answer-bearing path: {path.as_posix()}")
        if lowered == ".git":
            raise QuixBugsError(f"nested Git metadata is forbidden: {path.as_posix()}")


def load_pilot_manifest(path: str | Path = DEFAULT_PILOT_MANIFEST) -> dict[str, Any]:
    """Load and validate the frozen six-task pilot definition."""

    source = Path(path)
    document = _load_json(source)
    tasks = document.get("tasks")
    upstream = document.get("upstream")
    if document.get("schema_version") != 1 or not isinstance(tasks, list) or not tasks:
        raise QuixBugsError("pilot manifest must contain a non-empty schema-v1 tasks list")
    if not isinstance(upstream, dict) or set(upstream) != {
        "repository_url",
        "commit",
        "expected_sanitized_base_commit",
    }:
        raise QuixBugsError("pilot manifest must freeze exact upstream provenance")
    repository_url = upstream.get("repository_url")
    source_commit = upstream.get("commit")
    expected_base = upstream.get("expected_sanitized_base_commit")
    if not isinstance(repository_url, str) or not _HTTPS_REPOSITORY.fullmatch(repository_url):
        raise QuixBugsError("pilot manifest upstream repository URL is invalid")
    if not isinstance(source_commit, str) or not _GIT_OBJECT_ID.fullmatch(source_commit):
        raise QuixBugsError("pilot manifest upstream commit is invalid")
    if expected_base is not None and (
        not isinstance(expected_base, str) or not _GIT_OBJECT_ID.fullmatch(expected_base)
    ):
        raise QuixBugsError("pilot manifest expected sanitized base commit is invalid")
    if document.get("sample_size") != len(tasks) or len(tasks) != PILOT_TASK_COUNT:
        raise QuixBugsError(f"pilot must freeze exactly {PILOT_TASK_COUNT} tasks")
    seen: set[str] = set()
    seen_programs: set[PurePosixPath] = set()
    seen_tests: set[PurePosixPath] = set()
    for task in tasks:
        if not isinstance(task, dict):
            raise QuixBugsError("pilot tasks must be objects")
        task_id = task.get("task_id")
        if not isinstance(task_id, str) or not _TASK_ID.fullmatch(task_id):
            raise QuixBugsError(f"invalid QuixBugs task ID: {task_id!r}")
        if task_id in seen:
            raise QuixBugsError(f"duplicate QuixBugs task ID: {task_id}")
        seen.add(task_id)
        program = _safe_relative(task.get("program_path"), expected_root="python_programs")
        test = _safe_relative(task.get("pytest_target"), expected_root="python_testcases")
        if program in seen_programs or test in seen_tests:
            raise QuixBugsError("pilot program and pytest targets must be unique")
        seen_programs.add(program)
        seen_tests.add(test)
        if not isinstance(task.get("family"), str) or not task["family"].strip():
            raise QuixBugsError(f"task {task_id} has no algorithm family")
    return document


def _verify_source_revision(source: Path, pilot: Mapping[str, Any]) -> dict[str, Any]:
    """Bind preparation to one clean, exact upstream Git revision."""

    upstream = pilot["upstream"]
    try:
        top = (
            _git(source, "rev-parse", "--show-toplevel")
            .stdout.decode("utf-8", errors="strict")
            .strip()
        )
        head = (
            _git(source, "rev-parse", "--verify", "HEAD^{commit}")
            .stdout.decode("ascii", errors="strict")
            .strip()
        )
    except UnicodeError as exc:
        raise QuixBugsError("QuixBugs source Git identity is not valid text") from exc
    if Path(top).resolve(strict=True) != source:
        raise QuixBugsError("QuixBugs source must be the Git worktree top level")
    if head != upstream["commit"]:
        raise QuixBugsError("QuixBugs source HEAD does not match the frozen upstream commit")
    status = _git(source, "status", "--porcelain=v1", "--untracked-files=all").stdout
    if status:
        raise QuixBugsError("QuixBugs source worktree must be clean before preparation")
    return {
        "repository_url": upstream["repository_url"],
        "commit": head,
        "commit_verified": True,
        "working_tree_clean": True,
        "expected_sanitized_base_commit": upstream["expected_sanitized_base_commit"],
        "canonical": upstream["expected_sanitized_base_commit"] is not None,
    }


def _source_root(source: str | Path) -> Path:
    requested = Path(source).expanduser().absolute()
    if requested.is_symlink():
        raise QuixBugsError("QuixBugs source root must not be a symbolic link")
    try:
        resolved = requested.resolve(strict=True)
    except OSError as exc:
        raise QuixBugsError(f"QuixBugs source does not exist: {requested}") from exc
    if not resolved.is_dir():
        raise QuixBugsError(f"QuixBugs source is not a directory: {resolved}")
    return resolved


def _destination_root(destination: str | Path, source: Path) -> Path:
    requested = Path(destination).expanduser().absolute()
    if requested.exists() or requested.is_symlink():
        raise QuixBugsError(f"destination must be a fresh path: {requested}")
    resolved = requested.resolve(strict=False)
    if resolved == source or source in resolved.parents or resolved in source.parents:
        raise QuixBugsError("source and destination must be disjoint directory trees")
    return resolved


def _is_generated_path(path: PurePosixPath) -> bool:
    return (
        any(part in _IGNORED_GENERATED_DIRECTORIES for part in path.parts)
        or path.suffix.casefold() in {".pyc", ".pyo"}
        or path.name in {".DS_Store", ".coverage"}
    )


def _copy_tree(source: Path, destination: Path, relative_root: PurePosixPath) -> None:
    destination.mkdir(mode=0o755)
    for entry in sorted(os.scandir(source), key=lambda item: item.name):
        relative = relative_root / entry.name
        if _is_generated_path(relative):
            continue
        _reject_forbidden_path(relative)
        if entry.is_symlink():
            raise QuixBugsError(f"symbolic links are forbidden in benchmark input: {relative}")
        if entry.is_dir(follow_symlinks=False):
            _copy_tree(Path(entry.path), destination / entry.name, relative)
        elif entry.is_file(follow_symlinks=False):
            if entry.stat(follow_symlinks=False).st_nlink != 1:
                raise QuixBugsError(f"hard-linked benchmark input is forbidden: {relative}")
            shutil.copy2(entry.path, destination / entry.name, follow_symlinks=False)
        else:
            raise QuixBugsError(f"non-regular benchmark input is forbidden: {relative}")


def _validate_source_tree(source: Path, relative_root: PurePosixPath) -> None:
    for entry in os.scandir(source):
        relative = relative_root / entry.name
        if _is_generated_path(relative):
            continue
        _reject_forbidden_path(relative)
        if entry.is_symlink():
            raise QuixBugsError(f"symbolic links are forbidden in benchmark input: {relative}")
        if entry.is_dir(follow_symlinks=False):
            _validate_source_tree(Path(entry.path), relative)
        elif not entry.is_file(follow_symlinks=False):
            raise QuixBugsError(f"non-regular benchmark input is forbidden: {relative}")
        elif entry.stat(follow_symlinks=False).st_nlink != 1:
            raise QuixBugsError(f"hard-linked benchmark input is forbidden: {relative}")


def _copy_sanitized_source(source: Path, destination: Path) -> None:
    for name in ALLOWED_SOURCE_DIRECTORIES:
        path = source / name
        if path.is_symlink() or not path.is_dir():
            raise QuixBugsError(f"required source directory is missing or unsafe: {name}")
        _copy_tree(path, destination / name, PurePosixPath(name))

    for name in OPTIONAL_ROOT_FILES:
        path = source / name
        if path.exists() or path.is_symlink():
            if path.is_symlink() or not path.is_file():
                raise QuixBugsError(f"optional root file is unsafe: {name}")
            if path.stat().st_nlink != 1:
                raise QuixBugsError(f"hard-linked root file is forbidden: {name}")
            shutil.copy2(path, destination / name, follow_symlinks=False)

    licenses = [source / name for name in LICENSE_NAMES if (source / name).exists()]
    if len(licenses) != 1 or licenses[0].is_symlink() or not licenses[0].is_file():
        raise QuixBugsError("source must contain exactly one regular LICENSE file")
    if licenses[0].stat().st_nlink != 1:
        raise QuixBugsError("hard-linked LICENSE file is forbidden")
    shutil.copy2(licenses[0], destination / licenses[0].name, follow_symlinks=False)


def _git(
    repository: Path,
    *args: str,
    check: bool = True,
    env: Mapping[str, str] | None = None,
) -> subprocess.CompletedProcess[bytes]:
    process_env = os.environ.copy()
    process_env.update(_FIXED_GIT_ENV)
    if env:
        process_env.update(env)
    try:
        completed = subprocess.run(
            ("git", "-C", str(repository), "-c", "core.autocrlf=false", *args),
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=False,
            env=process_env,
            timeout=30,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise QuixBugsError(f"Git command failed to start: {' '.join(args)}") from exc
    if check and completed.returncode != 0:
        detail = completed.stderr.decode("utf-8", errors="replace").strip()
        raise QuixBugsError(f"Git command failed ({' '.join(args)}): {detail}")
    return completed


def _initialize_repository(repository: Path) -> str:
    _git(repository, "init", "-q", "--initial-branch=main")
    root_files = tuple(
        name for name in (*OPTIONAL_ROOT_FILES, *LICENSE_NAMES) if (repository / name).is_file()
    )
    _git(
        repository,
        "add",
        "--all",
        "--",
        *ALLOWED_SOURCE_DIRECTORIES,
        *root_files,
    )
    tree = _git(repository, "write-tree").stdout.decode("ascii").strip()
    commit = (
        _git(repository, "commit-tree", tree, "-m", "Frozen sanitized QuixBugs pilot base")
        .stdout.decode("ascii")
        .strip()
    )
    _git(repository, "update-ref", "refs/heads/main", commit)
    head = _git(repository, "rev-parse", "--verify", "HEAD^{commit}").stdout.decode("ascii").strip()
    if head != commit:
        raise QuixBugsError("failed to bind sanitized repository HEAD to its base commit")
    return commit


def _allowed_repository_path(path: PurePosixPath, *, license_name: str) -> bool:
    if path.parts[0] in ALLOWED_SOURCE_DIRECTORIES:
        return True
    return len(path.parts) == 1 and path.name in {*OPTIONAL_ROOT_FILES, license_name}


def _verify_repository_history(repository: Path, *, license_name: str) -> None:
    tracked = (
        _git(repository, "ls-tree", "-r", "--name-only", "HEAD")
        .stdout.decode("utf-8", errors="strict")
        .splitlines()
    )
    if not tracked:
        raise QuixBugsError("sanitized repository unexpectedly has no tracked files")
    for raw in tracked:
        path = _safe_relative(raw)
        if not _allowed_repository_path(path, license_name=license_name):
            raise QuixBugsError(f"unexpected path entered sanitized repository: {raw}")

    objects = (
        _git(repository, "rev-list", "--objects", "--all")
        .stdout.decode("utf-8", errors="strict")
        .splitlines()
    )
    for record in objects:
        _, separator, raw = record.partition(" ")
        if not separator or not raw:
            continue
        path = _safe_relative(raw)
        if not _allowed_repository_path(path, license_name=license_name):
            raise QuixBugsError(f"unexpected path entered Git object history: {raw}")
    unreachable = _git(repository, "fsck", "--no-reflogs", "--unreachable").stdout.strip()
    if unreachable:
        raise QuixBugsError("sanitized Git object database contains unreachable objects")


def _tree_digest(repository: Path, roots: Sequence[str]) -> str:
    digest = hashlib.sha256()
    files: list[tuple[PurePosixPath, Path]] = []
    for root_name in roots:
        relative_root = _safe_relative(root_name)
        root = repository / relative_root.as_posix()
        if not root.exists():
            continue
        if root.is_symlink():
            raise QuixBugsError(f"protected path is a symbolic link: {relative_root}")
        if root.is_file():
            files.append((relative_root, root))
            continue
        for current, directory_names, file_names in os.walk(root, followlinks=False):
            current_path = Path(current)
            current_relative = PurePosixPath(current_path.relative_to(repository).as_posix())
            for directory_name in tuple(directory_names):
                relative = current_relative / directory_name
                child = current_path / directory_name
                if _is_generated_path(relative):
                    directory_names.remove(directory_name)
                elif child.is_symlink():
                    raise QuixBugsError(f"protected path is a symbolic link: {relative}")
            for file_name in file_names:
                relative = current_relative / file_name
                if _is_generated_path(relative):
                    continue
                child = current_path / file_name
                if child.is_symlink() or not child.is_file():
                    raise QuixBugsError(f"protected path is not a regular file: {relative}")
                files.append((relative, child))
    for relative, path in sorted(files, key=lambda item: item[0].as_posix()):
        digest.update(relative.as_posix().encode("utf-8"))
        digest.update(b"\0")
        digest.update(bytes.fromhex(_sha256_file(path)))
        digest.update(b"\0")
    return digest.hexdigest()


def _immutable_repository_digest(repository: Path, excluded: set[PurePosixPath]) -> str:
    """Hash every non-generated working-tree file except task-editable paths."""

    digest = hashlib.sha256()
    files: list[tuple[PurePosixPath, Path]] = []
    for current, directory_names, file_names in os.walk(repository, followlinks=False):
        current_path = Path(current)
        current_relative_raw = current_path.relative_to(repository).as_posix()
        current_relative = (
            PurePosixPath() if current_relative_raw == "." else PurePosixPath(current_relative_raw)
        )
        for directory_name in tuple(directory_names):
            relative = current_relative / directory_name
            child = current_path / directory_name
            if directory_name == ".git" or _is_generated_path(relative):
                directory_names.remove(directory_name)
            elif child.is_symlink():
                raise QuixBugsError(f"repository path is a symbolic link: {relative}")
        for file_name in file_names:
            relative = current_relative / file_name
            if relative == PurePosixPath(".git") or relative in excluded:
                continue
            if _is_generated_path(relative):
                continue
            child = current_path / file_name
            if child.is_symlink() or not child.is_file():
                raise QuixBugsError(f"repository path is not a regular file: {relative}")
            files.append((relative, child))
    for relative, path in sorted(files, key=lambda item: item[0].as_posix()):
        executable = bool(path.stat().st_mode & 0o111)
        digest.update(relative.as_posix().encode("utf-8"))
        digest.update(b"\0x\0" if executable else b"\0-\0")
        digest.update(bytes.fromhex(_sha256_file(path)))
        digest.update(b"\0")
    return digest.hexdigest()


def _task_prompt(program_path: str, pytest_target: str) -> str:
    return (
        f"Fix the defect in `{program_path}`.\n\n"
        "Validate the change with the existing focused test:\n"
        f"`python -m pytest -q {pytest_target}`\n\n"
        "Do not modify tests, JSON test cases, test configuration, or files outside "
        f"`{program_path}`."
    )


def _frozen_tasks_document(
    repository: Path,
    base_commit: str,
    pilot: Mapping[str, Any],
    *,
    pilot_manifest_sha256: str,
    source_provenance: Mapping[str, Any],
) -> dict[str, Any]:
    protected_digest = _tree_digest(repository, PROTECTED_ROOTS)
    tasks = []
    for specification in pilot["tasks"]:
        program = _safe_relative(specification["program_path"], expected_root="python_programs")
        test = _safe_relative(specification["pytest_target"], expected_root="python_testcases")
        program_path = repository / program.as_posix()
        test_path = repository / test.as_posix()
        if not program_path.is_file() or program_path.is_symlink():
            raise QuixBugsError(f"pilot program is missing or unsafe: {program}")
        if not test_path.is_file() or test_path.is_symlink():
            raise QuixBugsError(f"pilot pytest target is missing or unsafe: {test}")
        prompt = _task_prompt(program.as_posix(), test.as_posix())
        tasks.append(
            {
                "task_id": specification["task_id"],
                "family": specification["family"],
                "program_path": program.as_posix(),
                "pytest_target": test.as_posix(),
                "task_prompt": prompt,
                "task_prompt_sha256": _sha256_bytes(prompt.encode("utf-8")),
                "base_commit": base_commit,
                "program_sha256": _sha256_file(program_path),
                "pytest_target_sha256": _sha256_file(test_path),
                "protected_tree_sha256": protected_digest,
                "immutable_tree_sha256": _immutable_repository_digest(repository, {program}),
            }
        )
    tree = _git(repository, "rev-parse", "HEAD^{tree}").stdout.decode("ascii").strip()
    object_format = (
        _git(repository, "rev-parse", "--show-object-format").stdout.decode("ascii").strip()
    )
    return {
        "schema_version": 1,
        "benchmark": "QuixBugs",
        "language": "python",
        "sample_size": len(tasks),
        "pilot_manifest_sha256": pilot_manifest_sha256,
        "source_provenance": dict(source_provenance),
        "base_commit": base_commit,
        "base_tree": tree,
        "git_object_format": object_format,
        "protected_tree_sha256": protected_digest,
        "tasks": tasks,
    }


def _write_json_exclusive(path: Path, document: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    content = json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    try:
        with path.open("x", encoding="utf-8") as handle:
            handle.write(content)
    except FileExistsError as exc:
        raise QuixBugsError(f"refusing to overwrite existing task document: {path}") from exc


def prepare_quixbugs(
    source: str | Path,
    destination: str | Path,
    *,
    pilot_manifest: str | Path = DEFAULT_PILOT_MANIFEST,
    tasks_output: str | Path | None = None,
) -> PreparedQuixBugs:
    """Create a new sanitized Git base and freeze its six pilot tasks.

    ``destination`` must not exist.  The task JSON defaults to a sibling named
    ``<destination>.tasks.json`` and is deliberately forbidden from residing
    inside the sanitized repository.
    """

    source_root = _source_root(source)
    destination_root = _destination_root(destination, source_root)
    manifest_path = Path(pilot_manifest).expanduser().resolve(strict=True)
    pilot = load_pilot_manifest(manifest_path)
    source_provenance = _verify_source_revision(source_root, pilot)
    output = (
        Path(tasks_output).expanduser().absolute().resolve(strict=False)
        if tasks_output is not None
        else destination_root.with_name(f"{destination_root.name}.tasks.json")
    )
    if (
        output == destination_root
        or destination_root in output.parents
        or output in destination_root.parents
    ):
        raise QuixBugsError(
            "frozen task document must not overlap or contain the sanitized repository"
        )
    if output == source_root or source_root in output.parents:
        raise QuixBugsError("frozen task document must not modify the supplied source tree")
    if output.exists() or output.is_symlink():
        raise QuixBugsError(f"task output must be a fresh path: {output}")

    # Validate all frozen task inputs before creating either output path.
    for task in pilot["tasks"]:
        for field in ("program_path", "pytest_target"):
            relative = _safe_relative(task[field])
            path = source_root / relative.as_posix()
            if path.is_symlink() or not path.is_file():
                raise QuixBugsError(f"pilot input is missing or unsafe: {relative}")
    license_paths = [source_root / name for name in LICENSE_NAMES if (source_root / name).exists()]
    if len(license_paths) != 1:
        raise QuixBugsError("source must contain exactly one supported LICENSE file")
    for name in ALLOWED_SOURCE_DIRECTORIES:
        path = source_root / name
        if path.is_symlink() or not path.is_dir():
            raise QuixBugsError(f"required source directory is missing or unsafe: {name}")
        _validate_source_tree(path, PurePosixPath(name))
    for path in (*license_paths, *(source_root / name for name in OPTIONAL_ROOT_FILES)):
        if path.exists() or path.is_symlink():
            if path.is_symlink() or not path.is_file():
                raise QuixBugsError(f"unsafe root file: {path.name}")
            if path.stat().st_nlink != 1:
                raise QuixBugsError(f"hard-linked root file is forbidden: {path.name}")

    destination_root.parent.mkdir(parents=True, exist_ok=True)
    destination_root.mkdir(mode=0o755)
    _copy_sanitized_source(source_root, destination_root)
    base_commit = _initialize_repository(destination_root)
    expected_base = pilot["upstream"]["expected_sanitized_base_commit"]
    if expected_base is not None and base_commit != expected_base:
        raise QuixBugsError("sanitized QuixBugs base does not match the frozen expected commit")
    _verify_repository_history(destination_root, license_name=license_paths[0].name)
    tasks = _frozen_tasks_document(
        destination_root,
        base_commit,
        pilot,
        pilot_manifest_sha256=_sha256_file(manifest_path),
        source_provenance=source_provenance,
    )
    _write_json_exclusive(output, tasks)
    return PreparedQuixBugs(
        repository=destination_root,
        tasks_path=output,
        base_commit=base_commit,
        task_count=len(tasks["tasks"]),
    )


def load_frozen_tasks(path: str | Path) -> dict[str, Any]:
    """Load and verify a task document emitted by :func:`prepare_quixbugs`."""

    document = _load_json(Path(path))
    tasks = document.get("tasks")
    base_commit = document.get("base_commit")
    source_provenance = document.get("source_provenance")
    if (
        document.get("schema_version") != 1
        or document.get("benchmark") != "QuixBugs"
        or not isinstance(tasks, list)
        or document.get("sample_size") != len(tasks)
        or not isinstance(base_commit, str)
        or not base_commit
        or not isinstance(source_provenance, dict)
        or set(source_provenance)
        != {
            "repository_url",
            "commit",
            "commit_verified",
            "working_tree_clean",
            "expected_sanitized_base_commit",
            "canonical",
        }
    ):
        raise QuixBugsError("invalid frozen QuixBugs task document")
    if (
        not isinstance(source_provenance.get("repository_url"), str)
        or not _HTTPS_REPOSITORY.fullmatch(source_provenance["repository_url"])
        or not isinstance(source_provenance.get("commit"), str)
        or not _GIT_OBJECT_ID.fullmatch(source_provenance["commit"])
        or source_provenance.get("commit_verified") is not True
        or source_provenance.get("working_tree_clean") is not True
        or not isinstance(source_provenance.get("canonical"), bool)
    ):
        raise QuixBugsError("invalid frozen QuixBugs source provenance")
    expected_base = source_provenance.get("expected_sanitized_base_commit")
    if expected_base is not None and (
        not isinstance(expected_base, str)
        or not _GIT_OBJECT_ID.fullmatch(expected_base)
        or expected_base != base_commit
        or source_provenance.get("canonical") is not True
    ):
        raise QuixBugsError("frozen QuixBugs canonical base provenance does not match")
    if expected_base is None and source_provenance.get("canonical") is not False:
        raise QuixBugsError("unverified sanitized base must not be marked canonical")
    seen: set[str] = set()
    for task in tasks:
        _validate_frozen_task(task, expected_base=base_commit)
        task_id = task["task_id"]
        if task_id in seen:
            raise QuixBugsError(f"duplicate frozen task ID: {task_id}")
        seen.add(task_id)
    return document


def _validate_frozen_task(task: object, *, expected_base: str | None = None) -> dict[str, Any]:
    if not isinstance(task, dict):
        raise QuixBugsError("frozen task must be an object")
    task_id = task.get("task_id")
    if not isinstance(task_id, str) or not _TASK_ID.fullmatch(task_id):
        raise QuixBugsError(f"invalid frozen task ID: {task_id!r}")
    _safe_relative(task.get("program_path"), expected_root="python_programs")
    _safe_relative(task.get("pytest_target"), expected_root="python_testcases")
    prompt = task.get("task_prompt")
    prompt_hash = task.get("task_prompt_sha256")
    if not isinstance(prompt, str) or _sha256_bytes(prompt.encode("utf-8")) != prompt_hash:
        raise QuixBugsError(f"task prompt hash mismatch for {task_id}")
    for field in (
        "program_sha256",
        "pytest_target_sha256",
        "protected_tree_sha256",
        "immutable_tree_sha256",
    ):
        value = task.get(field)
        if not isinstance(value, str) or not _SHA256.fullmatch(value):
            raise QuixBugsError(f"invalid {field} for {task_id}")
    base_commit = task.get("base_commit")
    if not isinstance(base_commit, str) or not base_commit:
        raise QuixBugsError(f"missing base commit for {task_id}")
    if expected_base is not None and base_commit != expected_base:
        raise QuixBugsError(f"base commit mismatch for {task_id}")
    return task


def _candidate_repository(path: str | Path) -> Path:
    requested = Path(path).expanduser().absolute()
    if requested.is_symlink():
        raise QuixBugsError("candidate repository root must not be a symbolic link")
    try:
        candidate = requested.resolve(strict=True)
    except OSError as exc:
        raise QuixBugsError(f"candidate repository does not exist: {requested}") from exc
    if not candidate.is_dir():
        raise QuixBugsError(f"candidate repository is not a directory: {candidate}")
    top = _git(candidate, "rev-parse", "--show-toplevel").stdout.decode("utf-8").strip()
    if Path(top).resolve(strict=True) != candidate:
        raise QuixBugsError("candidate path must be the Git worktree top level")
    return candidate


def _candidate_changed_paths(candidate: Path, base_commit: str) -> set[PurePosixPath]:
    exists = _git(candidate, "cat-file", "-e", f"{base_commit}^{{commit}}", check=False)
    if exists.returncode != 0:
        raise QuixBugsError("candidate repository does not contain the frozen base commit")
    ancestry = _git(candidate, "merge-base", "--is-ancestor", base_commit, "HEAD", check=False)
    if ancestry.returncode != 0:
        raise QuixBugsError("candidate HEAD does not descend from the frozen base commit")
    tracked = _git(candidate, "diff", "--name-only", "-z", base_commit, "--").stdout
    untracked = _git(candidate, "ls-files", "--others", "--exclude-standard", "-z").stdout
    changed: set[PurePosixPath] = set()
    for raw in (tracked + untracked).split(b"\0"):
        if not raw:
            continue
        try:
            relative = _safe_relative(raw.decode("utf-8", errors="strict"))
        except UnicodeError as exc:
            raise QuixBugsError("candidate contains a non-UTF-8 path") from exc
        if not _is_generated_path(relative):
            changed.add(relative)
    return changed


def _verify_candidate(candidate: Path, task: Mapping[str, Any]) -> None:
    program = _safe_relative(task["program_path"], expected_root="python_programs")
    test = _safe_relative(task["pytest_target"], expected_root="python_testcases")
    changed = _candidate_changed_paths(candidate, task["base_commit"])
    unexpected = changed - {program}
    if unexpected:
        rendered = ", ".join(sorted(path.as_posix() for path in unexpected))
        raise QuixBugsError(f"candidate modified files outside the task program: {rendered}")
    program_path = candidate / program.as_posix()
    test_path = candidate / test.as_posix()
    if program_path.is_symlink() or not program_path.is_file():
        raise QuixBugsError("candidate task program is missing or not a regular file")
    if test_path.is_symlink() or not test_path.is_file():
        raise QuixBugsError("candidate pytest target is missing or not a regular file")
    if _sha256_file(test_path) != task["pytest_target_sha256"]:
        raise QuixBugsError("candidate pytest target differs from the frozen base")
    if _tree_digest(candidate, PROTECTED_ROOTS) != task["protected_tree_sha256"]:
        raise QuixBugsError("candidate protected test tree differs from the frozen base")
    if _immutable_repository_digest(candidate, {program}) != task["immutable_tree_sha256"]:
        raise QuixBugsError("candidate changed files outside the task program")


def _read_tail(handle: Any, limit: int = _OUTPUT_LIMIT) -> tuple[str, bool]:
    handle.seek(0, os.SEEK_END)
    size = handle.tell()
    truncated = size > limit
    handle.seek(max(0, size - limit))
    content = handle.read()
    return content.decode("utf-8", errors="replace"), truncated


def _infra_result(
    candidate_id: str,
    task_id: str,
    command: tuple[str, ...],
    started: float,
    timeout_seconds: float,
    grader_runtime: GraderRuntime,
    detail: str,
) -> GradeResult:
    return GradeResult(
        candidate_id=candidate_id,
        task_id=task_id,
        status="infra",
        returncode=None,
        duration_seconds=time.monotonic() - started,
        timeout_seconds=timeout_seconds,
        grader_runtime=grader_runtime,
        command=command,
        stdout="",
        stderr="",
        detail=detail,
    )


def grade_candidate(
    candidate_id: str,
    candidate_path: str | Path,
    task: Mapping[str, Any],
    *,
    timeout_seconds: float = DEFAULT_GRADE_TIMEOUT_SECONDS,
    _grader_runtime: GraderRuntime | None = None,
) -> GradeResult:
    """Run one frozen pytest target without changing candidate tests.

    A normal assertion or candidate-induced collection failure is ``fail``;
    expiration is ``timeout``; invalid isolation, tampered tests, missing
    targets, pytest internal/usage errors, and process launch failures are
    ``infra``.
    """

    started = time.monotonic()
    if not isinstance(candidate_id, str) or not _CANDIDATE_ID.fullmatch(candidate_id):
        raise ValueError("candidate_id must be an opaque safe label")
    if not isinstance(timeout_seconds, (int, float)) or isinstance(timeout_seconds, bool):
        raise TypeError("timeout_seconds must be numeric")
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be finite and positive")
    grader_runtime = _grader_runtime or _inspect_grader_runtime()
    fallback_task_id = (
        str(task.get("task_id", "unknown")) if isinstance(task, Mapping) else "unknown"
    )
    if grader_runtime.error is not None:
        return _infra_result(
            candidate_id,
            fallback_task_id,
            (),
            started,
            timeout_seconds,
            grader_runtime,
            grader_runtime.error,
        )
    try:
        frozen = _validate_frozen_task(dict(task))
    except (OSError, QuixBugsError, TypeError, UnicodeError, ValueError) as exc:
        return _infra_result(
            candidate_id,
            fallback_task_id,
            (),
            started,
            timeout_seconds,
            grader_runtime,
            str(exc),
        )
    command = (
        grader_runtime.python_executable_path,
        "-m",
        "pytest",
        "-q",
        "--disable-warnings",
        "--maxfail=1",
        "-p",
        "no:cacheprovider",
        frozen["pytest_target"],
    )
    try:
        candidate = _candidate_repository(candidate_path)
        _verify_candidate(candidate, frozen)
    except (OSError, QuixBugsError, UnicodeError, ValueError) as exc:
        return _infra_result(
            candidate_id,
            frozen["task_id"],
            command,
            started,
            timeout_seconds,
            grader_runtime,
            str(exc),
        )

    try:
        with (
            tempfile.TemporaryDirectory(prefix="keynespatch-quixbugs-pycache-") as pycache_dir,
            tempfile.TemporaryFile() as stdout_file,
            tempfile.TemporaryFile() as stderr_file,
        ):
            environment = _grader_environment(pycache_prefix=pycache_dir)
            process = subprocess.Popen(
                command,
                cwd=candidate,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=stdout_file,
                stderr=stderr_file,
                start_new_session=True,
            )
            try:
                returncode = process.wait(timeout=timeout_seconds)
                timed_out = False
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except OSError:
                    pass
                returncode = process.wait()
            stdout, stdout_truncated = _read_tail(stdout_file)
            stderr, stderr_truncated = _read_tail(stderr_file)
    except (OSError, subprocess.SubprocessError) as exc:
        return _infra_result(
            candidate_id,
            frozen["task_id"],
            command,
            started,
            timeout_seconds,
            grader_runtime,
            f"pytest subprocess boundary failed: {type(exc).__name__}",
        )

    duration = time.monotonic() - started
    try:
        # Pytest is configured not to write caches/bytecode.  Rechecking also
        # catches a target test that mutates its own protected inputs.
        _verify_candidate(candidate, frozen)
    except (OSError, QuixBugsError, UnicodeError, ValueError) as exc:
        return GradeResult(
            candidate_id=candidate_id,
            task_id=frozen["task_id"],
            status="infra",
            returncode=returncode,
            duration_seconds=duration,
            timeout_seconds=timeout_seconds,
            grader_runtime=grader_runtime,
            command=command,
            stdout=stdout,
            stderr=stderr,
            stdout_truncated=stdout_truncated,
            stderr_truncated=stderr_truncated,
            detail=f"candidate integrity changed during grading: {exc}",
        )
    if timed_out:
        status: GradeStatus = "timeout"
        detail = f"pytest exceeded {timeout_seconds:g} seconds"
    elif returncode == 0:
        status = "pass"
        detail = None
    elif returncode in {1, 2}:
        status = "fail"
        detail = None
    else:
        status = "infra"
        detail = f"pytest exited with infrastructure code {returncode}"
    return GradeResult(
        candidate_id=candidate_id,
        task_id=frozen["task_id"],
        status=status,
        returncode=returncode,
        duration_seconds=duration,
        timeout_seconds=timeout_seconds,
        grader_runtime=grader_runtime,
        command=command,
        stdout=stdout,
        stderr=stderr,
        stdout_truncated=stdout_truncated,
        stderr_truncated=stderr_truncated,
        detail=detail,
    )


def grade_candidates(
    candidates: Mapping[str, str | Path],
    task: Mapping[str, Any],
    *,
    timeout_seconds: float = DEFAULT_GRADE_TIMEOUT_SECONDS,
) -> tuple[GradeResult, ...]:
    """Grade each candidate independently and in caller-supplied order."""

    if not candidates:
        raise ValueError("at least one candidate is required")
    grader_runtime = _inspect_grader_runtime()
    return tuple(
        grade_candidate(
            candidate_id,
            path,
            task,
            timeout_seconds=timeout_seconds,
            _grader_runtime=grader_runtime,
        )
        for candidate_id, path in candidates.items()
    )


def build_grade_checkpoint(
    task: Mapping[str, Any],
    results: Sequence[GradeResult],
    *,
    expected_candidate_ids: Sequence[str],
    timeout_seconds: float,
) -> dict[str, Any]:
    """Build a checkpoint only when every expected candidate has a result."""

    frozen = _validate_frozen_task(dict(task))
    expected = tuple(expected_candidate_ids)
    actual = tuple(result.candidate_id for result in results)
    if not expected or len(set(expected)) != len(expected):
        raise ValueError("expected candidate IDs must be non-empty and unique")
    if any(not _CANDIDATE_ID.fullmatch(candidate_id) for candidate_id in expected):
        raise ValueError("expected candidate IDs must be opaque safe labels")
    if actual != expected:
        raise QuixBugsError("grade results do not cover every expected candidate in order")
    if any(result.task_id != frozen["task_id"] for result in results):
        raise QuixBugsError("grade result task ID does not match the frozen task")
    if any(result.timeout_seconds != timeout_seconds for result in results):
        raise QuixBugsError("grade result timeout does not match the checkpoint protocol")
    grader_runtime = results[0].grader_runtime
    if any(result.grader_runtime != grader_runtime for result in results):
        raise QuixBugsError("grade results do not share one pinned grader runtime")
    counts = {status: 0 for status in ("pass", "fail", "timeout", "infra")}
    for result in results:
        counts[result.status] += 1
    return {
        "schema_version": 2,
        "benchmark": "QuixBugs",
        "task_id": frozen["task_id"],
        "base_commit": frozen["base_commit"],
        "task_prompt_sha256": frozen["task_prompt_sha256"],
        "candidate_count": len(expected),
        "candidate_ids": list(expected),
        "all_candidates_graded": True,
        "timeout_seconds": timeout_seconds,
        "grader": grader_runtime.to_public_dict(),
        "status_counts": counts,
        "results": [result.to_public_dict() for result in results],
    }


def write_grade_checkpoint(path: str | Path, document: Mapping[str, Any]) -> Path:
    """Atomically publish a durable checkpoint without overwriting an old one."""

    target = Path(path).expanduser().absolute().resolve(strict=False)
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists() or target.is_symlink():
        raise QuixBugsError(f"refusing to overwrite grade checkpoint: {target}")
    content = (json.dumps(document, ensure_ascii=False, indent=2, sort_keys=True) + "\n").encode(
        "utf-8"
    )
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=target.parent,
            prefix=f".{target.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            temporary_path = Path(handle.name)
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary_path, 0o644)
        try:
            os.link(temporary_path, target)
        except FileExistsError as exc:
            raise QuixBugsError(f"refusing to overwrite grade checkpoint: {target}") from exc
        directory_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        directory_fd = os.open(target.parent, directory_flags)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
    return target


def grade_candidates_to_checkpoint(
    candidates: Mapping[str, str | Path],
    task: Mapping[str, Any],
    checkpoint_path: str | Path,
    *,
    timeout_seconds: float = DEFAULT_GRADE_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Grade all supplied worktrees, then atomically publish their full results."""

    target = Path(checkpoint_path).expanduser().absolute().resolve(strict=False)
    if target.exists() or target.is_symlink():
        raise QuixBugsError(f"refusing to overwrite grade checkpoint: {target}")
    expected = tuple(candidates)
    results = grade_candidates(candidates, task, timeout_seconds=timeout_seconds)
    document = build_grade_checkpoint(
        task,
        results,
        expected_candidate_ids=expected,
        timeout_seconds=timeout_seconds,
    )
    write_grade_checkpoint(target, document)
    return document


def _find_task(document: Mapping[str, Any], task_id: str) -> dict[str, Any]:
    for task in document["tasks"]:
        if task["task_id"] == task_id:
            return task
    raise QuixBugsError(f"unknown frozen QuixBugs task: {task_id}")


def _candidate_argument(raw: str) -> tuple[str, Path]:
    candidate_id, separator, path = raw.partition("=")
    if not separator or not candidate_id or not path:
        raise argparse.ArgumentTypeError("candidate must use ID=PATH")
    return candidate_id, Path(path)


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    prepare = subparsers.add_parser("prepare", help="build a sanitized QuixBugs Git base")
    prepare.add_argument("--source", type=Path, required=True)
    prepare.add_argument("--destination", type=Path, required=True)
    prepare.add_argument("--manifest", type=Path, default=DEFAULT_PILOT_MANIFEST)
    prepare.add_argument("--tasks-output", type=Path)

    grade = subparsers.add_parser("grade", help="grade candidates on one frozen task")
    grade.add_argument("--tasks", type=Path, required=True)
    grade.add_argument("--task-id", required=True)
    grade.add_argument("--candidate", action="append", type=_candidate_argument, required=True)
    grade.add_argument("--timeout", type=float, default=DEFAULT_GRADE_TIMEOUT_SECONDS)
    grade.add_argument("--output", type=Path)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.command == "prepare":
        prepared = prepare_quixbugs(
            args.source,
            args.destination,
            pilot_manifest=args.manifest,
            tasks_output=args.tasks_output,
        )
        print(
            json.dumps(
                {
                    "repository": str(prepared.repository),
                    "tasks_path": str(prepared.tasks_path),
                    "base_commit": prepared.base_commit,
                    "task_count": prepared.task_count,
                },
                sort_keys=True,
            )
        )
        return 0

    document = load_frozen_tasks(args.tasks)
    task = _find_task(document, args.task_id)
    candidates: dict[str, Path] = {}
    for candidate_id, path in args.candidate:
        if candidate_id in candidates:
            raise QuixBugsError(f"duplicate candidate ID: {candidate_id}")
        candidates[candidate_id] = path
    results = grade_candidates(candidates, task, timeout_seconds=args.timeout)
    result = build_grade_checkpoint(
        task,
        results,
        expected_candidate_ids=tuple(candidates),
        timeout_seconds=args.timeout,
    )
    rendered = json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.output:
        write_grade_checkpoint(args.output, result)
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
