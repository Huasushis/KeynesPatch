"""Safe Git worktree isolation and durable candidate patch export.

Candidate worktrees are deliberately not context managers: leaving a scope must
never remove a candidate before its artifacts have been persisted.  Cleanup is
an explicit orchestration decision made after :func:`export_candidate_patch`
returns successfully.

These checks prevent management-path aliasing and candidate collisions.  Git
worktrees are not a filesystem security boundary; model processes still need a
sandbox that prevents writes through repository symlinks to outside paths.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path


class WorktreeError(RuntimeError):
    """Raised when a candidate cannot be isolated or exported safely."""


@dataclass(frozen=True, slots=True)
class FrozenBase:
    """A repository checkout and the immutable commit used by every candidate."""

    checkout: Path
    commit: str
    common_git_dir: Path
    checkout_git_dir: Path


@dataclass(frozen=True, slots=True)
class CandidateWorktree:
    """A detached linked worktree created for one candidate trajectory."""

    candidate_id: str
    path: Path
    base_commit: str
    git_dir: Path


@dataclass(frozen=True, slots=True)
class PatchArtifact:
    """Durable files describing a candidate's complete tree relative to its base."""

    candidate_id: str
    patch_path: Path
    metadata_path: Path
    base_commit: str
    head_commit: str
    patch_sha256: str
    patch_bytes: int

    @property
    def sha256(self) -> str:
        """Return the digest using a concise compatibility name."""

        return self.patch_sha256

    @property
    def byte_count(self) -> int:
        """Return the patch size using a concise compatibility name."""

        return self.patch_bytes


_SAFE_CANDIDATE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")


def freeze_base(checkout: str | Path, ref: str = "HEAD") -> FrozenBase:
    """Resolve ``ref`` once and bind future candidates to that exact commit.

    ``checkout`` must name a real, non-symlink Git checkout.  The checkout may
    have local changes: linked worktrees are constructed from the committed
    object identified by ``ref``, never from the checkout's mutable files.
    """

    requested = _existing_directory(checkout, "base checkout")
    if _git_text(requested, "rev-parse", "--is-inside-work-tree") != "true":
        raise WorktreeError(f"base checkout is not a Git worktree: {requested}")

    top_level = _git_path(requested, "rev-parse", "--show-toplevel")
    if top_level != requested:
        raise WorktreeError(
            f"base checkout must be the Git top level, got {requested} (top level {top_level})"
        )

    commit = _git_text(
        requested,
        "rev-parse",
        "--verify",
        "--end-of-options",
        f"{ref}^{{commit}}",
    )
    _reject_gitlinks(requested, commit, "frozen base")
    common_git_dir = _git_path(requested, "rev-parse", "--git-common-dir")
    checkout_git_dir = _git_path(requested, "rev-parse", "--git-dir")
    return FrozenBase(
        checkout=requested,
        commit=commit,
        common_git_dir=common_git_dir,
        checkout_git_dir=checkout_git_dir,
    )


def create_detached_worktrees(
    base: FrozenBase,
    parent: str | Path,
    candidate_ids: Sequence[str],
) -> tuple[CandidateWorktree, ...]:
    """Create clean detached sibling worktrees at one frozen base commit.

    Candidate IDs are also directory names and therefore use a deliberately
    small safe character set.  All paths are validated before the first Git
    mutation.  If Git fails partway through, already-created worktrees remain
    registered so the caller can inspect and explicitly clean them up.
    """

    ids = tuple(candidate_ids)
    if not ids:
        raise ValueError("candidate_ids must not be empty")
    if any(not isinstance(candidate_id, str) for candidate_id in ids):
        raise TypeError("candidate IDs must be strings")
    for candidate_id in ids:
        if not _SAFE_CANDIDATE_ID.fullmatch(candidate_id):
            raise ValueError(f"unsafe candidate ID: {candidate_id!r}")
    if len(set(ids)) != len(ids):
        raise ValueError("candidate IDs and worktree paths must be unique")

    _validate_frozen_base(base)
    parent_path = _safe_directory_target(parent, "worktree parent")
    paths = tuple(parent_path / candidate_id for candidate_id in ids)
    protected_paths = _listed_worktrees(base) | {base.common_git_dir}
    _validate_layout(parent_path, paths, protected_paths)

    parent_path.mkdir(parents=True, exist_ok=True)
    parent_path = _existing_directory(parent_path, "worktree parent")
    created: list[CandidateWorktree] = []
    for candidate_id, path in zip(ids, paths, strict=True):
        try:
            _git_bytes(
                base.checkout,
                "worktree",
                "add",
                "--detach",
                str(path),
                base.commit,
            )
            candidate = CandidateWorktree(
                candidate_id=candidate_id,
                path=_existing_directory(path, f"candidate {candidate_id!r}"),
                base_commit=base.commit,
                git_dir=_git_path(path, "rev-parse", "--git-dir"),
            )
            validate_worktree(base, candidate, require_base_head=True, require_clean=True)
        except Exception as exc:
            retained_paths = [item.path for item in created]
            if os.path.lexists(path):
                retained_paths.append(path)
            retained = ", ".join(str(item) for item in retained_paths) or "none"
            raise WorktreeError(
                f"failed to create candidate {candidate_id!r}; retained worktrees: {retained}"
            ) from exc
        created.append(candidate)
    return tuple(created)


def remove_detached_worktree(
    base: FrozenBase,
    *,
    candidate_id: str,
    path: str | Path,
    expected_head_commit: str | None = None,
) -> None:
    """Remove one verified candidate only after its durable evidence is saved."""

    candidate_path = _absolute(path)
    verify_detached_worktree(
        base,
        candidate_id=candidate_id,
        path=candidate_path,
        expected_head_commit=expected_head_commit,
    )
    _git_bytes(
        base.checkout,
        "worktree",
        "remove",
        "--force",
        str(candidate_path),
    )
    if os.path.lexists(candidate_path) or candidate_path in _listed_worktrees(base):
        raise WorktreeError("Git did not completely remove the candidate worktree")


def verify_detached_worktree(
    base: FrozenBase,
    *,
    candidate_id: str,
    path: str | Path,
    expected_head_commit: str | None = None,
) -> str:
    """Verify a live candidate from path-free identity and return its HEAD.

    This reconstruction helper is intended for a later orchestration layer
    that did not retain the in-memory :class:`CandidateWorktree`.  In
    particular, a resumable grader may verify every surviving worktree against
    the patch metadata before making a final retention decision.
    """

    candidate_path = _existing_directory(path, f"candidate {candidate_id!r}")
    candidate = CandidateWorktree(
        candidate_id=candidate_id,
        path=candidate_path,
        base_commit=base.commit,
        git_dir=_git_path(candidate_path, "rev-parse", "--git-dir"),
    )
    head = validate_worktree(
        base,
        candidate,
        require_base_head=False,
        require_clean=False,
    )
    if expected_head_commit is not None and head != expected_head_commit:
        raise WorktreeError(
            f"candidate {candidate_id!r} HEAD does not match its durable patch metadata"
        )
    return head


def verify_candidate_patch_snapshot(
    base: FrozenBase,
    *,
    candidate_id: str,
    path: str | Path,
    expected_head_commit: str,
    expected_patch_sha256: str,
) -> str:
    """Verify that a live worktree still represents its exported patch.

    Grading happens after patch export and may create ignored caches.  This
    check reconstructs the same complete, non-ignored base-to-working-tree
    patch used by :func:`export_candidate_patch`, so retained references cannot
    silently drift from their durable artifact while harmless ignored files do
    not invalidate the run.
    """

    candidate_path = _existing_directory(path, f"candidate {candidate_id!r}")
    head = verify_detached_worktree(
        base,
        candidate_id=candidate_id,
        path=candidate_path,
        expected_head_commit=expected_head_commit,
    )
    candidate = CandidateWorktree(
        candidate_id=candidate_id,
        path=candidate_path,
        base_commit=base.commit,
        git_dir=_git_path(candidate_path, "rev-parse", "--git-dir"),
    )
    patch, snapshot_tree = _snapshot_patch(base, candidate, head)
    verification_patch, verification_tree = _snapshot_patch(base, candidate, head)
    if patch != verification_patch or snapshot_tree != verification_tree:
        raise WorktreeError("candidate files changed during retention verification")
    if (
        verify_detached_worktree(
            base,
            candidate_id=candidate_id,
            path=candidate_path,
            expected_head_commit=expected_head_commit,
        )
        != head
    ):
        raise WorktreeError("candidate HEAD changed during retention verification")
    if hashlib.sha256(patch).hexdigest() != expected_patch_sha256:
        raise WorktreeError("candidate worktree no longer matches its durable patch artifact")
    return head


def verify_detached_worktree_absent(
    base: FrozenBase,
    *,
    candidate_id: str,
    path: str | Path,
) -> None:
    """Verify that a planned retired candidate is absent and unregistered.

    Absence is checked both on disk and in Git's worktree registry.  This is
    deliberately separate from :func:`remove_detached_worktree` so a caller can
    safely finish or verify an interrupted post-grading cleanup.
    """

    _validate_frozen_base(base)
    if not isinstance(candidate_id, str) or not _SAFE_CANDIDATE_ID.fullmatch(candidate_id):
        raise WorktreeError(f"unsafe candidate ID: {candidate_id!r}")
    candidate_path = _absolute(path)
    if candidate_path.name != candidate_id:
        raise WorktreeError("candidate ID must equal its worktree directory name")
    if candidate_path.resolve(strict=False) != candidate_path:
        raise WorktreeError("candidate path must remain canonical and absolute")
    if os.path.lexists(candidate_path):
        raise WorktreeError("retired candidate worktree still exists")
    if candidate_path in _listed_worktrees(base):
        raise WorktreeError("retired candidate worktree remains registered by Git")


def validate_worktree(
    base: FrozenBase,
    candidate: CandidateWorktree,
    *,
    require_base_head: bool = True,
    require_clean: bool = True,
) -> str:
    """Validate repository identity, isolation, detached HEAD, and optional state.

    The returned value is the candidate's current HEAD commit.  After a coding
    turn, callers can set ``require_base_head=False`` and ``require_clean=False``;
    committed candidate work is then accepted only when it descends from the
    frozen base.
    """

    _validate_frozen_base(base)
    if not isinstance(candidate.candidate_id, str) or not _SAFE_CANDIDATE_ID.fullmatch(
        candidate.candidate_id
    ):
        raise WorktreeError(f"unsafe candidate ID: {candidate.candidate_id!r}")
    path = _existing_directory(candidate.path, f"candidate {candidate.candidate_id!r}")
    if not isinstance(candidate.path, Path) or candidate.path != path:
        raise WorktreeError("candidate path must remain canonical and absolute")
    if path.name != candidate.candidate_id:
        raise WorktreeError("candidate ID must equal its worktree directory name")
    if candidate.base_commit != base.commit:
        raise WorktreeError(
            f"candidate {candidate.candidate_id!r} was created from a different base commit"
        )
    if _paths_overlap(path, base.checkout):
        raise WorktreeError("candidate path may not be the base checkout or nested within it")

    top_level = _git_path(path, "rev-parse", "--show-toplevel")
    if top_level != path:
        raise WorktreeError(f"candidate is not a worktree top level: {path}")
    common_git_dir = _git_path(path, "rev-parse", "--git-common-dir")
    if common_git_dir != base.common_git_dir:
        raise WorktreeError("candidate belongs to a different Git repository")
    git_dir = _git_path(path, "rev-parse", "--git-dir")
    if git_dir != candidate.git_dir:
        raise WorktreeError("candidate Git metadata path changed after creation")
    if git_dir == base.checkout_git_dir or git_dir.parent != base.common_git_dir / "worktrees":
        raise WorktreeError("candidate is not a linked sibling worktree")

    listed = _listed_worktrees(base)
    if path not in listed:
        raise WorktreeError("candidate is not registered by git worktree list")
    if any(registered != path and _paths_overlap(path, registered) for registered in listed):
        raise WorktreeError("candidate overlaps another registered Git checkout")

    symbolic = _run_git(path, ("symbolic-ref", "-q", "HEAD"), check=False)
    if symbolic.returncode == 0:
        raise WorktreeError("candidate HEAD must remain detached")
    if symbolic.returncode != 1:
        raise WorktreeError(_git_failure(symbolic, ("symbolic-ref", "-q", "HEAD")))

    head = _git_text(path, "rev-parse", "--verify", "HEAD^{commit}")
    if require_base_head and head != base.commit:
        raise WorktreeError(f"candidate HEAD {head} does not equal frozen base {base.commit}")
    if not require_base_head:
        ancestry = _run_git(path, ("merge-base", "--is-ancestor", base.commit, head), check=False)
        if ancestry.returncode == 1:
            raise WorktreeError(f"candidate HEAD {head} does not descend from {base.commit}")
        if ancestry.returncode != 0:
            raise WorktreeError(
                _git_failure(ancestry, ("merge-base", "--is-ancestor", base.commit, head))
            )

    if require_clean:
        status = _git_bytes(
            path,
            "status",
            "--porcelain=v2",
            "--untracked-files=all",
            "--ignored=matching",
        )
        if status:
            raise WorktreeError(f"candidate worktree is not initially clean: {path}")
    return head


def export_candidate_patch(
    base: FrozenBase,
    candidate: CandidateWorktree,
    artifact_dir: str | Path,
) -> PatchArtifact:
    """Persist a complete base-to-working-tree binary patch and its metadata.

    A temporary index snapshots the final working tree relative to the frozen
    base.  Consequently the patch contains committed ``base..HEAD`` changes,
    staged and unstaged tracked changes, deletions, renames, mode changes,
    binary changes, and non-ignored untracked files.  The candidate's real index
    and working tree are never modified.

    Existing artifact files are never overwritten.  This function performs no
    candidate cleanup, and it returns only after both artifacts are durable.
    """

    head = validate_worktree(
        base,
        candidate,
        require_base_head=False,
        require_clean=False,
    )
    destination = _safe_directory_target(artifact_dir, "artifact directory")
    if destination == candidate.path or destination.is_relative_to(candidate.path):
        raise WorktreeError("artifact directory may not be inside the candidate worktree")

    patch, snapshot_tree = _snapshot_patch(base, candidate, head)
    if _git_text(candidate.path, "rev-parse", "--verify", "HEAD^{commit}") != head:
        raise WorktreeError("candidate HEAD changed during patch export; candidate was retained")
    verification_patch, verification_tree = _snapshot_patch(base, candidate, head)
    if patch != verification_patch or snapshot_tree != verification_tree:
        raise WorktreeError("candidate files changed during patch export; candidate was retained")
    if _git_text(candidate.path, "rev-parse", "--verify", "HEAD^{commit}") != head:
        raise WorktreeError("candidate HEAD changed during patch export; candidate was retained")

    destination = _create_durable_directory(destination)
    digest = hashlib.sha256(patch).hexdigest()
    patch_path = destination / f"{candidate.candidate_id}.patch"
    metadata_path = destination / f"{candidate.candidate_id}.json"
    metadata = {
        "schema_version": 1,
        "candidate_id": candidate.candidate_id,
        "base_commit": base.commit,
        "head_commit": head,
        "patch": {
            "file": patch_path.name,
            "sha256": digest,
            "bytes": len(patch),
        },
    }
    metadata_bytes = (
        json.dumps(metadata, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    ).encode("utf-8")

    _persist_exclusive(patch_path, patch)
    try:
        _persist_exclusive(metadata_path, metadata_bytes)
    except Exception as exc:
        raise WorktreeError(
            f"patch persisted at {patch_path}, but metadata persistence failed; "
            "candidate was retained"
        ) from exc

    persisted = patch_path.read_bytes()
    if len(persisted) != len(patch) or hashlib.sha256(persisted).hexdigest() != digest:
        raise WorktreeError(f"persisted patch verification failed: {patch_path}")
    if metadata_path.read_bytes() != metadata_bytes:
        raise WorktreeError(f"persisted metadata verification failed: {metadata_path}")
    return PatchArtifact(
        candidate_id=candidate.candidate_id,
        patch_path=patch_path,
        metadata_path=metadata_path,
        base_commit=base.commit,
        head_commit=head,
        patch_sha256=digest,
        patch_bytes=len(patch),
    )


def _snapshot_patch(
    base: FrozenBase,
    candidate: CandidateWorktree,
    head: str,
) -> tuple[bytes, str]:
    with tempfile.TemporaryDirectory(prefix="keynespatch-index-") as temporary:
        index_path = Path(temporary) / "index"
        env = _git_environment(GIT_INDEX_FILE=str(index_path))
        # Seeding from HEAD preserves committed files even when their names now
        # match an ignore rule.  The final diff is still computed against base.
        _git_bytes(candidate.path, "read-tree", head, env=env)
        _git_bytes(candidate.path, "add", "--all", "--", ".", env=env)
        snapshot_tree = _git_bytes(candidate.path, "write-tree", env=env).decode().strip()
        _reject_gitlinks(candidate.path, snapshot_tree, "candidate snapshot")
        patch = _git_bytes(
            candidate.path,
            "diff",
            "--cached",
            "--binary",
            "--full-index",
            "--find-renames",
            "--no-ext-diff",
            base.commit,
            "--",
            env=env,
        )
        return patch, snapshot_tree


def _validate_frozen_base(base: FrozenBase) -> None:
    checkout = _existing_directory(base.checkout, "base checkout")
    if checkout != base.checkout:
        raise WorktreeError("base checkout path changed after it was frozen")
    if _git_path(checkout, "rev-parse", "--git-common-dir") != base.common_git_dir:
        raise WorktreeError("base checkout now refers to a different Git repository")
    if _git_path(checkout, "rev-parse", "--git-dir") != base.checkout_git_dir:
        raise WorktreeError("base checkout Git metadata path changed after it was frozen")
    if not isinstance(base.commit, str):
        raise WorktreeError("frozen base commit must be a canonical object ID")
    resolved_commit = _git_text(
        checkout,
        "rev-parse",
        "--verify",
        "--end-of-options",
        f"{base.commit}^{{commit}}",
    )
    if resolved_commit != base.commit:
        raise WorktreeError("frozen base commit must be a canonical immutable object ID")
    _reject_gitlinks(checkout, base.commit, "frozen base")


def _reject_gitlinks(checkout: Path, treeish: str, label: str) -> None:
    listing = _git_bytes(checkout, "ls-tree", "-r", "-z", treeish, "--")
    if any(record.startswith(b"160000 commit ") for record in listing.split(b"\0")):
        raise WorktreeError(
            f"{label} contains a submodule or nested Git repository; "
            "recursive export is unsupported"
        )


def _validate_layout(
    parent: Path,
    paths: Sequence[Path],
    protected_paths: set[Path],
) -> None:
    for requested in paths:
        if os.path.lexists(requested):
            raise WorktreeError(f"candidate path already exists: {requested}")
    resolved = tuple(path.resolve(strict=False) for path in paths)
    if len(set(resolved)) != len(resolved):
        raise ValueError("candidate worktree paths must be unique")
    for path in resolved:
        if path.parent != parent:
            raise ValueError("candidate worktrees must be direct siblings")
        if any(_paths_overlap(path, protected) for protected in protected_paths):
            raise WorktreeError(
                "candidate may not use or nest within a registered Git checkout or metadata path"
            )
    for index, path in enumerate(resolved):
        for other in resolved[index + 1 :]:
            if _paths_overlap(path, other):
                raise ValueError("candidate worktree paths may not be nested")


def _listed_worktrees(base: FrozenBase) -> set[Path]:
    raw = _git_bytes(base.checkout, "worktree", "list", "--porcelain", "-z")
    paths: set[Path] = set()
    for field in raw.split(b"\0"):
        if field.startswith(b"worktree "):
            value = Path(os.fsdecode(field[len(b"worktree ") :]))
            paths.add(value.resolve(strict=False))
    return paths


def _paths_overlap(left: Path, right: Path) -> bool:
    left = left.resolve(strict=False)
    right = right.resolve(strict=False)
    return left == right or left.is_relative_to(right) or right.is_relative_to(left)


def _absolute(path: str | Path) -> Path:
    return Path(os.path.abspath(os.fspath(path)))


def _existing_directory(path: str | Path, label: str) -> Path:
    absolute = _absolute(path)
    try:
        resolved = absolute.resolve(strict=True)
    except OSError as exc:
        raise WorktreeError(f"{label} does not exist: {absolute}") from exc
    if absolute != resolved:
        raise WorktreeError(f"{label} may not traverse a symbolic link: {absolute}")
    if not resolved.is_dir():
        raise WorktreeError(f"{label} is not a directory: {resolved}")
    return resolved


def _safe_directory_target(path: str | Path, label: str) -> Path:
    absolute = _absolute(path)
    resolved = absolute.resolve(strict=False)
    if absolute != resolved:
        raise WorktreeError(f"{label} may not traverse a symbolic link: {absolute}")
    if os.path.lexists(absolute) and not absolute.is_dir():
        raise WorktreeError(f"{label} is not a directory: {absolute}")
    return resolved


def _create_durable_directory(path: Path) -> Path:
    missing: list[Path] = []
    cursor = path
    while not os.path.lexists(cursor):
        missing.append(cursor)
        cursor = cursor.parent
    path.mkdir(parents=True, exist_ok=True)
    resolved = _existing_directory(path, "artifact directory")
    for directory in reversed(missing):
        _fsync_directory(directory)
        _fsync_directory(directory.parent)
    if not missing:
        _fsync_directory(resolved)
    return resolved


def _git_path(checkout: Path, *args: str) -> Path:
    raw = Path(_git_text(checkout, *args))
    if not raw.is_absolute():
        raw = checkout / raw
    return raw.resolve(strict=True)


def _git_text(checkout: Path, *args: str) -> str:
    return _git_bytes(checkout, *args).decode("utf-8", errors="strict").strip()


def _git_bytes(
    checkout: Path,
    *args: str,
    env: dict[str, str] | None = None,
) -> bytes:
    return _run_git(checkout, args, env=env).stdout


def _run_git(
    checkout: Path,
    args: Sequence[str],
    *,
    env: dict[str, str] | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess[bytes]:
    command = (
        "git",
        "-C",
        str(checkout),
        "-c",
        "core.fileMode=true",
        "-c",
        "core.ignoreCase=false",
        "-c",
        "core.hooksPath=/dev/null",
        "-c",
        "core.fsmonitor=false",
        "-c",
        "core.sparseCheckout=false",
        "-c",
        "core.symlinks=true",
        *args,
    )
    process = subprocess.run(
        command,
        capture_output=True,
        check=False,
        env=env or _git_environment(),
        timeout=120,
    )
    if check and process.returncode != 0:
        raise WorktreeError(_git_failure(process, args))
    return process


def _git_failure(process: subprocess.CompletedProcess[bytes], args: Sequence[str]) -> str:
    detail = process.stderr.decode("utf-8", errors="replace").strip()
    operation = " ".join(args)
    suffix = f": {detail}" if detail else ""
    return f"git {operation} failed with exit code {process.returncode}{suffix}"


def _git_environment(**overrides: str) -> dict[str, str]:
    environment = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    environment.update(overrides)
    environment["GIT_NO_REPLACE_OBJECTS"] = "1"
    return environment


def _persist_exclusive(path: Path, content: bytes) -> None:
    temporary = path.parent / f".{path.name}.{uuid.uuid4().hex}.tmp"
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError as exc:
            raise WorktreeError(f"refusing to overwrite artifact: {path}") from exc
        _fsync_directory(path.parent)
    finally:
        temporary.unlink(missing_ok=True)


def _fsync_directory(path: Path) -> None:
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    descriptor = os.open(path, flags)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
