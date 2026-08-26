from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

from runner.worktrees import (
    CandidateWorktree,
    FrozenBase,
    WorktreeError,
    create_detached_worktrees,
    export_candidate_patch,
    freeze_base,
    remove_detached_worktree,
    validate_worktree,
    verify_candidate_patch_snapshot,
    verify_detached_worktree,
    verify_detached_worktree_absent,
)


def git(checkout: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess[bytes]:
    result = subprocess.run(
        ("git", "-C", str(checkout), *args),
        capture_output=True,
        check=False,
    )
    if check and result.returncode:
        raise AssertionError(result.stderr.decode("utf-8", errors="replace"))
    return result


def write(path: Path, content: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, str):
        path.write_text(content, encoding="utf-8")
    else:
        path.write_bytes(content)


def make_repository(tmp_path: Path) -> Path:
    repository = tmp_path / "source"
    repository.mkdir()
    git(repository, "init", "-q")
    git(repository, "config", "user.name", "KeynesPatch Test")
    git(repository, "config", "user.email", "keynespatch@example.invalid")
    write(repository / "tracked.txt", "base\n")
    write(repository / "delete.txt", "delete me\n")
    write(repository / "old-name.txt", "rename me exactly\n")
    write(repository / "case-name.txt", "case-only rename\n")
    write(repository / "mode.sh", "#!/bin/sh\nexit 0\n")
    write(repository / "binary.bin", bytes(range(256)) * 8)
    write(repository / ".gitignore", "ignored-generated.txt\n")
    git(repository, "add", "--all")
    git(repository, "commit", "-qm", "base")
    return repository


def test_creates_clean_detached_siblings_at_one_frozen_commit(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    base = freeze_base(repository)

    hook = repository / ".git" / "hooks" / "post-checkout"
    write(hook, "#!/bin/sh\nprintf contaminated > hook-ran.txt\n")
    os.chmod(hook, 0o755)

    # Advancing the source checkout after freezing must not move candidate bases.
    write(repository / "source-only.txt", "later\n")
    git(repository, "add", "source-only.txt")
    git(repository, "commit", "-qm", "advance source")

    candidates = create_detached_worktrees(
        base,
        tmp_path / "worktrees",
        ("candidate-0", "candidate-1"),
    )

    assert len(candidates) == 2
    assert len({candidate.path for candidate in candidates}) == 2
    assert {candidate.path.parent for candidate in candidates} == {tmp_path / "worktrees"}
    for candidate in candidates:
        assert candidate.path != repository
        assert candidate.path.parent == candidates[0].path.parent
        assert git(candidate.path, "rev-parse", "HEAD").stdout.decode().strip() == base.commit
        assert git(candidate.path, "symbolic-ref", "-q", "HEAD", check=False).returncode == 1
        assert git(candidate.path, "status", "--porcelain").stdout == b""
        assert not (candidate.path / "source-only.txt").exists()
        assert not (candidate.path / "hook-ran.txt").exists()
        assert validate_worktree(base, candidate) == base.commit


def test_verified_late_removal_checks_durable_head_and_git_registry(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    base = freeze_base(repository)
    (candidate,) = create_detached_worktrees(base, tmp_path / "worktrees", ("candidate",))

    write(candidate.path / "tracked.txt", "candidate change\n")
    git(candidate.path, "commit", "-qam", "candidate head")
    head = git(candidate.path, "rev-parse", "HEAD").stdout.decode().strip()
    artifact = export_candidate_patch(base, candidate, tmp_path / "artifacts")

    assert (
        verify_detached_worktree(
            base,
            candidate_id="candidate",
            path=candidate.path,
            expected_head_commit=head,
        )
        == head
    )
    assert (
        verify_candidate_patch_snapshot(
            base,
            candidate_id="candidate",
            path=candidate.path,
            expected_head_commit=head,
            expected_patch_sha256=artifact.patch_sha256,
        )
        == head
    )
    write(candidate.path / "tracked.txt", "drift after patch export\n")
    with pytest.raises(WorktreeError, match="durable patch artifact"):
        verify_candidate_patch_snapshot(
            base,
            candidate_id="candidate",
            path=candidate.path,
            expected_head_commit=head,
            expected_patch_sha256=artifact.patch_sha256,
        )
    write(candidate.path / "tracked.txt", "candidate change\n")
    with pytest.raises(WorktreeError, match="durable patch metadata"):
        remove_detached_worktree(
            base,
            candidate_id="candidate",
            path=candidate.path,
            expected_head_commit=base.commit,
        )
    assert candidate.path.is_dir()

    remove_detached_worktree(
        base,
        candidate_id="candidate",
        path=candidate.path,
        expected_head_commit=head,
    )
    verify_detached_worktree_absent(
        base,
        candidate_id="candidate",
        path=candidate.path,
    )
    assert (
        str(candidate.path).encode()
        not in git(repository, "worktree", "list", "--porcelain").stdout
    )


def test_rejects_mutable_ref_forged_as_frozen_commit(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    base = freeze_base(repository)
    forged = FrozenBase(
        checkout=base.checkout,
        commit="HEAD",
        common_git_dir=base.common_git_dir,
        checkout_git_dir=base.checkout_git_dir,
    )

    with pytest.raises(WorktreeError, match="canonical immutable object ID"):
        create_detached_worktrees(forged, tmp_path / "worktrees", ("candidate",))

    assert not (tmp_path / "worktrees").exists()


@pytest.mark.parametrize("candidate_id", ("../escape", "nested/name", ".", ""))
def test_rejects_unsafe_candidate_names_before_git_mutation(
    tmp_path: Path, candidate_id: str
) -> None:
    repository = make_repository(tmp_path)
    base = freeze_base(repository)
    parent = tmp_path / "worktrees"

    with pytest.raises(ValueError, match="unsafe"):
        create_detached_worktrees(base, parent, (candidate_id,))

    assert not parent.exists()


def test_rejects_duplicates_base_checkout_and_symlink_escape(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    base = freeze_base(repository)

    with pytest.raises(ValueError, match="unique"):
        create_detached_worktrees(base, tmp_path / "worktrees", ("same", "same"))

    with pytest.raises(WorktreeError, match="registered Git checkout"):
        create_detached_worktrees(base, repository, ("nested",))

    alias = tmp_path / "worktree-alias"
    alias.symlink_to(tmp_path / "outside", target_is_directory=True)
    with pytest.raises(WorktreeError, match="symbolic link"):
        create_detached_worktrees(base, alias, ("candidate",))

    repository_alias = tmp_path / "source-alias"
    repository_alias.symlink_to(repository, target_is_directory=True)
    with pytest.raises(WorktreeError, match="symbolic link"):
        freeze_base(repository_alias)

    candidate_parent = tmp_path / "candidate-parent"
    candidate_parent.mkdir()
    (candidate_parent / "candidate").symlink_to(candidate_parent / "missing")
    with pytest.raises(WorktreeError, match="already exists"):
        create_detached_worktrees(base, candidate_parent, ("candidate",))


def test_rejects_nesting_inside_another_registered_checkout(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    linked_base = tmp_path / "linked-base"
    git(repository, "worktree", "add", "--detach", str(linked_base), "HEAD")
    base = freeze_base(linked_base)

    with pytest.raises(WorktreeError, match="registered Git checkout"):
        create_detached_worktrees(base, repository / "nested", ("candidate",))

    assert not (repository / "nested").exists()


def test_validation_rejects_worktree_nested_after_creation(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    base = freeze_base(repository)
    (candidate,) = create_detached_worktrees(base, tmp_path / "worktrees", ("candidate",))
    nested = candidate.path / "nested-worktree"
    git(repository, "worktree", "add", "--detach", str(nested), base.commit)

    with pytest.raises(WorktreeError, match="overlaps another"):
        validate_worktree(base, candidate, require_base_head=False, require_clean=False)


def test_validation_rejects_aliases_dirty_initial_state_and_attached_head(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    base = freeze_base(repository)
    (candidate,) = create_detached_worktrees(base, tmp_path / "worktrees", ("candidate",))

    alias = tmp_path / "candidate-alias"
    alias.symlink_to(candidate.path, target_is_directory=True)
    aliased = CandidateWorktree(
        candidate_id=candidate.candidate_id,
        path=alias,
        base_commit=candidate.base_commit,
        git_dir=candidate.git_dir,
    )
    with pytest.raises(WorktreeError, match="symbolic link"):
        validate_worktree(base, aliased)

    relative = CandidateWorktree(
        candidate_id=candidate.candidate_id,
        path=Path(os.path.relpath(candidate.path, Path.cwd())),
        base_commit=candidate.base_commit,
        git_dir=candidate.git_dir,
    )
    with pytest.raises(WorktreeError, match="canonical and absolute"):
        export_candidate_patch(base, relative, candidate.path / "artifacts")
    assert not (candidate.path / "artifacts").exists()

    escaped = CandidateWorktree(
        candidate_id="../escape",
        path=candidate.path,
        base_commit=candidate.base_commit,
        git_dir=candidate.git_dir,
    )
    with pytest.raises(WorktreeError, match="unsafe candidate ID"):
        export_candidate_patch(base, escaped, tmp_path / "artifacts")
    assert not (tmp_path / "escape.patch").exists()

    write(candidate.path / "dirty.txt", "dirty\n")
    with pytest.raises(WorktreeError, match="not initially clean"):
        validate_worktree(base, candidate)
    (candidate.path / "dirty.txt").unlink()

    write(candidate.path / "ignored-generated.txt", "ignored but not clean\n")
    with pytest.raises(WorktreeError, match="not initially clean"):
        validate_worktree(base, candidate)
    (candidate.path / "ignored-generated.txt").unlink()

    git(candidate.path, "switch", "-c", "candidate-branch")
    with pytest.raises(WorktreeError, match="detached"):
        validate_worktree(base, candidate, require_base_head=False, require_clean=False)


def test_export_is_complete_durable_and_does_not_modify_or_remove_candidate(
    tmp_path: Path,
) -> None:
    repository = make_repository(tmp_path)
    base = freeze_base(repository)
    (candidate,) = create_detached_worktrees(base, tmp_path / "worktrees", ("candidate",))

    # Commit part of the candidate so export must include base..HEAD, not only
    # unstaged changes.
    write(candidate.path / "tracked.txt", "committed candidate change\n")
    (candidate.path / "delete.txt").unlink()
    (candidate.path / "old-name.txt").rename(candidate.path / "new-name.txt")
    write(candidate.path / ".gitignore", "committed-ignored.txt\n")
    write(candidate.path / "committed-ignored.txt", "tracked despite ignore rule\n")
    git(candidate.path, "add", "--all")
    git(candidate.path, "add", "--force", "committed-ignored.txt")
    git(candidate.path, "commit", "-qm", "candidate commit")
    committed_head = git(candidate.path, "rev-parse", "HEAD").stdout.decode().strip()

    # Add staged, unstaged, untracked, executable-mode, and binary changes after
    # the candidate commit.
    write(candidate.path / "staged.txt", "staged but uncommitted\n")
    git(candidate.path, "add", "staged.txt")
    write(candidate.path / "untracked.txt", "untracked\n")
    write(candidate.path / "mode.sh", "#!/bin/sh\necho changed\n")
    os.chmod(candidate.path / "mode.sh", 0o755)
    write(candidate.path / "binary.bin", b"\x00\xff\x10\x80" * 2048)
    status_before = git(candidate.path, "status", "--porcelain=v2").stdout

    artifact = export_candidate_patch(base, candidate, tmp_path / "artifacts")

    assert candidate.path.is_dir()
    assert git(candidate.path, "rev-parse", "HEAD").stdout.decode().strip() == committed_head
    assert git(candidate.path, "status", "--porcelain=v2").stdout == status_before
    patch = artifact.patch_path.read_bytes()
    assert artifact.patch_bytes == len(patch)
    assert artifact.patch_sha256 == hashlib.sha256(patch).hexdigest()
    assert artifact.byte_count == artifact.patch_bytes
    assert artifact.sha256 == artifact.patch_sha256

    patch_text = patch.decode("utf-8")
    assert "committed candidate change" in patch_text
    assert "deleted file mode" in patch_text
    assert "similarity index 100%" in patch_text
    assert "rename from old-name.txt" in patch_text
    assert "rename to new-name.txt" in patch_text
    assert "new file mode 100644" in patch_text
    assert "old mode 100644" in patch_text
    assert "new mode 100755" in patch_text
    assert "GIT binary patch" in patch_text

    metadata = json.loads(artifact.metadata_path.read_text(encoding="utf-8"))
    assert metadata["base_commit"] == base.commit
    assert metadata["head_commit"] == committed_head
    assert "worktree_path" not in metadata
    assert metadata["patch"] == {
        "file": "candidate.patch",
        "sha256": artifact.patch_sha256,
        "bytes": artifact.patch_bytes,
    }

    replay = tmp_path / "replay"
    git(repository, "worktree", "add", "--detach", str(replay), base.commit)
    git(replay, "apply", "--binary", str(artifact.patch_path))
    assert (replay / "tracked.txt").read_text(encoding="utf-8") == "committed candidate change\n"
    assert not (replay / "delete.txt").exists()
    assert not (replay / "old-name.txt").exists()
    assert (replay / "new-name.txt").read_text(encoding="utf-8") == "rename me exactly\n"
    assert (replay / "committed-ignored.txt").read_text(encoding="utf-8") == (
        "tracked despite ignore rule\n"
    )
    assert (replay / "staged.txt").read_text(encoding="utf-8") == "staged but uncommitted\n"
    assert (replay / "untracked.txt").read_text(encoding="utf-8") == "untracked\n"
    assert stat.S_IMODE((replay / "mode.sh").stat().st_mode) & stat.S_IXUSR
    assert (replay / "binary.bin").read_bytes() == b"\x00\xff\x10\x80" * 2048

    with pytest.raises(WorktreeError, match="overwrite"):
        export_candidate_patch(base, candidate, tmp_path / "artifacts")


def test_freeze_ignores_replace_refs_and_export_forces_file_mode_detection(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    base = freeze_base(repository)

    write(repository / "tracked.txt", "replacement tree\n")
    git(repository, "commit", "-qam", "replacement candidate")
    replacement = git(repository, "rev-parse", "HEAD").stdout.decode().strip()
    git(repository, "replace", base.commit, replacement)
    git(repository, "config", "core.fileMode", "false")

    (candidate,) = create_detached_worktrees(base, tmp_path / "worktrees", ("candidate",))
    assert (candidate.path / "tracked.txt").read_text(encoding="utf-8") == "base\n"

    os.chmod(candidate.path / "mode.sh", 0o755)
    # The repository-level setting hides this from ordinary status, but artifact
    # generation must still preserve the executable-bit change.
    assert git(candidate.path, "diff", "--", "mode.sh").stdout == b""
    artifact = export_candidate_patch(base, candidate, tmp_path / "artifacts")
    patch = artifact.patch_path.read_text(encoding="utf-8")
    assert "old mode 100644" in patch
    assert "new mode 100755" in patch


def test_candidate_checkout_disables_source_sparse_checkout(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    git(repository, "config", "core.sparseCheckout", "true")
    sparse_file = repository / ".git" / "info" / "sparse-checkout"
    write(sparse_file, "/tracked.txt\n")
    git(repository, "read-tree", "-mu", "HEAD")
    assert not (repository / "delete.txt").exists()
    base = freeze_base(repository)

    (candidate,) = create_detached_worktrees(base, tmp_path / "worktrees", ("candidate",))

    assert (candidate.path / "tracked.txt").is_file()
    assert (candidate.path / "delete.txt").is_file()
    assert validate_worktree(base, candidate) == base.commit


def test_export_ignores_incorrect_case_insensitive_repository_config(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    git(repository, "config", "core.ignoreCase", "true")
    base = freeze_base(repository)
    (candidate,) = create_detached_worktrees(base, tmp_path / "worktrees", ("candidate",))
    (candidate.path / "case-name.txt").rename(candidate.path / "CASE-NAME.txt")

    artifact = export_candidate_patch(base, candidate, tmp_path / "artifacts")
    patch = artifact.patch_path.read_text(encoding="utf-8")

    assert "rename from case-name.txt" in patch
    assert "rename to CASE-NAME.txt" in patch


def test_rejects_gitlinks_in_base_or_candidate_snapshot(tmp_path: Path) -> None:
    repository = make_repository(tmp_path)
    original = git(repository, "rev-parse", "HEAD").stdout.decode().strip()
    git(repository, "update-index", "--add", "--cacheinfo", f"160000,{original},vendor")
    git(repository, "commit", "-qm", "add synthetic submodule")
    with pytest.raises(WorktreeError, match="recursive export is unsupported"):
        freeze_base(repository)

    git(repository, "reset", "--hard", original)
    base = freeze_base(repository)
    (candidate,) = create_detached_worktrees(base, tmp_path / "worktrees", ("candidate",))
    nested = candidate.path / "nested"
    nested.mkdir()
    git(nested, "init", "-q")
    git(nested, "config", "user.name", "Nested Test")
    git(nested, "config", "user.email", "nested@example.invalid")
    write(nested / "file.txt", "nested\n")
    git(nested, "add", "file.txt")
    git(nested, "commit", "-qm", "nested")

    artifacts = tmp_path / "artifacts"
    with pytest.raises(WorktreeError, match="recursive export is unsupported"):
        export_candidate_patch(base, candidate, artifacts)
    assert not artifacts.exists()
